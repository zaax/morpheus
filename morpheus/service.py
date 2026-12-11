"""Run the worker as a service: macOS launchd LaunchAgent, Linux/WSL systemd user unit, or a foreground loop.

    morpheus service install|uninstall|status [--manager launchd|systemd|foreground]
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from xml.sax.saxutils import escape

from .config import CODE_ROOT, default_log_dir, detect_home

LABEL = "nl.zaax.morpheus"
UNIT = "morpheus.service"
MANAGERS = ("launchd", "systemd", "foreground")
SYSTEM_PATH = ["/usr/bin", "/bin", "/usr/sbin", "/sbin"]


class ServiceError(Exception):
    pass


def template_dir(home: Path) -> Path:
    for d in (home / "service", CODE_ROOT / "service"):
        if d.is_dir():
            return d
    raise ServiceError("service templates not found (service/ directory)")


def systemd_user_available() -> bool:
    if not Path("/run/systemd/system").is_dir() or not shutil.which("systemctl"):
        return False
    try:
        return subprocess.run(["systemctl", "--user", "show-environment"], capture_output=True,
                              timeout=10).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def is_wsl() -> bool:
    try:
        return "microsoft" in Path("/proc/sys/kernel/osrelease").read_text().lower()
    except OSError:
        return False


def detect() -> str:
    if sys.platform == "darwin":
        return "launchd"
    if sys.platform.startswith("linux") and systemd_user_available():
        return "systemd"
    return "foreground"


def service_path(manager: str, user_home: Path | None = None, extra: str | None = None) -> str:
    """PATH for the service: MORPHEUS_PATH, then where each platform's package managers put the tools."""
    h = Path(user_home or Path.home())
    if manager == "launchd":
        dirs = ["/opt/homebrew/bin", "/usr/local/bin", f"{h}/.local/bin", f"{h}/go/bin"]
    else:
        dirs = ["/usr/local/bin", f"{h}/go/bin", f"{h}/.pdtm/go/bin", f"{h}/.local/bin"]
    extra = os.environ.get("MORPHEUS_PATH", "") if extra is None else extra
    out = [os.path.expanduser(d) for d in extra.split(os.pathsep) if d] + dirs + SYSTEM_PATH
    seen: set[str] = set()
    return os.pathsep.join(d for d in out if not (d in seen or seen.add(d)))


def render_launchd(home: Path, *, path: str, log_dir: Path, template: str | None = None) -> str:
    t = template if template is not None else (template_dir(home) / f"{LABEL}.plist").read_text()
    return (t.replace("__HOME__", escape(str(home))).replace("__PATH__", escape(path))
            .replace("__LOGDIR__", escape(str(log_dir))))


_SYSTEMD_UNSAFE = re.compile(r'[\s"\'\\%$;`]')


def render_systemd(home: Path, *, path: str, template: str | None = None) -> str:
    for what, v in (("install directory", str(home)), ("PATH", path)):
        if _SYSTEMD_UNSAFE.search(v):
            raise ServiceError(f"{what} {v!r} contains whitespace or characters systemd would interpret")
    t = template if template is not None else (template_dir(home) / UNIT).read_text()
    return t.replace("__HOME__", str(home)).replace("__PATH__", path)


def _run(argv: list[str], check: bool = True) -> subprocess.CompletedProcess:
    p = subprocess.run(argv, capture_output=True, text=True)
    if check and p.returncode != 0:
        raise ServiceError(f"{' '.join(argv)}: {(p.stderr or p.stdout).strip()[:300]}")
    return p


def launchd_paths() -> tuple[Path, str]:
    return Path.home() / "Library/LaunchAgents" / f"{LABEL}.plist", f"gui/{os.getuid()}"


def systemd_unit_path() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "systemd" / "user" / UNIT


def foreground_hint(home: Path) -> list[str]:
    lines = ["no service manager: run the worker in the foreground (it restarts itself after updates):",
             f"  sh {home}/scripts/run-foreground.sh",
             "keep it running with tmux/screen, or start it at boot from cron: "
             f"@reboot sh {home}/scripts/run-foreground.sh >/dev/null 2>&1"]
    if is_wsl():
        lines.append("WSL: enable systemd instead (add `[boot]` / `systemd=true` to /etc/wsl.conf, then "
                     "`wsl --shutdown` from Windows) and rerun `morpheus service install`")
    return lines


def install(home: Path, out=print, manager: str | None = None) -> int:
    manager = manager or detect()
    if not (home / "current" / ".venv" / "bin" / "python").exists():
        raise ServiceError("no release installed - run scripts/bootstrap.sh first")
    if manager == "launchd":
        dst, domain = launchd_paths()
        log_dir = default_log_dir()
        dst.parent.mkdir(parents=True, exist_ok=True)
        log_dir.mkdir(parents=True, exist_ok=True)
        dst.write_text(render_launchd(home, path=service_path("launchd"), log_dir=log_dir))
        _run(["plutil", "-lint", str(dst)])
        _run(["launchctl", "bootout", f"{domain}/{LABEL}"], check=False)
        _run(["launchctl", "bootstrap", domain, str(dst)])
        _run(["launchctl", "enable", f"{domain}/{LABEL}"])
        out(f"installed {dst}")
        out(f"status: launchctl print {domain}/{LABEL} | head -20")
        out(f"logs:   tail -f {log_dir}/stderr.log")
    elif manager == "systemd":
        dst = systemd_unit_path()
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text(render_systemd(home, path=service_path("systemd")))
        _run(["systemctl", "--user", "daemon-reload"])
        _run(["systemctl", "--user", "enable", UNIT])
        _run(["systemctl", "--user", "restart", UNIT])
        out(f"installed {dst}")
        out("status: systemctl --user status morpheus")
        out("logs:   journalctl --user -u morpheus -f")
        user = os.environ.get("USER") or ""
        p = _run(["loginctl", "show-user", user, "--property=Linger"], check=False) if shutil.which("loginctl") \
            else None
        if not p or "Linger=yes" not in p.stdout:
            out(f"note: run `sudo loginctl enable-linger {user or '$USER'}` so the worker starts at boot and keeps "
                "running after logout")
    elif manager == "foreground":
        for line in foreground_hint(home):
            out(line)
    else:
        raise ServiceError(f"unknown service manager {manager!r}")
    return 0


def uninstall(out=print, manager: str | None = None) -> int:
    manager = manager or detect()
    if manager == "launchd":
        dst, domain = launchd_paths()
        _run(["launchctl", "bootout", f"{domain}/{LABEL}"], check=False)
        dst.unlink(missing_ok=True)
    elif manager == "systemd":
        _run(["systemctl", "--user", "disable", "--now", UNIT], check=False)
        systemd_unit_path().unlink(missing_ok=True)
        _run(["systemctl", "--user", "daemon-reload"], check=False)
    else:
        out("foreground mode: stop scripts/run-foreground.sh (Ctrl-C) and remove any @reboot cron entry")
        return 0
    out("uninstalled (running jobs finish on their own)")
    return 0


def status(out=print, manager: str | None = None) -> int:
    manager = manager or detect()
    if manager == "launchd":
        dst, domain = launchd_paths()
        p = _run(["launchctl", "print", f"{domain}/{LABEL}"], check=False)
        state = next((ln.strip() for ln in p.stdout.splitlines() if ln.strip().startswith("state =")), "not loaded")
        out(f"launchd {dst}: {state}")
        return 0 if p.returncode == 0 else 1
    if manager == "systemd":
        p = _run(["systemctl", "--user", "is-active", UNIT], check=False)
        out(f"systemd {systemd_unit_path()}: {p.stdout.strip() or 'unknown'}")
        return 0 if p.returncode == 0 else 1
    out("foreground mode: no service manager")
    return 0


def check(home: Path) -> tuple[str, str, str]:
    """(status, name, detail) for `morpheus doctor`."""
    manager = detect()
    if manager == "launchd":
        dst, _ = launchd_paths()
        if not dst.exists():
            return "INFO", "service", "launchd: not installed (morpheus service install)"
        txt = dst.read_text(errors="replace")
        if "<string>-I</string>" in txt or "<string>-P</string>" in txt:
            return "OK", "service", f"launchd: {dst}"
        return "FAIL", "service", ("launchd agent without -I: `python -m morpheus` imports the working tree in "
                                   "WorkingDirectory instead of the release - rerun `morpheus service install`")
    if manager == "systemd":
        dst = systemd_unit_path()
        if not dst.exists():
            return "INFO", "service", "systemd: not installed (morpheus service install)"
        ok = " -I " in dst.read_text(errors="replace")
        return ("OK" if ok else "FAIL"), "service", f"systemd: {dst}" + ("" if ok else " lacks -I, reinstall")
    hint = "WSL without systemd: set systemd=true in /etc/wsl.conf" if is_wsl() else "no systemd user session"
    return "INFO", "service", f"foreground mode ({hint}); scripts/run-foreground.sh"


def run_cli(args, out=print) -> int:
    home = Path(args.home).expanduser().resolve() if getattr(args, "home", None) else detect_home()
    try:
        if args.action == "install":
            return install(home, out, args.manager)
        if args.action == "uninstall":
            return uninstall(out, args.manager)
        return status(out, args.manager)
    except ServiceError as e:
        out(f"service: {e}")
        return 1


def add_parser(sub) -> None:
    import argparse

    p = sub.add_parser("service", help="install, remove or show the background service (launchd/systemd)")
    p.add_argument("action", choices=("install", "uninstall", "status"))
    p.add_argument("--manager", choices=MANAGERS, help="default: launchd on macOS, systemd --user on Linux when "
                                                      "available, else foreground")
    p.add_argument("--home", help=argparse.SUPPRESS)
    p.set_defaults(fn=lambda a: run_cli(a))
