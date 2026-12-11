"""Sandbox for shell command jobs and user scripts.

Backends: macOS `sandbox-exec -p <profile>` and Linux bubblewrap (`bwrap`). Without a backend, shell and script jobs
are refused unless MORPHEUS_ALLOW_UNSANDBOXED=1.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from functools import lru_cache
from pathlib import Path

SANDBOX_EXEC = "/usr/bin/sandbox-exec"
SECRET_HOME_DIRS = (".config", ".ssh", "Library/Keychains", ".aws", ".kube", ".docker", ".gnupg", ".netrc",
                    ".pgpass", ".git-credentials", ".local/share/keyrings", ".password-store")
RUNTIME_HOME_DIRS = (".local/share/uv", ".local/bin", "go/bin", ".pdtm/go/bin", "Library/Python", "nuclei-templates")
KEYCHAIN_SERVICES = ("com.apple.SecurityServer", "com.apple.securityd.xpc", "com.apple.security.agent",
                     "com.apple.secd", "com.apple.security.keychain-circle-notification")
# hidden behind an empty tmpfs under bwrap (other users' homes, WSL Windows drives, removable media)
BWRAP_HIDDEN = ("/home", "/root", "/mnt", "/media", "/run/user", "/var/tmp")
UNSANDBOXED_ENV = "MORPHEUS_ALLOW_UNSANDBOXED"


def bwrap_path() -> str | None:
    return shutil.which("bwrap")


@lru_cache(maxsize=1)
def backend() -> str | None:
    """'sandbox-exec', 'bwrap' or None (bwrap is probed: user namespaces can be disabled or restricted)."""
    if sys.platform == "darwin":
        return "sandbox-exec" if os.access(SANDBOX_EXEC, os.X_OK) else None
    if sys.platform.startswith("linux"):
        bw = bwrap_path()
        if not bw:
            return None
        try:
            p = subprocess.run([bw, "--ro-bind", "/", "/", "--unshare-pid", "--unshare-ipc", "--proc", "/proc",
                                "--dev", "/dev", "--die-with-parent", "/bin/true"], capture_output=True, timeout=15)
        except (OSError, subprocess.SubprocessError):
            return None
        return "bwrap" if p.returncode == 0 else None
    return None


def available() -> bool:
    return backend() is not None


def unsandboxed_allowed() -> bool:
    return os.environ.get(UNSANDBOXED_ENV, "").strip().lower() in ("1", "true", "yes", "on")


def describe() -> str:
    b = backend()
    if b == "sandbox-exec":
        return SANDBOX_EXEC
    if b == "bwrap":
        return f"bubblewrap ({bwrap_path()})"
    if sys.platform.startswith("linux"):
        return "bwrap missing or not usable (install bubblewrap; user namespaces must be allowed)"
    if sys.platform == "darwin":
        return f"{SANDBOX_EXEC} missing"
    return f"no sandbox backend for {sys.platform}"


def _real(p: str | Path) -> str:
    return os.path.realpath(os.path.expanduser(str(p)))


@lru_cache(maxsize=1)
def user_dir() -> str | None:
    """macOS: /private/var/folders/xx/yyyy (parent of the per-user TMPDIR); None elsewhere."""
    if sys.platform != "darwin":
        return None
    try:
        out = subprocess.run(["/usr/bin/getconf", "DARWIN_USER_TEMP_DIR"], capture_output=True, text=True,
                             timeout=5).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        out = ""
    t = _real(out or tempfile.gettempdir())
    parent = os.path.dirname(t.rstrip("/"))
    return parent if parent.startswith("/private/var/folders/") else None


def jobs_tmp_root() -> Path:
    """Where per-job work dirs live (inside the per-user temp dir, which jobs cannot list)."""
    ud = user_dir()  # the per-user temp dir even if TMPDIR is unset (then /tmp would be shared and readable)
    root = Path(os.path.join(ud, "T") if ud and os.path.isdir(os.path.join(ud, "T")) else _real(tempfile.gettempdir()))
    root = root / "morpheus-jobs"
    root.mkdir(mode=0o700, exist_ok=True)
    os.chmod(root, 0o700)
    return root


def _q(path: str) -> str:
    return '"' + path.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _ancestors(path: str) -> list[str]:
    out = []
    p = os.path.dirname(path.rstrip("/"))
    while p and p != "/":
        out.append(p)
        p = os.path.dirname(p)
    return out


def profile(workdir: str | Path, *, read_only: list[str | Path] = (), list_dirs: list[str | Path] = (),
            morpheus_home: str | Path | None = None, projects_dir: str | Path | None = None,
            home: str | Path | None = None) -> str:
    home = _real(home or Path.home())
    work = _real(workdir)
    ro = [_real(p) for p in read_only if p]
    secret = [os.path.join(home, d) for d in SECRET_HOME_DIRS]
    secret.append(_real(projects_dir or os.path.join(home, "Projects")))
    if morpheus_home:
        secret.append(_real(morpheus_home))
    ud = user_dir()
    if ud:
        secret.append(ud)
    runtime = [os.path.join(home, d) for d in RUNTIME_HOME_DIRS]

    def sub(paths):
        return " ".join(f"(subpath {_q(p)})" for p in paths)

    meta = sorted({a for p in ro + [work] + [_real(x) for x in list_dirs if x] for a in _ancestors(p)})
    lines = [
        "(version 1)",
        "(allow default)",
        f"(deny file-read-data (subpath {_q(home)}))",
        f"(deny file-write* (subpath {_q(home)}))",
        f"(allow file-read-data {sub(runtime)})",
        f"(deny file-read-data file-read-metadata {sub(secret)})",
        f"(deny file-write* {sub(secret)})",
    ]
    if ro:
        lines.append(f"(allow file-read-data file-read-metadata {sub(ro)})")
    lists = [_real(p) for p in list_dirs if p]
    if lists:
        lines.append("(allow file-read-data file-read-metadata " + " ".join(f"(literal {_q(a)})" for a in lists) + ")")
    if meta:
        lines.append("(allow file-read-metadata " + " ".join(f"(literal {_q(a)})" for a in meta) + ")")
    lines += [
        f"(allow file-read-data file-read-metadata (subpath {_q(work)}))",
        f"(allow file-write* (subpath {_q(work)}))",
        "(deny signal)",
        "(allow signal (target same-sandbox))",
        "(deny process-info*)",
        "(allow process-info* (target same-sandbox))",
        "(deny mach-lookup " + " ".join(f'(global-name "{n}")' for n in KEYCHAIN_SERVICES) + ")",
    ]
    return "\n".join(lines) + "\n"


def bwrap_argv(argv: list[str], workdir: str | Path, *, read_only: list[str | Path] = (),
               morpheus_home: str | Path | None = None, projects_dir: str | Path | None = None,
               home: str | Path | None = None, bwrap: str = "bwrap", exists=os.path.exists,
               resolve=None) -> list[str]:
    """bubblewrap equivalent of `profile()`: read-only system; home, worker files, other users' homes and WSL
    drives hidden behind empty read-only tmpfs mounts; private /tmp with only the work dir writable; network allowed;
    own pid/ipc namespaces (no signals to or inspection of outside processes); killed with its parent."""
    _r = resolve or _real
    home = _r(home or Path.home())
    work = _r(workdir)
    out = [bwrap, "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--unshare-pid", "--unshare-ipc",
           "--die-with-parent", "--tmpfs", "/tmp"]
    hidden = [d for d in BWRAP_HIDDEN if exists(d)]
    hidden.append(home)
    for p in (projects_dir, morpheus_home):
        if p:
            hidden.append(_r(p))
    for d in hidden:
        out += ["--tmpfs", d]
    for d in RUNTIME_HOME_DIRS:  # interpreters and tools under the home, read-only
        p = os.path.join(home, d)
        if exists(p):
            out += ["--ro-bind", p, p]
    for p in read_only:
        if p:
            rp = _r(p)
            out += ["--ro-bind", rp, rp]
    out += ["--bind", work, work]
    for d in hidden:  # empty and read-only: writes outside the work dir fail like they do under sandbox-exec
        out += ["--remount-ro", d]
    out += ["--chdir", work, "--", *argv]
    return out


def wrap_argv(argv: list[str], prof: str) -> list[str]:
    return [SANDBOX_EXEC, "-p", prof, *argv]


def wrap(argv: list[str], workdir: str | Path, *, read_only: list[str | Path] = (), list_dirs: list[str | Path] = (),
         morpheus_home: str | Path | None = None) -> list[str]:
    """argv run inside the platform sandbox (unchanged when none is available and MORPHEUS_ALLOW_UNSANDBOXED=1)."""
    b = backend()
    if b == "sandbox-exec":
        return wrap_argv(argv, profile(workdir, read_only=read_only, list_dirs=list_dirs, morpheus_home=morpheus_home))
    if b == "bwrap":
        return bwrap_argv(argv, workdir, read_only=read_only, morpheus_home=morpheus_home, bwrap=bwrap_path())
    if unsandboxed_allowed():
        return list(argv)
    raise RuntimeError("no sandbox available")


def self_test(morpheus_home: str | Path, timeout: float = 30.0) -> list[tuple[str, bool, str]]:
    """Run real probes inside the sandbox."""
    if not available():
        return [("backend", False, describe())]
    from .bins import tool_path_env

    work = Path(tempfile.mkdtemp(prefix="selftest-", dir=jobs_tmp_root()))
    results: list[tuple[str, bool, str]] = [("backend", True, describe())]
    try:
        env = {"PATH": tool_path_env(), "HOME": str(work), "TMPDIR": str(work)}

        def run(cmd: str) -> int:
            try:
                return subprocess.run(wrap(["/bin/sh", "-c", cmd], work, morpheus_home=morpheus_home), cwd=work, env=env,
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=timeout).returncode
            except subprocess.TimeoutExpired:
                return -1

        env_file = Path(morpheus_home) / ".env"
        results.append(("deny morpheus .env", run(f"cat {_shq(env_file)}") != 0, str(env_file)))
        cfg = Path.home() / ".config" / "morpheus"
        results.append(("deny ~/.config/morpheus", run(f"ls {_shq(cfg)} || cat {_shq(cfg)}/*") != 0, str(cfg)))
        ssh = Path.home() / ".ssh"
        results.append(("deny ~/.ssh", run(f"ls {_shq(ssh)}") != 0, str(ssh)))
        results.append(("work dir writable", run("echo ok > probe && cat probe") == 0, str(work)))
        if shutil.which("curl", path=env["PATH"]):
            rc = run("curl -s -o /dev/null --max-time 15 https://example.com/")
            results.append(("network", rc == 0, "curl https://example.com" + ("" if rc == 0 else f" rc={rc}")))
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return results


def _shq(p) -> str:
    return "'" + str(p).replace("'", "'\\''") + "'"
