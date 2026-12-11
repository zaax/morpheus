"""`morpheus setup` and `morpheus acunetix-pin`."""
from __future__ import annotations

import getpass
import os
import re
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlsplit

from .config import PROVIDER_ENV, SECRET_NAME_RE, detect_home

NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")
SAFE_VALUE_RE = re.compile(r"^[A-Za-z0-9_./:@%+,=-]*$")
ARTEX_PROFILE = {"name": "Anthropic Haiku 5.5", "format": "anthropic", "model": "claude-haiku-5-5"}
# provider keys offered in the interactive prompt (the rest via --provider / --set)
PROMPT_PROVIDERS = ("VIRUSTOTAL_API_KEY", "ALIENVAULT_API_KEY", "HACKERTARGET_API_KEY", "LEAKIX_API_KEY",
                    "NETLAS_API_KEY", "CENSYS_PAT")


class SetupError(Exception):
    pass


def is_secret(name: str) -> bool:
    return bool(SECRET_NAME_RE.search(name))


def quote(value: str) -> str:
    if "\n" in value or "\r" in value:
        raise SetupError("values cannot contain newlines")
    if SAFE_VALUE_RE.match(value):
        return value
    if "'" not in value:
        return f"'{value}'"
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _line_name(line: str) -> tuple[str | None, bool]:
    """(variable name, commented) for `NAME=...`, `export NAME=...` or `# NAME=...` lines."""
    m = re.match(r"^\s*(#\s*)?(?:export\s+)?([A-Z][A-Z0-9_]*)\s*=", line)
    if not m:
        return None, False
    return m.group(2), bool(m.group(1))


def _inline_comment(line: str) -> str:
    """Trailing `   # note` of an unquoted assignment, kept when the value is replaced."""
    raw = line.split("=", 1)[1]
    if raw.lstrip().startswith(("'", '"')):
        return ""
    m = re.search(r"(?:^|\s)(#.*)$", raw)
    if not m or not m.group(1)[1:].strip():
        return ""
    pad = raw[: m.start(1)]
    pad = pad[len(pad.rstrip()):] if pad.strip() else pad
    return (pad or "  ") + m.group(1)


def merge_env(text: str, updates: dict[str, str]) -> str:
    lines = text.splitlines()
    pending = dict(updates)
    for i, line in enumerate(lines):  # active assignments first
        name, commented = _line_name(line)
        if name in pending and not commented:
            lines[i] = f"{name}={quote(pending.pop(name))}{_inline_comment(line)}"
    for i, line in enumerate(lines):  # then the first commented template line (`# CENSYS_ORG_ID=`)
        name, commented = _line_name(line)
        if name in pending and commented and line.lstrip("# ").startswith(f"{name}="):
            lines[i] = f"{name}={quote(pending.pop(name))}"
    if pending:
        if lines and lines[-1].strip():
            lines.append("")
        lines += [f"{k}={quote(v)}" for k, v in pending.items()]
    return "\n".join(lines) + "\n"


def read_env(path: Path) -> dict[str, str]:
    from dotenv import dotenv_values

    if not path.is_file():
        return {}
    return {k: v for k, v in dotenv_values(path).items() if v is not None}


def write_env(path: Path, text: str) -> None:
    tmp = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            tmp.unlink()
    os.chmod(path, 0o600)


def provider_var(spec: str) -> str:
    """`virustotal` -> VIRUSTOTAL_API_KEY, `censys` -> CENSYS_PAT, full variable names pass through."""
    s = spec.strip().upper().replace("-", "_")
    if s in PROVIDER_ENV:
        return s
    for cand in (f"{s}_API_KEY", f"{s}_PAT", f"{s}_TOKEN"):
        if cand in PROVIDER_ENV:
            return cand
    raise SetupError(f"unknown provider {spec!r}; known: {', '.join(PROVIDER_ENV)}")


def _stdin_line() -> str:
    line = sys.stdin.readline()
    if not line:
        raise SetupError("expected a value on stdin (flag value '-')")
    return line.rstrip("\r\n")


def _val(v: str | None) -> str | None:
    if v is None:
        return None
    return _stdin_line() if v == "-" else v


def _split_assign(item: str, what: str) -> tuple[str, str]:
    if "=" not in item:
        raise SetupError(f"{what}: expected NAME=VALUE")
    k, v = item.split("=", 1)
    return k.strip(), v


def check_url(name: str, url: str, https_only: bool = False) -> str:
    u = urlsplit(url.strip())
    if u.scheme not in ("http", "https") or not u.hostname:
        raise SetupError(f"{name}: expected an http(s) URL")
    if https_only and u.scheme != "https":
        raise SetupError(f"{name}: must be https://")
    return url.strip().rstrip("/")


def fetch_pin(url: str) -> str:
    from .pinning import fetch_fingerprint

    u = urlsplit(check_url("ACUNETIX_URL", url, https_only=True))
    try:
        return fetch_fingerprint(u.hostname, u.port or 443)
    except OSError as e:
        raise SetupError(f"cannot read the certificate of {u.hostname}:{u.port or 443}: {e}") from None


def ensure_artex_profile(url: str, username: str, password: str, api_key: str, state_dir: Path, out) -> int:
    """Create or update the direct Anthropic Haiku profile in ARTEX (idempotent)."""
    from .artex_client import ArtexClient

    c = ArtexClient(url, password, username or "ARTEX", token_file=state_dir / "artex_token.json")
    profiles = c.profiles()
    match = next((p for p in profiles if str(p.get("format")) == ARTEX_PROFILE["format"]
                  and str(p.get("model")) == ARTEX_PROFILE["model"]), None)
    body = dict(ARTEX_PROFILE, api_key=api_key)
    if match:
        body["id"] = int(match["id"])
        body["name"] = match.get("name") or body["name"]
    res = c.req("POST", "/api/llm/profiles", body=body) or {}
    pid = int(res.get("id") or body.get("id") or 0)
    if pid and not any(p.get("is_default") for p in profiles):
        c.req("POST", "/api/llm/profiles/active", body={"id": pid})
    out(f"ARTEX LLM profile {pid} ({ARTEX_PROFILE['model']}): {'updated' if match else 'created'}")
    return pid


class Prompter:
    def __init__(self, current: dict[str, str]):
        self.current = current

    def ask(self, name: str, label: str, default: str = "", secret: bool | None = None) -> str | None:
        secret = is_secret(name) if secret is None else secret
        have = self.current.get(name, "")
        if secret:
            hint = "set, Enter keeps it" if have else "Enter skips"
            v = getpass.getpass(f"{label} [{hint}]: ")
        else:
            shown = have or default
            v = input(f"{label}{f' [{shown}]' if shown else ''}: ").strip() or (default if not have else "")
        return v or None


def run_setup(args, out=print) -> int:
    home = Path(args.home).expanduser().resolve() if getattr(args, "home", None) else detect_home()
    env_path = home / ".env"
    existing_text = env_path.read_text(encoding="utf-8") if env_path.is_file() else ""
    if not existing_text and (home / ".env.example").is_file():
        existing_text = (home / ".env.example").read_text(encoding="utf-8")
    current = read_env(env_path)
    updates: dict[str, str] = {}

    def put(name: str, value: str | None) -> None:
        if value is None:
            return
        if not NAME_RE.match(name):
            raise SetupError(f"invalid variable name {name!r}")
        updates[name] = value

    try:
        if args.env_file:
            for k, v in read_env(Path(args.env_file).expanduser()).items():
                put(k, v)
        for item in args.set or []:
            k, v = _split_assign(item, "--set")
            put(k, _val(v))
        for item in args.provider or []:
            k, v = _split_assign(item, "--provider")
            put(provider_var(k), _val(v))
        if args.api_url:
            put("MORPHEUS_API_URL", check_url("--api-url", args.api_url))
        put("MORPHEUS_API_KEY", _val(args.api_key))
        put("ARTEX_URL", check_url("--artex-url", args.artex_url) if args.artex_url else None)
        put("ARTEX_USERNAME", args.artex_username)
        put("ARTEX_PASSWORD", _val(args.artex_password))
        put("ACUNETIX_URL", check_url("--acunetix-url", args.acunetix_url, True) if args.acunetix_url else None)
        put("ACUNETIX_API_KEY", _val(args.acunetix_api_key))
        artex_llm_key = _val(args.artex_anthropic_key)

        interactive = not args.non_interactive and sys.stdin.isatty()
        if interactive:
            merged = {**current, **updates}
            p = Prompter(merged)
            out(f"Morpheus setup: {env_path}")
            if "MORPHEUS_API_URL" not in updates:
                v = p.ask("MORPHEUS_API_URL", "Dashboard API URL (from the dashboard operator)")
                put("MORPHEUS_API_URL", check_url("MORPHEUS_API_URL", v) if v else None)
            if "MORPHEUS_API_KEY" not in updates:
                put("MORPHEUS_API_KEY", p.ask("MORPHEUS_API_KEY", "Server API key (dashboard /servers)"))
            if "ARTEX_PASSWORD" not in updates:
                put("ARTEX_PASSWORD", p.ask("ARTEX_PASSWORD", "ARTEX console password"))
            if artex_llm_key is None:
                artex_llm_key = p.ask("_ARTEX_LLM", "Anthropic API key for the ARTEX Haiku profile", secret=True)
            if "ACUNETIX_URL" not in updates:
                v = p.ask("ACUNETIX_URL", "Acunetix URL (https://host:3443)")
                put("ACUNETIX_URL", check_url("ACUNETIX_URL", v, True) if v else None)
            if "ACUNETIX_API_KEY" not in updates:
                put("ACUNETIX_API_KEY", p.ask("ACUNETIX_API_KEY", "Acunetix API key"))
            for name in PROMPT_PROVIDERS:
                if name not in updates:
                    put(name, p.ask(name, name))

        merged = {**current, **updates}
        acu = merged.get("ACUNETIX_URL", "")
        url_changed = "ACUNETIX_URL" in updates and updates["ACUNETIX_URL"] != current.get("ACUNETIX_URL")
        want_pin = args.acunetix_pin or url_changed or not merged.get("ACUNETIX_CERT_SHA256")
        if acu and want_pin and "ACUNETIX_CERT_SHA256" not in updates:
            try:
                fp = fetch_pin(acu)
            except SetupError as e:
                out(f"WARN acunetix pin: {e} (run `morpheus acunetix-pin` once Acunetix is reachable)")
            else:
                old = (merged.get("ACUNETIX_CERT_SHA256") or "").lower().replace(":", "")
                if old and old != fp and not args.force:
                    out(f"WARN acunetix certificate changed: stored {old}, server {fp}; "
                        "keeping the stored pin (verify it, then rerun with --acunetix-pin --force)")
                else:
                    put("ACUNETIX_CERT_SHA256", fp)
    except (SetupError, EOFError, KeyboardInterrupt) as e:
        out(f"setup: {e or 'aborted'}")
        return 2

    changed = {k: v for k, v in updates.items() if current.get(k) != v}
    if changed or not env_path.is_file():
        write_env(env_path, merge_env(existing_text, changed))
    elif env_path.stat().st_mode & 0o077:
        os.chmod(env_path, 0o600)
    for k in updates:
        if k not in changed:
            out(f"unchanged {k}")
    for k, v in changed.items():
        out(f"set {k}" + (" (secret, not shown)" if is_secret(k) else f"={v}"))
    out(f"wrote {env_path} (mode 600)" if changed else f"{env_path}: no changes")
    merged = {**current, **updates}
    if "ARTEX_PASSWORD" in changed:  # a stale login back-off would block the new password for 30 minutes
        tok = Path(merged.get("MORPHEUS_STATE_DIR") or home / "state") / "artex_token.json"
        if not tok.is_absolute():
            tok = home / tok
        tok.unlink(missing_ok=True)

    state_dir = Path(merged.get("MORPHEUS_STATE_DIR") or home / "state")
    state_dir = state_dir if state_dir.is_absolute() else home / state_dir
    if artex_llm_key:
        try:
            ensure_artex_profile(merged.get("ARTEX_URL") or "http://127.0.0.1:8787", merged.get("ARTEX_USERNAME", ""),
                                 merged.get("ARTEX_PASSWORD", ""), artex_llm_key, state_dir, out)
        except Exception as e:  # ARTEX errors never carry the key
            out(f"WARN ARTEX profile: {type(e).__name__}: {e}")
    missing = [k for k in ("MORPHEUS_API_URL", "MORPHEUS_API_KEY") if not merged.get(k)]
    if missing:
        out("missing: " + ", ".join(missing))

    rc = 0
    if args.install_service:
        if missing:
            out("--install-service needs MORPHEUS_API_URL and MORPHEUS_API_KEY")
            return 1
        rc = install_service(home, out)
        if rc:
            return rc
    if not args.no_doctor:
        rc = subprocess.run([sys.executable, "-I", "-m", "morpheus", "doctor"],
                            env={**os.environ, "MORPHEUS_HOME": str(home)}).returncode
    return rc


def install_service(home: Path, out) -> int:
    from . import service

    if not (home / "current" / ".venv" / "bin" / "python").exists():
        out("no release installed: running scripts/bootstrap.sh")
        p = subprocess.run(["sh", str(home / "scripts" / "bootstrap.sh")], cwd=home)
        if p.returncode:
            out("bootstrap failed")
            return p.returncode
    try:
        return service.install(home, out)
    except service.ServiceError as e:
        out(f"service: {e}")
        return 1


def run_acunetix_pin(args, out=print) -> int:
    home = Path(args.home).expanduser().resolve() if getattr(args, "home", None) else detect_home()
    env_path = home / ".env"
    current = read_env(env_path)
    url = args.url or current.get("ACUNETIX_URL") or ""
    if not url:
        out("no Acunetix URL: pass --url https://host:3443 or set ACUNETIX_URL")
        return 2
    try:
        fp = fetch_pin(url)
    except SetupError as e:
        out(str(e))
        return 1
    out(f"ACUNETIX_CERT_SHA256={fp}")
    if args.print_only:
        return 0
    old = (current.get("ACUNETIX_CERT_SHA256") or "").lower().replace(":", "")
    if old == fp and (not args.url or current.get("ACUNETIX_URL") == url.rstrip("/")):
        out("unchanged")
        return 0
    if old and old != fp and not args.force:
        out(f"stored pin differs ({old}); verify the new certificate, then rerun with --force")
        return 1
    updates = {"ACUNETIX_CERT_SHA256": fp}
    if args.url:
        updates["ACUNETIX_URL"] = check_url("--url", args.url, True)
    text = env_path.read_text(encoding="utf-8") if env_path.is_file() else ""
    write_env(env_path, merge_env(text, updates))
    out(f"wrote {env_path} (mode 600)")
    return 0


def add_parsers(sub) -> None:
    p = sub.add_parser("setup", help="write/merge .env (prompts on a terminal), optionally install the service, run doctor",
                       description="Secrets are never printed. A value of '-' reads one line from stdin.")
    p.add_argument("--api-url", help="dashboard API base URL, e.g. https://api.example.com")
    p.add_argument("--api-key", help="server API key from the dashboard /servers page ('-' = stdin)")
    p.add_argument("--artex-url", help="ARTEX console URL (default http://127.0.0.1:8787)")
    p.add_argument("--artex-username", help="ARTEX username (always ARTEX)")
    p.add_argument("--artex-password", help="ARTEX console password ('-' = stdin)")
    p.add_argument("--artex-anthropic-key",
                   help="create/update the ARTEX 'Anthropic Haiku 5.5' LLM profile with this key ('-' = stdin; "
                        "stored in ARTEX, not in .env)")
    p.add_argument("--acunetix-url", help="https://host:3443")
    p.add_argument("--acunetix-api-key", help="Acunetix API key ('-' = stdin)")
    p.add_argument("--acunetix-pin", action="store_true", help="(re)read the Acunetix certificate fingerprint")
    p.add_argument("--force", action="store_true", help="replace a changed Acunetix pin")
    p.add_argument("--provider", action="append", metavar="NAME=KEY",
                   help="subfinder provider key, e.g. virustotal=KEY or CENSYS_PAT=- (repeatable)")
    p.add_argument("--set", action="append", metavar="NAME=VALUE", help="any .env variable (repeatable)")
    p.add_argument("--env-file", help="merge NAME=VALUE lines from this file")
    p.add_argument("--non-interactive", "-y", action="store_true", help="never prompt")
    p.add_argument("--install-service", action="store_true",
                   help="run scripts/bootstrap.sh (if no release yet) and install the service (launchd on macOS, "
                        "systemd --user on Linux, else foreground instructions)")
    p.add_argument("--no-doctor", action="store_true", help="skip `morpheus doctor` at the end")
    p.add_argument("--home", help=argparse_suppress())
    p.set_defaults(fn=lambda a: run_setup(a))

    p = sub.add_parser("acunetix-pin", help="read the Acunetix certificate SHA-256 and store ACUNETIX_CERT_SHA256")
    p.add_argument("--url", help="https://host:3443 (default ACUNETIX_URL from .env; stored when given)")
    p.add_argument("--print-only", action="store_true", help="print the fingerprint, do not write .env")
    p.add_argument("--force", action="store_true", help="replace a stored pin that differs")
    p.add_argument("--home", help=argparse_suppress())
    p.set_defaults(fn=lambda a: run_acunetix_pin(a))


def argparse_suppress():
    import argparse

    return argparse.SUPPRESS
