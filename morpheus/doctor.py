from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

from . import VERSION_STRING, bins

OK, WARN, FAIL, INFO = "OK", "WARN", "FAIL", "INFO"
COL = {OK: "\033[32m", WARN: "\033[33m", FAIL: "\033[31m", INFO: "\033[36m"}


def _bin_version(path: str, name: str) -> str:
    flag = {"nmap": "--version", "gau": "--version", "uv": "--version"}.get(name, "-version")
    try:
        from .config import SECRET_NAME_RE
        env = {k: v for k, v in os.environ.items() if not SECRET_NAME_RE.search(k)}
        p = subprocess.run([path, flag], capture_output=True, text=True, timeout=15, env=env)
        out = (p.stdout + p.stderr).strip().splitlines()
        for line in out:
            low = line.lower()
            if "version" in low or line.startswith(("Nmap", "uv ")):
                return line.replace("[INF]", "").replace("\x1b[34m", "").replace("\x1b[0m", "").strip()[:60]
        return out[-1][:60] if out else ""
    except Exception as e:
        return f"? ({type(e).__name__})"


def run_doctor(verbose: bool = False) -> int:
    from .config import PROVIDER_ENV, load_settings
    from .update import guard

    rows: list[tuple[str, str, str]] = []

    def add(name: str, status: str, detail: str = ""):
        rows.append((name, status, detail))

    s = load_settings()
    add("version", INFO, f"{VERSION_STRING} (python {sys.version.split()[0]})")
    env_file = s.home / ".env"
    add(".env", OK if env_file.is_file() else WARN, str(env_file) if env_file.is_file() else "missing (env only)")
    if env_file.is_file() and env_file.stat().st_mode & 0o077:
        add(".env permissions", WARN, "readable by others - run: chmod 600 .env")
    add("api config", OK if s.api_url and s.api_key else FAIL,
        s.api_url or "MORPHEUS_API_URL / MORPHEUS_API_KEY missing")

    if s.api_url and s.api_key:
        from .api import ApiClient, ApiError
        api = ApiClient(s.api_url, s.api_key, max_attempts=1)
        try:
            info = api.server_info()
            if isinstance(info, dict) and info.get("id"):
                add("api reachable", OK, f"server #{info['id']} {info.get('name') or ''}".strip())
            else:
                add("api reachable", WARN, "unexpected response from /job/")
        except ApiError as e:
            add("api reachable", FAIL, str(e)[:120])

    try:
        s.ensure_dirs()
        from .state import StateDB
        db = StateDB(s.db_path)
        n = db.outbox_count()
        active = len(db.active_jobs())
        db.close()
        add("state db", OK, f"{s.db_path} (outbox {n}, active jobs {active})")
    except Exception as e:
        add("state db", FAIL, str(e)[:120])
    add("logs", OK if os.access(s.log_dir, os.W_OK) else WARN, str(s.log_dir))

    required = {"subfinder", "dnsx", "httpx", "nmap", "nuclei", "naabu", "katana", "gau", "uv"}
    for name in bins.KNOWN:
        p = bins.find(name)
        if p:
            add(f"bin {name}", OK, f"{p}  {_bin_version(p, name) if verbose or name in ('nmap',) else ''}".strip())
        else:
            add(f"bin {name}", FAIL if name in required else WARN, "not found")
    chrome = bins.find_chrome()
    add("chrome (web.screenshot)", OK if chrome else WARN, chrome or "not found - set MORPHEUS_BIN_CHROME")
    tdir = Path.home() / "nuclei-templates"
    add("nuclei templates", OK if tdir.is_dir() and any(tdir.iterdir()) else WARN,
        str(tdir) if tdir.is_dir() else "missing - run: nuclei -ut (auto-installed on first scan)")
    keys = [k for k in PROVIDER_ENV if os.environ.get(k)]
    add("provider keys", OK if keys else WARN, f"{len(keys)} set: " + ", ".join(k.replace('_API_KEY', '').lower() for k in keys))

    try:
        from .validate import normalize_domain, root_domain
        r = root_domain(normalize_domain("a.b.example.co.uk"))
        add("public suffix list", OK if r == "example.co.uk" else FAIL, f"offline snapshot ({r})")
    except Exception as e:
        add("public suffix list", FAIL, str(e)[:120])

    from .capabilities import acunetix_check, artex_check
    a = acunetix_check(s)
    add("acunetix", OK if a.get("available") else WARN, (s.acunetix_url + " /api/v1/me ") + (
        "authenticated" if a.get("available") else a.get("error", "")))
    ar = artex_check(s)
    if ar.get("available"):
        profs = ar.get("llm_profiles") or []
        add("artex", OK, f"{s.artex_url} login ok, {len(profs)} LLM profile(s): "
            + ", ".join(f"{p['id']}={p.get('model')}" for p in profs[:6]))
    else:
        add("artex", WARN, f"{s.artex_url} {ar.get('error', '')}")

    try:
        from .update.verify import load_public_key
        load_public_key()
        add("release key", OK, "pinned Ed25519 public key loaded")
    except Exception as e:
        add("release key", WARN, f"{type(e).__name__}: {e}")
    priv = Path(os.environ.get("MORPHEUS_RELEASE_KEY") or Path.home() / ".config/morpheus/release_ed25519")
    if priv.is_file():
        try:
            enc = b"ENCRYPTED PRIVATE KEY" in priv.read_bytes()
        except OSError as e:
            enc = None
            add("release signing key", WARN, f"{priv}: {e.strerror}")
        if enc is not None:
            add("release signing key", OK if enc else FAIL,
                f"{priv} encrypted" if enc
                else f"{priv} is a PLAINTEXT private key - run: python -m morpheus.update.sign encrypt {priv}")

    from . import sandbox
    if sandbox.available():
        for name, ok, detail in sandbox.self_test(s.home):
            add(f"sandbox: {name}", OK if ok else (WARN if name == "network" else FAIL), detail)
    elif sandbox.unsandboxed_allowed():
        add("sandbox", WARN, f"{sandbox.describe()}; {sandbox.UNSANDBOXED_ENV}=1: shell and script jobs run "
                             "UNSANDBOXED with the worker user's full access")
    else:
        add("sandbox", WARN if s.shell_jobs else INFO,
            f"{sandbox.describe()}; shell and script jobs are refused")
    try:
        import morpheus as _pkg
        code = Path(_pkg.__file__).resolve().parent.parent
    except Exception:
        code = None
    cur = guard.current_version(s.home)
    if cur and code is not None and code.parent.name == "releases" and code.name != cur:
        add("code location", WARN, f"running releases/{code.name}, current is {cur}")
    st = guard.load_state(s.home).get("status")
    add("release layout", OK if cur else INFO,
        (f"current -> releases/{cur}" if cur else "running from working tree (run scripts/bootstrap.sh)")
        + (f"; last update: {st.get('version')} {st.get('state')}" if st else ""))
    from . import service
    st_, name, detail = service.check(s.home)
    add(name, {"OK": OK, "FAIL": FAIL, "INFO": INFO}.get(st_, WARN), detail)

    from .worker import self_check
    probs = self_check(s)
    add("self-check", OK if not probs else FAIL, "; ".join(probs)[:150] if probs else "all modules import")

    color = sys.stdout.isatty()
    w = max(len(r[0]) for r in rows) + 2
    print(f"{'CHECK':<{w}} STATUS  DETAIL")
    print("-" * (w + 60))
    for name, st_, detail in rows:
        tag = f"{COL[st_]}{st_:<6}\033[0m" if color else f"{st_:<6}"
        print(f"{name:<{w}} {tag}  {detail}")
    fails = sum(1 for r in rows if r[1] == FAIL)
    warns = sum(1 for r in rows if r[1] == WARN)
    print("-" * (w + 60))
    print(f"{'PASS' if not fails else 'FAIL'}: {fails} failure(s), {warns} warning(s)")
    return 1 if fails else 0
