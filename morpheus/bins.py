"""Resolve external binaries to absolute paths (shell aliases are never used).

Search order: MORPHEUS_BIN_<NAME>, the directories in MORPHEUS_PATH, PATH, then a few per-platform defaults where
Go and pip-style installers put binaries. Python virtualenvs are skipped: a Python `httpx` CLI is not the
ProjectDiscovery `httpx`.
"""
from __future__ import annotations

import os
import shutil
import sys
from functools import lru_cache
from pathlib import Path

KNOWN = ["subfinder", "dnsx", "naabu", "httpx", "katana", "gau", "nuclei", "nmap", "cdncheck", "tlsx", "ffuf", "uv"]
GO_TOOLS = {"subfinder", "dnsx", "naabu", "httpx", "katana", "gau", "nuclei", "cdncheck", "tlsx", "ffuf"}
CHROME_NAMES = ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "chrome")
CHROME_APPS = ("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
               "/Applications/Chromium.app/Contents/MacOS/Chromium")


class MissingBinary(RuntimeError):
    pass


def default_dirs() -> list[str]:
    home = Path.home()
    dirs = [str(home / "go/bin"), str(home / ".local/bin"), "/usr/local/bin", "/usr/bin", "/bin"]
    if sys.platform.startswith("linux"):
        dirs.insert(1, str(home / ".pdtm/go/bin"))  # pdtm's default install path
    return dirs


def search_dirs() -> list[str]:
    out: list[str] = []
    for part in (os.environ.get("MORPHEUS_PATH", ""), os.environ.get("PATH", "")):
        out += [os.path.expanduser(d) for d in part.split(os.pathsep) if d]
    out += default_dirs()
    seen: set[str] = set()
    return [d for d in out if not (d in seen or seen.add(d))]


def _is_script(path: str) -> bool:
    try:
        with open(path, "rb") as f:
            return f.read(2) == b"#!"
    except OSError:
        return True


@lru_cache(maxsize=None)
def find(name: str) -> str | None:
    override = os.environ.get(f"MORPHEUS_BIN_{name.upper()}")
    if override and os.access(override, os.X_OK):
        return override
    for d in search_dirs():
        if ".venv" in Path(d).parts or "site-packages" in d:
            continue
        found = shutil.which(name, path=d)
        if not found:
            continue
        if name in GO_TOOLS and _is_script(found):
            continue  # e.g. /usr/bin/httpx from python3-httpx: the Go tools are compiled binaries
        return os.path.abspath(found)
    return None


def require(name: str) -> str:
    p = find(name)
    if not p:
        raise MissingBinary(f"required binary '{name}' not found (searched MORPHEUS_PATH, PATH and "
                            f"{', '.join(default_dirs())}; set MORPHEUS_BIN_{name.upper()} to override)")
    return p


def tool_path_env() -> str:
    """PATH for tool subprocesses and sandboxed jobs."""
    return os.pathsep.join(search_dirs())


@lru_cache(maxsize=None)
def find_chrome() -> str | None:
    """Chrome/Chromium for headless screenshots (httpx -system-chrome)."""
    override = os.environ.get("MORPHEUS_BIN_CHROME")
    if override and os.access(override, os.X_OK):
        return override
    for name in CHROME_NAMES:
        for d in search_dirs():
            found = shutil.which(name, path=d)
            if found:
                return os.path.abspath(found)
    for app in CHROME_APPS:
        if os.access(app, os.X_OK):
            return app
    return None
