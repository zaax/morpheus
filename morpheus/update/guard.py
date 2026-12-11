"""Crash-loop guard + release switching (stdlib only, runs first thing at startup)."""
from __future__ import annotations

import json
import os
import shutil
import time
from pathlib import Path

CRASH_WINDOW = 300
MAX_CRASHES = 3
KEEP_RELEASES = 3


def state_path(home: Path) -> Path:
    return home / "state" / "update.json"


def load_state(home: Path) -> dict:
    try:
        return json.loads(state_path(home).read_text())
    except (OSError, ValueError):
        return {}


def save_state(home: Path, st: dict) -> None:
    p = state_path(home)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(st, indent=1))
    os.replace(tmp, p)


def current_version(home: Path) -> str | None:
    link = home / "current"
    try:
        return Path(os.readlink(link)).name
    except OSError:
        return None


def switch_current(home: Path, version: str) -> None:
    """Atomically point <home>/current at releases/<version>."""
    target = Path("releases") / version
    if not (home / target).is_dir():
        raise FileNotFoundError(f"release {version} not installed")
    tmp = home / f".current.tmp.{os.getpid()}"
    try:
        tmp.unlink()
    except FileNotFoundError:
        pass
    os.symlink(target, tmp)
    os.replace(tmp, home / "current")


def rollback(home: Path, st: dict, error: str) -> bool:
    prev = st.get("previous")
    failed = st.get("current")
    if not prev or not (home / "releases" / prev).is_dir():
        st["pending_verify"] = False
        st["status"] = {"version": failed, "state": "failed", "error": f"{error}; no previous release to roll back to"}
        save_state(home, st)
        return False
    switch_current(home, prev)
    st.update({"current": prev, "previous": None, "pending_verify": False, "starts": [], "rolled_back_from": failed,
               "status": {"version": failed, "state": "failed", "error": error}})
    bad = set(st.get("bad_versions") or [])
    if failed:
        bad.add(failed)
    st["bad_versions"] = sorted(bad)
    save_state(home, st)
    return True


def on_startup(home: Path, now: float | None = None) -> str:
    """Record a start of a freshly switched release."""
    st = load_state(home)
    if not st.get("pending_verify"):
        return "ok"
    now = now or time.time()
    if current_version(home) != st.get("current"):
        return "ok"  # someone switched manually
    starts = [t for t in st.get("starts") or [] if now - t < CRASH_WINDOW] + [now]
    st["starts"] = starts
    save_state(home, st)
    crashes = len(starts) - 1
    if crashes >= MAX_CRASHES:
        return "rolled_back" if rollback(home, st, f"crash loop: {crashes} restarts within {CRASH_WINDOW}s") else "ok"
    return "pending"


def mark_ok(home: Path) -> None:
    st = load_state(home)
    if st.get("pending_verify"):
        st["pending_verify"] = False
        st["starts"] = []
        st["status"] = {"version": st.get("current"), "state": "ok", "error": None}
        save_state(home, st)


def self_check_failed(home: Path, error: str) -> bool:
    """Startup self-check failed."""
    st = load_state(home)
    if st.get("pending_verify") and current_version(home) == st.get("current"):
        return rollback(home, st, f"startup self-check failed: {error}")
    return False


def prune(home: Path, keep: int = KEEP_RELEASES) -> list[str]:
    rel = home / "releases"
    if not rel.is_dir():
        return []
    st = load_state(home)
    protect = {current_version(home), st.get("previous"), st.get("current")}

    def vkey(name: str):
        try:
            return tuple(int(x) for x in name.split("."))
        except ValueError:
            return (-1,)

    versions = sorted((d.name for d in rel.iterdir() if d.is_dir() and not d.name.startswith(".")), key=vkey,
                      reverse=True)
    kept, removed = [], []
    for v in versions:
        if v in protect or len(kept) < keep:
            kept.append(v)
        else:
            shutil.rmtree(rel / v, ignore_errors=True)
            removed.append(v)
    for d in rel.iterdir():  # leftovers from interrupted installs
        if d.name.startswith(".tmp-"):
            shutil.rmtree(d, ignore_errors=True)
    return removed
