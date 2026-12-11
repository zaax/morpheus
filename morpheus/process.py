from __future__ import annotations

import json
import os
import signal
import subprocess
import time
from pathlib import Path

import psutil

SECRETS_FD_ENV = "MORPHEUS_SECRETS_FD"
MAX_SECRETS = 8192  # fits a pipe buffer, so writing never blocks


def secrets_pipe(secrets: dict[str, str]) -> int:
    """Read end of a pipe that already holds the JSON secrets (write end closed)."""
    data = json.dumps(secrets).encode("utf-8")
    if len(data) > MAX_SECRETS:
        raise ValueError("secrets too large for the secrets pipe")
    r, w = os.pipe()
    try:
        os.write(w, data)
    finally:
        os.close(w)
    return r


def read_secrets(env: dict | None = None) -> dict[str, str]:
    env = os.environ if env is None else env
    raw = env.pop(SECRETS_FD_ENV, None)
    if not raw:
        return {}
    fd = int(raw)
    chunks = []
    try:
        while True:
            b = os.read(fd, 65536)
            if not b:
                break
            chunks.append(b)
    finally:
        os.close(fd)
    data = json.loads(b"".join(chunks) or b"{}")
    return {str(k): str(v) for k, v in data.items()} if isinstance(data, dict) else {}


def spawn(argv: list[str], log_path: Path, env: dict[str, str], cwd: str | Path | None = None,
          pass_fds: tuple[int, ...] = (), secrets: dict[str, str] | None = None) -> subprocess.Popen:
    """Start argv in its own session/process group."""
    log_path.parent.mkdir(parents=True, exist_ok=True)
    fds = list(pass_fds)
    r = None
    if secrets:
        r = secrets_pipe(secrets)
        env = {**env, SECRETS_FD_ENV: str(r)}
        fds.append(r)
        if "MORPHEUS_PASS_FDS" in env:  # morpheus.wrap passes these on to its child
            env["MORPHEUS_PASS_FDS"] = ",".join(x for x in (env["MORPHEUS_PASS_FDS"], str(r)) if x)
    try:
        with open(log_path, "ab", buffering=0) as fh:
            return subprocess.Popen(
                argv,
                stdin=subprocess.DEVNULL,
                stdout=fh,
                stderr=subprocess.STDOUT,
                env=env,
                cwd=str(cwd) if cwd else None,
                start_new_session=True,
                close_fds=True,
                pass_fds=tuple(fds),
            )
    finally:
        if r is not None:
            os.close(r)


def descendants(pid: int | None) -> set[tuple[int, float]]:
    if not pid:
        return set()
    try:
        kids = psutil.Process(pid).children(recursive=True)
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
        return set()
    out = set()
    for k in kids:
        try:
            out.add((k.pid, k.create_time()))
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    return out


def signal_tree(pgid: int | None, tracked: set[tuple[int, float]], sig: int, root: int | None = None) -> int:
    signal_group(pgid, sig)
    targets = set(tracked) | descendants(root)
    n = 0
    me = os.getpid()
    for pid, ct in targets:
        if pid <= 1 or pid == me or not is_alive(pid, ct):
            continue
        try:
            if os.getpgid(pid) == pgid:
                continue  # already got the group signal
        except OSError:
            continue
        try:
            os.kill(pid, sig)
            n += 1
        except (ProcessLookupError, PermissionError):
            pass
    return n


def tree_alive(pgid: int | None, tracked: set[tuple[int, float]]) -> bool:
    return group_alive(pgid) or any(is_alive(pid, ct) for pid, ct in tracked)


def create_time(pid: int) -> float | None:
    try:
        return psutil.Process(pid).create_time()
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
        return None


def is_alive(pid: int | None, ctime: float | None = None) -> bool:
    """True if pid exists, is not a zombie and (if given) has the same create_time (pid reuse safe)."""
    if not pid:
        return False
    try:
        p = psutil.Process(pid)
        if p.status() == psutil.STATUS_ZOMBIE:
            return False
        if ctime is not None and abs(p.create_time() - ctime) > 1.0:
            return False
        return True
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return False


def group_alive(pgid: int | None) -> bool:
    if not pgid:
        return False
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    # killpg(0) succeeds while zombies exist; check for a non-zombie member
    for p in psutil.process_iter(["pid", "status"]):
        try:
            if os.getpgid(p.info["pid"]) == pgid and p.info["status"] != psutil.STATUS_ZOMBIE:
                return True
        except (ProcessLookupError, PermissionError, psutil.Error, OSError):
            continue
    return False


def signal_group(pgid: int | None, sig: int) -> bool:
    if not pgid or pgid <= 1 or pgid == os.getpgrp():
        return False  # never signal our own group or init
    try:
        os.killpg(pgid, sig)
        return True
    except (ProcessLookupError, PermissionError):
        return False


def terminate_group(pgid: int, grace: float = 10.0, proc: subprocess.Popen | None = None) -> None:
    """Blocking SIGTERM -> wait grace -> SIGKILL (used by test-tool and shutdown)."""
    signal_group(pgid, signal.SIGTERM)
    deadline = time.time() + grace
    while time.time() < deadline:
        if proc is not None and proc.poll() is not None and not group_alive(pgid):
            return
        if proc is None and not group_alive(pgid):
            return
        time.sleep(0.2)
    signal_group(pgid, signal.SIGKILL)
    if proc is not None:
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass


def read_exit_file(path: str | Path | None) -> int | None:
    if not path:
        return None
    try:
        return int(Path(path).read_text().strip())
    except (OSError, ValueError):
        return None


def write_exit_file(path: str | None, code: int) -> None:
    if not path:
        return
    tmp = f"{path}.tmp"
    try:
        with open(tmp, "w") as f:
            f.write(str(int(code)))
        os.replace(tmp, path)
    except OSError:
        pass
