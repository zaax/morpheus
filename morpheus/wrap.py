"""Wrapper for shell command jobs and user scripts."""
from __future__ import annotations

import os
import resource
import select
import signal
import subprocess
import sys
import time

from .process import write_exit_file

FSIZE_LIMIT = 512 * 1024 * 1024
NPROC_HEADROOM = 512
TRUNC_MARKER = "\n[morpheus] log truncated: output beyond {:g} MB is discarded\n"


def _user_process_count() -> int:
    try:
        import psutil
        uid = os.getuid()
        n = 0
        for p in psutil.process_iter(["uids"]):
            u = p.info.get("uids")
            if u is not None and u.real == uid:
                n += 1
        return n
    except Exception:
        return 1024


def rlimits_preexec(nproc: int):
    def apply() -> None:
        resource.setrlimit(resource.RLIMIT_FSIZE, (FSIZE_LIMIT, FSIZE_LIMIT))
        soft, hard = resource.getrlimit(resource.RLIMIT_NPROC)
        cap = nproc if hard == resource.RLIM_INFINITY else min(nproc, hard)
        resource.setrlimit(resource.RLIMIT_NPROC, (cap, hard))
        _, cpu_hard = resource.getrlimit(resource.RLIMIT_CPU)
        resource.setrlimit(resource.RLIMIT_CPU, (cpu_hard, cpu_hard))
        signal.signal(signal.SIGTERM, signal.SIG_DFL)
        signal.signal(signal.SIGINT, signal.SIG_DFL)
        signal.signal(signal.SIGHUP, signal.SIG_DFL)
    return apply


def copy_capped(proc: subprocess.Popen, src: int, dst: int, cap: int) -> int:
    written = 0
    marked = False
    exited_at = None
    quiet = 0
    while True:
        if exited_at is None and proc.poll() is not None:
            exited_at = time.monotonic()
        if exited_at is not None and (quiet >= 2 or time.monotonic() - exited_at > 5):
            break
        try:
            ready, _, _ = select.select([src], [], [], 0.5)
        except InterruptedError:
            continue
        if not ready:
            quiet += 1 if exited_at is not None else 0
            continue
        try:
            data = os.read(src, 65536)
        except InterruptedError:
            continue
        if not data:
            break
        quiet = 0
        part = data[:max(0, cap - written)]
        if part:
            _write_all(dst, part)
            written += len(part)
        if len(part) < len(data) and not marked:
            _write_all(dst, TRUNC_MARKER.format(round(cap / 1048576, 2)).encode())
            marked = True
    return written


def _write_all(fd: int, data: bytes) -> None:
    while data:
        try:
            n = os.write(fd, data)
        except InterruptedError:
            continue
        except OSError:
            return  # log not writable: keep draining so the job does not block
        data = data[n:]


def main(argv: list[str]) -> int:
    rlimits = False
    cap = 0
    while argv and argv[0] != "--":
        a = argv.pop(0)
        if a == "--rlimits":
            rlimits = True
        elif a == "--log-cap" and argv:
            cap = int(argv.pop(0))
        else:
            print(f"[morpheus] wrap: unknown option {a}", file=sys.stderr)
            return 2
    if argv and argv[0] == "--":
        argv = argv[1:]
    if not argv:
        print("usage: python -m morpheus.wrap [--rlimits] [--log-cap N] -- cmd ...", file=sys.stderr)
        return 2
    exit_file = os.environ.pop("MORPHEUS_EXIT_FILE", None)
    pass_fds = tuple(int(x) for x in os.environ.pop("MORPHEUS_PASS_FDS", "").split(",") if x.strip())
    # The whole process group gets the signal from the worker; we only stay alive to record the exit code.
    signal.signal(signal.SIGTERM, lambda *_: None)
    signal.signal(signal.SIGINT, lambda *_: None)
    signal.signal(signal.SIGHUP, lambda *_: None)
    preexec = rlimits_preexec(_user_process_count() + NPROC_HEADROOM) if rlimits else None
    try:
        proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE if cap else None,
                                stderr=subprocess.STDOUT if cap else None, pass_fds=pass_fds, preexec_fn=preexec)
    except OSError as e:
        print(f"[morpheus] cannot start command: {e}", file=sys.stderr)
        write_exit_file(exit_file, 127)
        return 127
    for fd in pass_fds:
        try:
            os.close(fd)
        except OSError:
            pass
    if cap and proc.stdout is not None:
        sys.stdout.flush()
        copy_capped(proc, proc.stdout.fileno(), sys.stdout.fileno(), cap)
        proc.stdout.close()
    while True:
        try:
            rc = proc.wait()
            break
        except InterruptedError:
            continue
    code = rc if rc >= 0 else 128 + (-rc)
    write_exit_file(exit_file, code)
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
