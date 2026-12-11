"""Child-side tool framework."""
from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import threading
import time
import traceback
from collections import deque
from types import ModuleType
from typing import Any, Callable, Iterable

from .. import events
from ..config import SECRET_NAME_RE
from ..process import read_secrets, write_exit_file
from ..redact import Redactor
from ..validate import ValidationError

ASSET_BATCH = 500
EDGE_BATCH = 2000
FLUSH_SECONDS = 10.0
FINDINGS_BATCH = 100
STATUS_RANK = {"unverified": 0, "active": 1, "verified": 2, "inactive": -1}

EXIT_INVALID_PARAMS = 2
EXIT_STOPPED = 143


class JobStopped(Exception):
    """Raised in the tool when the worker sends SIGTERM (cancel / timeout)."""


class ToolContext:
    def __init__(self, job: dict, params: dict, state: dict | None = None):
        self.job = job
        self.params = params
        self.job_id = job.get("id")
        self.project_id = job.get("project_id")
        self.run_id = job.get("run_id")
        self.asset_id = job.get("asset_id")
        self.state: dict = dict(state or {})
        self.stopped = threading.Event()
        self.redact = Redactor()
        self._lock = threading.RLock()
        self._assets: dict[tuple[str, str], dict] = {}
        self._edges: dict[tuple, dict] = {}
        self._last_flush = time.monotonic()
        self.counts: dict[str, int] = {}
        self._seen: set[tuple[str, str]] = set()
        self._children: list[subprocess.Popen] = []

    def log(self, msg: str) -> None:
        msg = str(msg).replace("\r", "\\r").replace("\n", "\\n")  # one log line per call, whatever msg contains
        print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)

    def progress(self, stage: str, pct: int | float | None = None, message: str | None = None,
                 counts: dict | None = None) -> None:
        data: dict[str, Any] = {"stage": stage}
        if pct is not None:
            data["pct"] = int(max(0, min(100, pct)))
        if message:
            data["message"] = message
        data["counts"] = dict(counts if counts is not None else self.counts)
        events.emit("progress", **data)

    def save_state(self, **kv: Any) -> None:
        self.state.update(kv)
        events.emit("state", data=self.state)

    def asset(self, type_: str, value: str, *, status: str | None = None, tags: Iterable[str] | None = None,
              metadata: dict | None = None, description: str | None = None, source: str | None = None) -> dict:
        key = (type_, value)
        with self._lock:
            a = self._assets.get(key)
            if a is None:
                a = {"type": type_, "value": value}
                self._assets[key] = a
                if key not in self._seen:
                    self._seen.add(key)
                    self.counts[type_] = self.counts.get(type_, 0) + 1
            if status == "inactive":  # explicit: only replaces "nothing known yet", never a positive status
                if a.get("status") in (None, "unverified", "inactive"):
                    a["status"] = status
            elif status and STATUS_RANK.get(status, 0) >= STATUS_RANK.get(a.get("status", "unverified"), 0):
                a["status"] = status
            if tags:
                a["tags"] = sorted(set(a.get("tags", [])) | set(tags))
            if metadata:
                md = a.setdefault("metadata", {})
                md.update({k: v for k, v in metadata.items() if v not in (None, "", [], {})})
            if description:
                a["description"] = description
            if source and "source" not in a:
                a["source"] = source
            self._maybe_flush()
            return a

    def edge(self, src: tuple[str, str], dst: tuple[str, str], rel: str) -> None:
        key = (src, dst, rel)
        with self._lock:
            if key not in self._edges:
                self._edges[key] = {"src": {"type": src[0], "value": src[1]},
                                    "dst": {"type": dst[0], "value": dst[1]}, "rel": rel}
            self._maybe_flush()

    def seen(self, type_: str, value: str) -> bool:
        return (type_, value) in self._seen

    def _maybe_flush(self) -> None:
        if (len(self._assets) >= ASSET_BATCH or len(self._edges) >= EDGE_BATCH
                or time.monotonic() - self._last_flush >= FLUSH_SECONDS):
            self.flush()

    def flush(self) -> None:
        with self._lock:
            self._last_flush = time.monotonic()
            if not self._assets and not self._edges:
                return
            assets = list(self._assets.values())
            edges = list(self._edges.values())
            self._assets.clear()
            self._edges.clear()
        for i in range(0, max(len(assets), 1), ASSET_BATCH):
            chunk_a = assets[i:i + ASSET_BATCH]
            chunk_e = edges[:EDGE_BATCH] if i == 0 else []
            if chunk_a or chunk_e:
                events.emit("assets", assets=chunk_a, edges=chunk_e)
        rest = edges[EDGE_BATCH:]
        for i in range(0, len(rest), EDGE_BATCH):
            events.emit("assets", assets=[], edges=rest[i:i + EDGE_BATCH])

    def findings(self, checklist_name: str, findings: list[dict]) -> None:
        self.flush()  # assets first so asset_refs can resolve to existing assets
        for i in range(0, len(findings), FINDINGS_BATCH):
            events.emit("findings", checklist={"name": checklist_name}, findings=findings[i:i + FINDINGS_BATCH])
        self.counts["findings"] = self.counts.get("findings", 0) + len(findings)

    def check_stop(self) -> None:
        if self.stopped.is_set():
            raise JobStopped()

    def run_lines(self, argv: list[str], *, timeout: float, on_line: Callable[[str], None],
                  stdin_data: str | None = None, env: dict | None = None, label: str | None = None,
                  cwd: str | None = None, on_stderr: Callable[[str], None] | None = None) -> int:
        """Run an external binary (argv list, no shell), call on_line for each stdout line."""
        label = label or os.path.basename(argv[0])
        stderr_tail: deque[str] = deque(maxlen=50)
        proc = subprocess.Popen(
            argv, stdin=subprocess.PIPE if stdin_data is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env or child_env(), cwd=cwd,
            text=True, encoding="utf-8", errors="replace", bufsize=1,
        )
        self._children.append(proc)

        def _stderr():
            assert proc.stderr is not None
            for ln in proc.stderr:
                stderr_tail.append(ln.rstrip("\n"))
                if on_stderr:
                    try:
                        on_stderr(ln.rstrip("\n"))
                    except Exception:
                        pass

        t_err = threading.Thread(target=_stderr, daemon=True)
        t_err.start()
        if stdin_data is not None:
            def _stdin():
                try:
                    assert proc.stdin is not None
                    proc.stdin.write(stdin_data)
                    proc.stdin.close()
                except (BrokenPipeError, OSError):
                    pass
            threading.Thread(target=_stdin, daemon=True).start()

        killed = threading.Event()

        def _watch():
            deadline = time.monotonic() + timeout
            while proc.poll() is None:
                if time.monotonic() > deadline or self.stopped.is_set():
                    killed.set()
                    proc.terminate()
                    try:
                        proc.wait(5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                    return
                time.sleep(0.25)

        threading.Thread(target=_watch, daemon=True).start()
        assert proc.stdout is not None
        try:
            for line in proc.stdout:
                line = line.strip()
                if line:
                    try:
                        on_line(line)
                    except JobStopped:
                        raise
                    except Exception as e:  # a bad line must not kill the job
                        self.log(f"[{label}] could not handle output line: {e}")
        finally:
            try:
                rc = proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                rc = proc.wait()
            t_err.join(timeout=2)
            if proc in self._children:
                self._children.remove(proc)
        self.check_stop()
        if killed.is_set():
            self.log(f"[{label}] stopped after {int(timeout)}s time limit")
            return -9
        if rc != 0:
            tail = "\n".join(stderr_tail)[-2000:]
            self.log(f"[{label}] exited with code {rc}" + (f":\n{self.redact(tail)}" if tail else ""))
        return rc

    def run_jsonl(self, argv: list[str], *, timeout: float, on_item: Callable[[dict], None], **kw) -> int:
        def _on_line(line: str):
            if not line.startswith("{"):
                return
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                return
            if isinstance(item, dict):
                on_item(item)

        return self.run_lines(argv, timeout=timeout, on_line=_on_line, **kw)

    def kill_children(self) -> None:
        for p in list(self._children):
            try:
                p.kill()
            except OSError:
                pass


def child_env() -> dict[str, str]:
    """Environment for external binaries."""
    return {k: v for k, v in os.environ.items() if not SECRET_NAME_RE.search(k)}


def load_job() -> tuple[dict, dict]:
    path = os.environ.get("MORPHEUS_JOB_FILE")
    job: dict = {}
    if path:
        with open(path) as f:
            job = json.load(f)
    state = {}
    raw = os.environ.get("MORPHEUS_TOOL_STATE")
    if raw:
        try:
            state = json.loads(raw)
        except json.JSONDecodeError:
            state = {}
    return job, state


def run_cli(module: ModuleType, argv: list[str] | None = None) -> None:
    code = _run_cli(module, sys.argv[1:] if argv is None else argv)
    sys.stdout.flush()
    sys.exit(code)


def _run_cli(module: ModuleType, argv: list[str]) -> int:
    exit_file = os.environ.get("MORPHEUS_EXIT_FILE")
    code = 1
    ctx: ToolContext | None = None
    try:
        os.environ.update(read_secrets())
        job, state = load_job()
        raw_params = job.get("params") or {}
        if not isinstance(raw_params, dict):
            raw_params = {}
        if "--cleanup" in argv:
            ctx = ToolContext(job, raw_params, state)
            fn = getattr(module, "cleanup", None)
            if fn:
                fn(ctx)
            code = 0
            return code
        try:
            params = module.validate(raw_params)
        except ValidationError as e:
            print(f"[morpheus] invalid parameters for {module.SLUG}: {e}", flush=True)
            code = EXIT_INVALID_PARAMS
            return code
        ctx = ToolContext(job, params, state)

        def _on_term(signum, frame):
            if not ctx.stopped.is_set():
                ctx.stopped.set()
                raise JobStopped()

        signal.signal(signal.SIGTERM, _on_term)
        signal.signal(signal.SIGINT, _on_term)
        rc = module.run(ctx)
        ctx.flush()
        code = int(rc or 0)
    except JobStopped:
        print("[morpheus] job stopped (cancel or time limit)", flush=True)
        code = EXIT_STOPPED
    except Exception as e:
        traceback.print_exc()
        print(f"[morpheus] tool failed: {type(e).__name__}: {e}", flush=True)
        code = 1
    finally:
        if ctx is not None and "--cleanup" not in argv:
            try:
                ctx.flush()
            except Exception:
                pass
            ctx.kill_children()
        sys.stdout.flush()
        if "--cleanup" not in argv:
            write_exit_file(exit_file, code)
    return code
