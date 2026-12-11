from __future__ import annotations

import json
import logging
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import events, process, sandbox, tools
from .bins import tool_path_env
from .config import CODE_ROOT, PACKAGE_DIR, PROVIDER_ENV, SECRET_NAME_RE, Settings
from .redact import Redactor
from .state import StateDB
from .validate import ValidationError

log = logging.getLogger("morpheus.jobs")

OUTPUT_TAIL = 512 * 1024
TRUNC_PREFIX = "[…truncated…]\n"
READ_CHUNK = 4 * 1024 * 1024
MAX_LINE = 64 * 1024
KILL_GRACE = 10.0
CLEANUP_TIMEOUT = 120
SHELL_TIMEOUT = 3600
SCRIPT_TIMEOUT = 300
TOOL_TIMEOUT = 3600
LOG_CAP = 64 * 1024 * 1024          # shell/script job log (morpheus.wrap)
LOG_RETENTION_S = 14 * 86400        # job files in state/jobs
FINAL = {"done", "error", "cancelled"}
# secrets/settings each native tool may see (nothing else from .env; never the server API key or user keys)
TOOL_ENV: dict[str, tuple[str, ...]] = {
    "hypnus.discover": PROVIDER_ENV + ("DISCOVER_", "MORPHEUS_NUCLEI", "MORPHEUS_HTTPX", "MORPHEUS_SUBFINDER", "MORPHEUS_DNS",
                                       "MORPHEUS_RDAP"),
    "nmap.scan": (),
    "acunetix.scan": ("ACUNETIX_",),
    "nuclei.scan": ("MORPHEUS_NUCLEI",),
    "http.probe": ("MORPHEUS_HTTPX",),
    "artex.run": ("ARTEX_",),
    "tls.scan": ("MORPHEUS_TLSX",),
    "dns.audit": ("MORPHEUS_DNS",),
    "takeover.check": ("MORPHEUS_NUCLEI", "MORPHEUS_DNS"),
    "content.discovery": ("MORPHEUS_FFUF",),
    "web.screenshot": ("MORPHEUS_HTTPX", "MORPHEUS_SCREENSHOT"),
    "waf.detect": ("MORPHEUS_HTTPX",),
    "scope.enrich": ("MORPHEUS_HTTPX", "MORPHEUS_DNS", "MORPHEUS_RDAP"),
    "web.audit": (),
}
MINIMAL_ENV = ("HOME", "LANG", "TMPDIR")


def minimal_env() -> dict[str, str]:
    env = {k: os.environ[k] for k in MINIMAL_ENV if k in os.environ}
    env["PATH"] = tool_path_env()
    return env


def tool_env(slug: str, settings: Settings) -> dict[str, str]:
    """Environment for a native tool subprocess."""
    env = minimal_env()
    env.update({"PYTHONUNBUFFERED": "1", "PYTHONIOENCODING": "utf-8", "MORPHEUS_HOME": str(settings.home),
                "MORPHEUS_STATE_DIR": str(settings.state_dir)})
    allowed = TOOL_ENV.get(slug, ())
    for k, v in os.environ.items():
        if k.startswith("MORPHEUS_BIN_") or k == "MORPHEUS_BLOCKED_CIDRS" or k in allowed or any(k.startswith(a) for a in allowed if a.endswith("_")) \
                or any(k.startswith(a) for a in allowed if a.startswith("MORPHEUS_")):
            env[k] = v
    return env


def split_secrets(env: dict[str, str]) -> tuple[dict[str, str], dict[str, str]]:
    plain = {k: v for k, v in env.items() if not SECRET_NAME_RE.search(k)}
    secret = {k: v for k, v in env.items() if SECRET_NAME_RE.search(k)}
    return plain, secret


def sandbox_env(workdir: Path) -> dict[str, str]:
    env = minimal_env()
    env.update({"HOME": str(workdir), "TMPDIR": str(workdir) + "/", "PYTHONDONTWRITEBYTECODE": "1"})
    return env


def shell_env(job: dict, settings: Settings, workdir: Path | None = None) -> dict[str, str]:
    """Environment for shell command jobs."""
    env = sandbox_env(workdir) if workdir else minimal_env()
    params = job.get("params") if isinstance(job.get("params"), dict) else {}
    if any(str(k).startswith("zoneapi_") for k in params):
        uk = params.get("zoneapi_user_key") or job.get("user_key")
        if uk:
            env["ZONE_USER_KEY"] = str(uk)
        pid = params.get("zoneapi_project_id") or job.get("project_id")
        if pid:
            env["ZONE_PROJECT_ID"] = str(pid)
        env["ZONE_API_HOST"] = settings.api_url
    return env


def script_env(settings: Settings, user_key: str | None, ctx_file: Path, workdir: Path | None = None) -> dict[str, str]:
    """Scripts get the API URL, the server key and the job's user key (keys via the secrets pipe)."""
    env = sandbox_env(workdir) if workdir else minimal_env()
    env.update({"PYTHONUNBUFFERED": "1", "PYTHONIOENCODING": "utf-8", "MORPHEUS_API_URL": settings.api_url,
                "MORPHEUS_API_KEY": settings.api_key, "ZONE_API_KEY": settings.api_key,
                "ZONE_API_HOST": settings.api_url, "MORPHEUS_SCRIPT_CTX": str(ctx_file)})
    if user_key:
        env["MORPHEUS_USER_KEY"] = user_key
        env["ZONE_USER_KEY"] = user_key
    return env


def tail_text(path: str | Path, limit: int = OUTPUT_TAIL) -> str:
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as f:
            if size > limit:
                f.seek(size - limit)
                data = f.read()
                nl = data.find(b"\n")
                if 0 <= nl < 4096:
                    data = data[nl + 1:]
                return TRUNC_PREFIX + data.decode("utf-8", "replace")
            return f.read().decode("utf-8", "replace")
    except OSError:
        return ""


@dataclass
class Running:
    id: int
    kind: str
    slug: str | None
    job: dict
    user_key: str | None
    log_path: Path
    out_path: Path
    exit_path: Path
    started: float
    timeout: int
    pid: int | None = None
    pgid: int | None = None
    ctime: float | None = None
    proc: subprocess.Popen | None = None
    offset: int = 0
    stop_reason: str | None = None
    term_sent_at: float | None = None
    kill_sent_at: float | None = None
    exited_at: float | None = None
    exit_code: int | None = None
    progress: dict | None = None
    progress_dirty: bool = False
    out_dirty: bool = False
    last_push: float = 0.0
    cleanup_thread: threading.Thread | None = None
    notes: list[str] = field(default_factory=list)
    tool_state: dict = field(default_factory=dict)
    events_path: Path | None = None
    event_offset: int = 0
    workdir: Path | None = None
    tree: set = field(default_factory=set)


class JobManager:
    def __init__(self, settings: Settings, db: StateDB, redactor: Redactor, *, server_id: Any = None,
                 python: str | None = None, on_finished=None):
        self.s = settings
        self.db = db
        self.redact = redactor
        self.server_id = server_id
        self.python = python or sys.executable
        self.on_finished = on_finished
        self.jobs: dict[int, Running] = {}
        self._lock = threading.RLock()

    def running_ids(self) -> list[int]:
        with self._lock:
            return sorted(self.jobs)

    def active_count(self) -> int:
        with self._lock:
            return len(self.jobs)

    def start(self, job: dict) -> None:
        try:
            jid = int(job["id"])
        except (KeyError, TypeError, ValueError):
            log.error("claim returned a job without a valid id: %r", {k: v for k, v in job.items() if k != "user_key"})
            return
        with self._lock:
            if jid in self.jobs:
                log.info("job %s already running - ignoring duplicate claim", jid)
                return
        try:
            self._start(jid, job)
        except Exception as e:
            log.exception("job %s: failed to start", jid)
            self._fail_early(jid, job, f"[morpheus] could not start job: {type(e).__name__}: {e}")

    def cancel(self, job_id: int, reason: str = "cancel") -> bool:
        with self._lock:
            rj = self.jobs.get(int(job_id))
        if not rj:
            return False
        if rj.stop_reason is None:
            log.info("job %s: stopping (%s)", job_id, reason)
            self._request_stop(rj, reason)
        return True

    def tick(self) -> None:
        """Called every ~1 s by the monitor thread."""
        with self._lock:
            jobs = list(self.jobs.values())
        for rj in jobs:
            try:
                self._tick_job(rj)
            except Exception:
                log.exception("job %s: monitor error", rj.id)

    def prune_files(self, older_than_s: float = LOG_RETENTION_S) -> int:
        """Delete job files (logs, outputs, events) older than 14 days, and stale work dirs."""
        cut = time.time() - older_than_s
        with self._lock:
            active = {str(i) for i in self.jobs}
        n = 0
        for d in (self.s.jobs_dir, sandbox.jobs_tmp_root()):
            try:
                entries = list(d.iterdir())
            except OSError:
                continue
            for p in entries:
                jid = p.name.split(".")[0].removeprefix("job-").split("-")[0]
                if jid in active:
                    continue
                try:
                    if p.lstat().st_mtime >= cut:
                        continue
                    if p.is_dir() and not p.is_symlink():
                        shutil.rmtree(p, ignore_errors=True)
                    else:
                        p.unlink()
                    n += 1
                except OSError:
                    continue
        return n

    def _paths(self, jid: int) -> tuple[Path, Path, Path]:
        d = self.s.jobs_dir
        d.mkdir(parents=True, exist_ok=True)
        return d / f"{jid}.log", d / f"{jid}.out", d / f"{jid}.exit"

    def _timeout_for(self, kind: str, job: dict, module=None, params: dict | None = None) -> int:
        t = job.get("timeout_seconds")
        try:
            t = int(t) if t else 0
        except (TypeError, ValueError):
            t = 0
        if t > 0:
            return t
        if kind == "shell":
            return SHELL_TIMEOUT
        if kind == "script":
            try:
                return int((job.get("script") or {}).get("timeout_seconds") or SCRIPT_TIMEOUT)
            except (TypeError, ValueError):
                return SCRIPT_TIMEOUT
        if module is not None:
            try:
                return int(module.default_timeout(params or {}))
            except Exception:
                pass
        return TOOL_TIMEOUT

    def _start(self, jid: int, job: dict) -> None:
        kind = str(job.get("kind") or ("shell" if job.get("command") else "tool")).lower()
        user_key = job.get("user_key") or None
        if user_key:
            self.redact.add(user_key)
        payload = stored_payload(job)
        log_path, out_path, exit_path = self._paths(jid)
        events_path = self.s.jobs_dir / f"{jid}.events"
        prev = self.db.get_job(jid)
        tool_state = {}
        if prev and prev.get("tool_state"):
            try:
                tool_state = json.loads(prev["tool_state"])
            except ValueError:
                tool_state = {}
        if not prev:
            for p in (log_path, out_path, exit_path, events_path):
                try:
                    p.unlink()
                except FileNotFoundError:
                    pass
        else:
            try:
                exit_path.unlink()
            except FileNotFoundError:
                pass

        module = None
        params: dict = {}
        if kind == "tool":
            slug = job.get("tool_slug")
            if slug not in tools.TOOLS:
                raise ValueError(f"unknown tool slug {slug!r}")
            module = tools.load(slug)
            raw = job.get("params") if isinstance(job.get("params"), dict) else {}
            try:
                params = module.validate(raw)
            except ValidationError as e:
                self._fail_early(jid, job, f"[morpheus] invalid parameters for {slug}: {e}", exit_code=2)
                return
        elif kind not in ("shell", "script"):
            raise ValueError(f"unknown job kind {kind!r}")
        elif not sandbox.available() and not sandbox.unsandboxed_allowed():
            self._fail_early(jid, job, f"[morpheus] refused: no sandbox ({sandbox.describe()}); {kind} jobs only run "
                                       f"sandboxed unless {sandbox.UNSANDBOXED_ENV}=1")
            return
        if kind == "shell":
            command = job.get("command")
            if not isinstance(command, str) or not command.strip():
                raise ValueError("shell job without command")

        timeout = self._timeout_for(kind, job, module, params)
        cwd: str | None = str(self.s.state_dir)
        workdir: Path | None = None
        secrets: dict[str, str] = {}
        pass_fds: tuple[int, ...] = ()
        ev_fd: int | None = None
        if kind == "tool":
            job_file = self.s.jobs_dir / f"{jid}.job.json"
            _write_private(job_file, json.dumps({
                "id": jid, "project_id": job.get("project_id"), "run_id": job.get("run_id"),
                "asset_id": job.get("asset_id"), "params": job.get("params") or {}, "timeout_seconds": timeout,
                "tool_slug": job.get("tool_slug"),
            }))
            env, secrets = split_secrets(tool_env(job["tool_slug"], self.s))
            env["MORPHEUS_JOB_FILE"] = str(job_file)
            if tool_state:
                env["MORPHEUS_TOOL_STATE"] = json.dumps(tool_state)
            ev_fd = os.open(events_path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
            env[events.EVENT_FD_ENV] = str(ev_fd)
            pass_fds = (ev_fd,)
            argv = [self.python, "-I", "-X", "utf8", "-u", "-m", tools.module_name(job["tool_slug"])]
            desc = job["tool_slug"]
        elif kind == "script":
            script = job.get("script") or {}
            code = script.get("code")
            if not isinstance(code, str):
                raise ValueError("script job without script.code")
            workdir = make_workdir(jid)
            script_file = workdir / "script.py"
            ctx_file = workdir / "ctx.json"
            _write_private(script_file, code)
            _write_private(ctx_file, json.dumps({
                "job_id": jid, "init_job_id": script.get("init_job_id") or job.get("init_job_id"),
                "project_id": job.get("project_id"), "run_id": job.get("run_id"),
                "server_id": job.get("server_id") or self.server_id,
                "params": job.get("params") if isinstance(job.get("params"), dict) else {},
                "script_name": f"<script {script.get('id', '?')}: {script.get('name', '')}>",
            }))
            env, secrets = split_secrets(script_env(self.s, user_key, ctx_file, workdir))
            env["MORPHEUS_PASS_FDS"] = ""
            py, ro, lists = sandbox_python(self.python)
            argv = self._wrap_argv(sandbox.wrap([py, "-I", "-u", "-m", "morpheus.scriptrunner", str(script_file)],
                                                workdir, read_only=ro, list_dirs=lists, morpheus_home=self.s.home))
            cwd = str(workdir)
            desc = f"script {script.get('id', '?')} {script.get('name', '')}".strip()
        else:  # shell
            workdir = make_workdir(jid)
            command = job["command"]
            env, secrets = split_secrets(shell_env(job, self.s, workdir))
            env.update(secrets)  # ZONE_USER_KEY: shell commands only know env
            secrets = {}
            argv = self._wrap_argv(sandbox.wrap(["/bin/sh", "-c", command], workdir, morpheus_home=self.s.home))
            cwd = str(workdir)
            desc = "shell: " + self.redact(command)[:120]
        env["MORPHEUS_EXIT_FILE"] = str(exit_path)

        with open(log_path, "ab") as f:
            f.write(f"[morpheus] {time.strftime('%Y-%m-%d %H:%M:%S')} starting job {jid} ({desc}), "
                    f"timeout {timeout}s{', resuming' if tool_state else ''}\n".encode())
        try:
            proc = process.spawn(argv, log_path, env, cwd=cwd, pass_fds=pass_fds, secrets=secrets or None)
        finally:
            if ev_fd is not None:
                os.close(ev_fd)
        ctime = process.create_time(proc.pid)
        started = time.time()
        offset = int(prev["log_offset"]) if prev else 0
        ev_offset = int(prev.get("event_offset") or 0) if prev else 0
        self.db.insert_job(jid, kind=kind, tool_slug=job.get("tool_slug"), payload=json.dumps(payload, default=str),
                           user_key=user_key, pid=proc.pid, pgid=proc.pid, create_time=ctime,
                           log_path=str(log_path), out_path=str(out_path), exit_path=str(exit_path),
                           log_offset=offset, event_offset=ev_offset, workdir=str(workdir) if workdir else None,
                           status="running", started=started, timeout_seconds=timeout,
                           tool_state=json.dumps(tool_state) if tool_state else None)
        rj = Running(id=jid, kind=kind, slug=job.get("tool_slug"), job=payload, user_key=user_key,
                     log_path=log_path, out_path=out_path, exit_path=exit_path, started=started, timeout=timeout,
                     pid=proc.pid, pgid=proc.pid, ctime=ctime, proc=proc, offset=offset, tool_state=tool_state,
                     events_path=events_path if kind == "tool" else None, event_offset=ev_offset, workdir=workdir)
        with self._lock:
            self.jobs[jid] = rj
        log.info("job %s started: %s (pid %s, timeout %ss)", jid, desc, proc.pid, timeout)

    def _wrap_argv(self, argv: list[str]) -> list[str]:
        return [self.python, "-I", "-u", "-m", "morpheus.wrap", "--rlimits", "--log-cap", str(LOG_CAP), "--", *argv]

    def _fail_early(self, jid: int, job: dict, message: str, exit_code: int | None = None) -> None:
        log.warning("job %s: %s", jid, message)
        payload = stored_payload(job)
        self.db.insert_job(jid, kind=str(job.get("kind") or "?"), tool_slug=job.get("tool_slug"),
                           payload=json.dumps(payload, default=str), user_key=job.get("user_key"),
                           status="finished", final_status="error", exit_code=exit_code, started=time.time(),
                           finished=time.time(), note=message)
        upd: dict[str, Any] = {"status": "error", "output": self.redact(message) + "\n"}
        if exit_code is not None:
            upd["exit_code"] = exit_code
        self.db.enqueue(jid, "final", f"job/update/{jid}", upd)
        if self.on_finished:
            self.on_finished(jid)

    def recover(self) -> None:
        """Re-attach to jobs that survived a worker restart."""
        for row in self.db.active_jobs():
            jid = row["id"]
            try:
                self._recover_one(row)
            except Exception:
                log.exception("job %s: recovery failed", jid)

    def _recover_one(self, row: dict) -> None:
        jid = row["id"]
        if row.get("user_key"):
            self.redact.add(row["user_key"])
        payload = json.loads(row["payload"]) if row.get("payload") else {}
        tool_state = json.loads(row["tool_state"]) if row.get("tool_state") else {}
        rj = Running(id=jid, kind=row["kind"], slug=row.get("tool_slug"), job=payload, user_key=row.get("user_key"),
                     log_path=Path(row["log_path"] or self._paths(jid)[0]),
                     out_path=Path(row["out_path"] or self._paths(jid)[1]),
                     exit_path=Path(row["exit_path"] or self._paths(jid)[2]),
                     started=row.get("started") or time.time(), timeout=row.get("timeout_seconds") or TOOL_TIMEOUT,
                     pid=row.get("pid"), pgid=row.get("pgid"), ctime=row.get("create_time"),
                     offset=row.get("log_offset") or 0, stop_reason=row.get("stop_reason"),
                     term_sent_at=row.get("term_sent_at"), tool_state=tool_state,
                     events_path=(self.s.jobs_dir / f"{jid}.events") if row["kind"] == "tool" else None,
                     event_offset=row.get("event_offset") or 0,
                     workdir=Path(row["workdir"]) if row.get("workdir") else None)
        if row.get("progress"):
            try:
                rj.progress = json.loads(row["progress"])
            except ValueError:
                pass
        if process.is_alive(rj.pid, rj.ctime):
            log.info("job %s: re-attached to running pid %s", jid, rj.pid)
            self._append_out(rj, "[morpheus] worker restarted - re-attached to running job")
            with self._lock:
                self.jobs[jid] = rj
            return
        # dead: did it finish on its own while we were down?
        code = process.read_exit_file(rj.exit_path)
        if code is None and not rj.stop_reason and rj.kind == "tool" and rj.slug in tools.TOOLS:
            module = tools.load(rj.slug)
            if getattr(module, "RESUMABLE", False) and tool_state:
                log.info("job %s: process gone, resuming %s from saved state", jid, rj.slug)
                self._drain(rj)
                self._append_out(rj, "[morpheus] worker restarted - resuming job from saved state")
                job = dict(payload)
                job["user_key"] = row.get("user_key")
                self.start(job)
                return
        rj.exited_at = time.time()
        rj.exit_code = code
        self._drain(rj)
        if code is None:
            rj.notes.append("[worker restarted] job process was gone after a worker restart")
        with self._lock:
            self.jobs[jid] = rj
        self._finalize(rj)

    def _alive(self, rj: Running) -> bool:
        if rj.proc is not None:
            if rj.proc.poll() is None:
                return True
            if rj.exit_code is None:
                rc = rj.proc.returncode
                rj.exit_code = rc if rc >= 0 else 128 + (-rc)
            return False
        return process.is_alive(rj.pid, rj.ctime)

    def _tick_job(self, rj: Running) -> None:
        now = time.time()
        self._drain(rj)
        self._drain_events(rj)
        if rj.cleanup_thread is not None:
            if not rj.cleanup_thread.is_alive():
                rj.cleanup_thread = None
                self._drain(rj)
                self._finalize(rj)
            return
        if rj.exited_at is None:
            if self._alive(rj):
                rj.tree |= process.descendants(rj.pid)  # remembered: setsid'd children are killed with the job
                if rj.stop_reason is None and now - rj.started > rj.timeout:
                    rj.notes.append(f"[timeout] job exceeded its time limit of {rj.timeout}s")
                    self._request_stop(rj, "timeout")
                elif rj.stop_reason and rj.kill_sent_at is None and rj.term_sent_at and now - rj.term_sent_at > KILL_GRACE:
                    log.warning("job %s: still alive %ss after SIGTERM - SIGKILL", rj.id, int(KILL_GRACE))
                    process.signal_tree(rj.pgid, rj.tree, signal.SIGKILL, rj.pid)
                    rj.kill_sent_at = now
                    self.db.update_job(rj.id, kill_sent_at=now)
                if now - rj.last_push >= self.s.output_push_interval and (rj.out_dirty or rj.progress_dirty):
                    self._push_running(rj)
                return
            # main process exited
            rj.exited_at = now
            if rj.exit_code is None:
                rj.exit_code = process.read_exit_file(rj.exit_path)
            else:
                fc = process.read_exit_file(rj.exit_path)
                if fc is not None:
                    rj.exit_code = fc
            # leftover children (backgrounded or setsid'd by the job) die with the job
            if process.tree_alive(rj.pgid, rj.tree):
                n = process.signal_tree(rj.pgid, rj.tree, signal.SIGKILL)
                if n:
                    rj.notes.append(f"[morpheus] killed {n} process(es) that had left the job's process group")
            self._drain(rj)
            self._drain_events(rj)
            if rj.stop_reason in ("cancel", "timeout") and rj.kind == "tool" and rj.slug in tools.TOOLS:
                module = tools.load(rj.slug)
                if hasattr(module, "cleanup"):
                    rj.cleanup_thread = threading.Thread(target=self._run_cleanup, args=(rj,), daemon=True,
                                                         name=f"cleanup-{rj.id}")
                    rj.cleanup_thread.start()
                    return
            self._finalize(rj)

    def _request_stop(self, rj: Running, reason: str) -> None:
        rj.stop_reason = reason
        rj.term_sent_at = time.time()
        self.db.update_job(rj.id, stop_reason=reason, term_sent_at=rj.term_sent_at)
        self._append_out(rj, f"[morpheus] stopping job ({reason})")
        rj.tree |= process.descendants(rj.pid)
        process.signal_tree(rj.pgid, rj.tree, signal.SIGTERM, rj.pid)

    def _run_cleanup(self, rj: Running) -> None:
        try:
            env, secrets = split_secrets(tool_env(rj.slug, self.s))
            env["MORPHEUS_JOB_FILE"] = str(self.s.jobs_dir / f"{rj.id}.job.json")
            row = self.db.get_job(rj.id) or {}
            env["MORPHEUS_TOOL_STATE"] = row.get("tool_state") or json.dumps(rj.tool_state or {})
            p = process.spawn([self.python, "-I", "-X", "utf8", "-u", "-m", tools.module_name(rj.slug), "--cleanup"],
                              rj.log_path, env, cwd=self.s.state_dir, secrets=secrets or None)
            try:
                p.wait(timeout=CLEANUP_TIMEOUT)
            except subprocess.TimeoutExpired:
                process.signal_group(p.pid, signal.SIGKILL)
                p.wait(timeout=5)
        except Exception:
            log.exception("job %s: cleanup hook failed", rj.id)

    def _drain(self, rj: Running) -> None:
        for _ in range(16):  # bounded work per tick
            try:
                with open(rj.log_path, "rb") as f:
                    f.seek(rj.offset)
                    chunk = f.read(READ_CHUNK)
            except FileNotFoundError:
                return
            if not chunk:
                return
            nl = chunk.rfind(b"\n")
            if nl < 0:
                if len(chunk) < READ_CHUNK and rj.exited_at is None:
                    return  # incomplete line; wait for more
                lines, consumed = [chunk], len(chunk)
            else:
                lines, consumed = chunk[:nl].split(b"\n"), nl + 1
            plain: list[str] = []
            for raw in lines:
                self._handle_line(rj, raw.decode("utf-8", "replace").rstrip("\r"), plain)
            if plain:
                self._append_out(rj, "\n".join(plain))
            rj.offset += consumed
            self.db.update_job(rj.id, log_offset=rj.offset)
            if len(chunk) < READ_CHUNK:
                return

    def _handle_line(self, rj: Running, line: str, plain: list[str]) -> None:
        if len(line) > MAX_LINE:
            line = line[:MAX_LINE] + " […line truncated…]"
        plain.append(self.redact(line))

    def _drain_events(self, rj: Running) -> None:
        if rj.kind != "tool" or rj.events_path is None:
            return
        for _ in range(16):
            try:
                with open(rj.events_path, "rb") as f:
                    f.seek(rj.event_offset)
                    chunk = f.read(READ_CHUNK + events.MAX_EVENT_BYTES)
            except FileNotFoundError:
                return
            nl = chunk.rfind(b"\n")
            if nl < 0:
                if len(chunk) >= READ_CHUNK + events.MAX_EVENT_BYTES:  # a line longer than any valid event
                    self._append_out(rj, "[morpheus] ignored oversized event")
                    rj.event_offset += len(chunk)
                    self.db.update_job(rj.id, event_offset=rj.event_offset)
                    continue
                return
            for raw in chunk[:nl].split(b"\n"):
                line = raw.decode("utf-8", "replace").rstrip("\r")
                if not line:
                    continue
                try:
                    ev = events.parse_line(line)
                except events.EventError as e:
                    self._append_out(rj, f"[morpheus] ignored bad event: {e}")
                    continue
                if ev is None:
                    self._append_out(rj, "[morpheus] ignored non-event line on the event channel")
                    continue
                self._handle_event(rj, ev)
            rj.event_offset += nl + 1
            self.db.update_job(rj.id, event_offset=rj.event_offset)
            if len(chunk) < READ_CHUNK:
                return

    def _handle_event(self, rj: Running, ev: dict) -> None:
        t = ev["type"]
        base = {"project_id": rj.job.get("project_id"), "job_id": rj.id, "run_id": rj.job.get("run_id")}
        if t in ("assets", "findings") and not rj.user_key:
            self._append_out(rj, f"[morpheus] no user key for this job - {t} not uploaded")
            return
        if t == "assets":
            a_chunks = [ev["assets"][i:i + 1000] for i in range(0, len(ev["assets"]), 1000)]
            e_chunks = [ev["edges"][i:i + 2000] for i in range(0, len(ev["edges"]), 2000)]
            for i in range(max(len(a_chunks), len(e_chunks))):
                a = a_chunks[i] if i < len(a_chunks) else []
                e = e_chunks[i] if i < len(e_chunks) else []
                self.db.enqueue(rj.id, "assets", "hacker/assetsBulk", {**base, "assets": a, "edges": e}, True)
        elif t == "findings":
            payload = {**base, "findings": ev["findings"]}
            cl = ev["checklist"]
            if cl.get("id"):
                payload["checklist_id"] = cl["id"]
            else:
                payload["checklist"] = {"name": cl["name"]}
            self.db.enqueue(rj.id, "findings", "hacker/findingsUpsert", payload, True)
        elif t == "progress":
            rj.progress = {k: ev[k] for k in ("stage", "pct", "message", "counts") if k in ev}
            rj.progress_dirty = True
            self.db.update_job(rj.id, progress=json.dumps(rj.progress))
        elif t == "state":
            rj.tool_state = ev["data"]
            self.db.update_job(rj.id, tool_state=json.dumps(ev["data"]))

    def _append_out(self, rj: Running, text: str) -> None:
        try:
            with open(rj.out_path, "a", encoding="utf-8") as f:
                f.write(text + "\n")
            rj.out_dirty = True
        except OSError:
            log.exception("job %s: cannot write output file", rj.id)

    def _push_running(self, rj: Running) -> None:
        upd: dict[str, Any] = {"output": tail_text(rj.out_path)}
        if rj.progress:
            upd["progress"] = rj.progress
        self.db.replace_pending_update(rj.id, upd)
        rj.last_push = time.time()
        rj.out_dirty = rj.progress_dirty = False

    def _finalize(self, rj: Running) -> None:
        if rj.stop_reason == "cancel":
            status = "cancelled"
        elif rj.stop_reason == "timeout":
            status = "error"
        elif rj.exit_code == 0:
            status = "done"
        else:
            status = "error"
        dur = time.time() - rj.started
        notes = list(rj.notes)
        if rj.exit_code is not None and rj.exit_code != 0 and status != "cancelled":
            notes.append(f"[morpheus] exit code {rj.exit_code}")
        notes.append(f"[morpheus] job {status} after {dur:.0f}s")
        self._append_out(rj, "\n".join(notes))
        upd: dict[str, Any] = {"status": status, "output": tail_text(rj.out_path)}
        if rj.exit_code is not None:
            upd["exit_code"] = rj.exit_code
        if rj.progress:
            upd["progress"] = rj.progress
        self.db.drop_pending_updates(rj.id)  # the final update supersedes unsent intermediate ones
        self.db.enqueue(rj.id, "final", f"job/update/{rj.id}", upd)
        self.db.update_job(rj.id, status="finished", final_status=status, exit_code=rj.exit_code,
                           finished=time.time(), note="; ".join(rj.notes) or None)
        with self._lock:
            self.jobs.pop(rj.id, None)
        for p in (self.s.jobs_dir / f"{rj.id}.script.py", self.s.jobs_dir / f"{rj.id}.ctx.json",
                  self.s.jobs_dir / f"{rj.id}.job.json"):
            try:
                p.unlink()
            except FileNotFoundError:
                pass
        if rj.workdir and rj.workdir.is_relative_to(sandbox.jobs_tmp_root()):
            shutil.rmtree(rj.workdir, ignore_errors=True)
        log.info("job %s %s (exit %s, %.0fs)", rj.id, status, rj.exit_code, dur)
        if self.on_finished:
            try:
                self.on_finished(rj.id)
            except Exception:
                log.exception("on_finished callback failed")


def stored_payload(job: dict) -> dict:
    """The job as kept in state/morpheus.db."""
    payload = {k: v for k, v in job.items() if k != "user_key"}
    if isinstance(payload.get("params"), dict):
        payload["params"] = {k: ("[REDACTED]" if str(k).startswith("zoneapi_user") else v)
                             for k, v in payload["params"].items()}
    return payload


def make_workdir(jid: int) -> Path:
    """Fresh private work dir of a sandboxed job (its cwd, HOME and TMPDIR)."""
    return Path(tempfile.mkdtemp(prefix=f"job-{jid}-", dir=sandbox.jobs_tmp_root()))


def sandbox_python(python: str) -> tuple[str, list[str], list[str]]:
    """Interpreter path + read-only paths a sandboxed `python -I -m morpheus.scriptrunner` needs."""
    venv = Path(sys.prefix).resolve()
    py = venv / "bin" / Path(python).name
    if not py.exists():
        py = venv / "bin" / "python"
    base = Path(sys.base_prefix).resolve()  # the interpreter the venv links to (pyenv, uv-managed, system)
    return str(py), [str(venv), str(PACKAGE_DIR)] + ([str(base)] if base != venv else []), [str(CODE_ROOT)]


def _write_private(path: Path, text: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
