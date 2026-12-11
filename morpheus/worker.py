from __future__ import annotations

import logging
import os
import signal
import threading
import time
from typing import Callable

from . import VERSION_STRING, tools
from .api import ApiClient, ApiError
from .capabilities import Capabilities
from .config import Settings, secret_values
from .jobs import JobManager
from .outbox import flush_once
from .redact import Redactor
from .state import StateDB
from .update import guard
from .update.updater import Updater

log = logging.getLogger("morpheus")

EXIT_WATCHDOG = 70


class Worker:
    def __init__(self, settings: Settings, *, api: ApiClient | None = None, redactor: Redactor | None = None,
                 capabilities: Capabilities | None = None, updater: Updater | None = None):
        self.s = settings
        settings.ensure_dirs()
        self.redact = redactor or Redactor(secret_values())
        self.redact.add(settings.api_key)
        self.db = StateDB(settings.db_path)
        self.api = api or ApiClient(settings.api_url, settings.api_key)
        self.caps = capabilities or Capabilities(settings)
        self.updater = updater or Updater(settings.home)
        self.stop = threading.Event()
        self.wake = threading.Event()
        self.exit_code = 0
        self.beats: dict[str, float] = {}
        self.server_id = self.db.kv_get("server_id")
        self.jobs = JobManager(settings, self.db, self.redact, server_id=self.server_id,
                               on_finished=lambda _id: self.wake.set())
        self.threads: list[threading.Thread] = []
        self.update_in_progress = False
        self.last_heartbeat_ok = 0.0
        self.started_at = time.time()
        self._verified_startup = False

    def beat(self, name: str) -> None:
        self.beats[name] = time.monotonic()

    def supervised(self, name: str, fn: Callable[[], None], interval: float) -> threading.Thread:
        def loop():
            failures = 0
            while not self.stop.is_set():
                self.beat(name)
                try:
                    fn()
                    failures = 0
                    wait = interval
                except Exception:
                    failures += 1
                    wait = min(60.0, 2.0 ** min(failures, 6))
                    log.exception("%s loop crashed (failure %d) - restarting in %.0fs", name, failures, wait)
                self.stop.wait(wait)

        t = threading.Thread(target=loop, name=name, daemon=True)
        t.start()
        self.threads.append(t)
        return t

    def watchdog(self) -> None:
        limit = self.s.stall_timeout
        while not self.stop.wait(5):
            now = time.monotonic()
            for name in ("main", "monitor"):
                last = self.beats.get(name)
                if last is not None and now - last > limit:
                    log.critical("watchdog: %s loop stalled for %.0fs - exiting so the service manager restarts us", name,
                                 now - last)
                    logging.shutdown()
                    os._exit(EXIT_WATCHDOG)

    def monitor_tick(self) -> None:
        self.jobs.tick()

    def outbox_tick(self) -> None:
        flush_once(self.db, self.api)
        self.db.forget_user_keys()

    def housekeeping_tick(self) -> None:
        self.db.purge_finished()
        n = self.jobs.prune_files()
        if n:
            log.info("housekeeping: removed %d job file(s) older than 14 days", n)

    def heartbeat_tick(self) -> None:
        caps = self.caps.snapshot()
        if self.updater.status:
            caps["update_status"] = self.updater.status
        running = self.jobs.running_ids()
        try:
            res = self.api.heartbeat(running, self.s.capacity, caps)
        except ApiError as e:
            log.warning("heartbeat failed: %s", e)
            return
        self.last_heartbeat_ok = time.time()
        if not self._verified_startup:
            self._verified_startup = True
            guard.mark_ok(self.s.home)
            st = guard.load_state(self.s.home).get("status")
            if st:
                self.updater.status = st
        for jid in res.get("cancel") or []:
            try:
                jid = int(jid)
            except (TypeError, ValueError):
                continue
            if not self.jobs.cancel(jid, "cancel"):
                log.debug("cancel for unknown job %s", jid)
        if self.s.update_enabled and res.get("update"):
            self.updater.consider(res["update"])

    def claim_tick(self) -> None:
        if self.updater.offer is not None or self.update_in_progress:
            if self.jobs.active_count() == 0 and not self.update_in_progress:
                self._start_update()
            return
        free = self.s.capacity - self.jobs.active_count()
        if free <= 0:
            return
        try:
            jobs = self.api.claim(free, self.caps.tools(), self.caps.shell())
        except ApiError as e:
            log.warning("claim failed: %s", e)
            return
        for job in jobs[:free]:
            self.jobs.start(job)
        if len(jobs) > free:  # should never happen; report so they are not stuck as running
            for job in jobs[free:]:
                log.error("server returned more jobs than requested: %s", job.get("id"))
                self.jobs._fail_early(int(job["id"]), job, "[morpheus] claimed beyond capacity - rejected")

    def _start_update(self) -> None:
        self.update_in_progress = True

        def run():
            try:
                if self.updater.apply():
                    log.info("update installed - exiting for restart")
                    self.exit_code = 0
                    self.stop.set()
            except Exception:
                log.exception("update failed")
            finally:
                self.update_in_progress = False

        threading.Thread(target=run, name="update", daemon=True).start()

    def _signals(self) -> None:
        def handler(signum, frame):
            log.info("received %s - shutting down (running jobs keep running and are re-attached on start)",
                     signal.Signals(signum).name)
            self.stop.set()
            self.wake.set()

        signal.signal(signal.SIGTERM, handler)
        signal.signal(signal.SIGINT, handler)

    def _server_info(self) -> None:
        try:
            info = self.api.server_info()
            if isinstance(info, dict) and info.get("id"):
                self.server_id = info["id"]
                self.jobs.server_id = info["id"]
                self.db.kv_set("server_id", info["id"])
                log.info("connected to %s as server #%s %s", self.s.api_url, info["id"], info.get("name") or "")
        except ApiError as e:
            log.warning("server info unavailable (%s) - continuing", e)

    def run(self, install_signals: bool = True) -> int:
        if install_signals:
            self._signals()
        log.info("%s starting (capacity %d, home %s)", VERSION_STRING, self.s.capacity, self.s.home)
        self._server_info()
        self.jobs.recover()
        self.beat("main")
        self.beat("monitor")
        self.supervised("monitor", self.monitor_tick, 1.0)
        self.supervised("outbox", self.outbox_tick, 2.0)
        self.supervised("heartbeat", self.heartbeat_tick, float(self.s.heartbeat_interval))
        self.supervised("housekeeping", self.housekeeping_tick, 3600.0)
        threading.Thread(target=self.watchdog, name="watchdog", daemon=True).start()
        log.info("waiting for jobs (tools: %s)", ", ".join(self.caps.tools()) or "-")
        failures = 0
        while not self.stop.is_set():
            self.beat("main")
            try:
                self.claim_tick()
                failures = 0
            except Exception:
                failures += 1
                log.exception("main loop error (failure %d)", failures)
            self.wake.wait(self.s.poll_interval if failures == 0 else min(60, 2 ** failures))
            self.wake.clear()
        self._shutdown()
        return self.exit_code

    def _shutdown(self) -> None:
        # last chance to deliver queued results (bounded)
        deadline = time.time() + 10
        while time.time() < deadline and self.db.outbox_count():
            sent, failed = flush_once(self.db, self.api)
            if failed and not sent:
                break
        log.info("stopped (%d job(s) left running, %d queued update(s))", self.jobs.active_count(),
                 self.db.outbox_count())


def self_check(settings: Settings) -> list[str]:
    """Startup self-check (also used by the updater on a fresh release)."""
    problems = []
    if not settings.api_url:
        problems.append("MORPHEUS_API_URL not set")
    if not settings.api_key:
        problems.append("MORPHEUS_API_KEY not set")
    try:
        settings.ensure_dirs()
        db = StateDB(settings.db_path)
        db.kv_get("x")
        db.close()
    except Exception as e:
        problems.append(f"state db: {e}")
    for slug in tools.slugs():
        try:
            tools.load(slug)
        except Exception as e:
            problems.append(f"tool {slug}: {type(e).__name__}: {e}")
    try:
        from . import scriptrunner  # noqa: F401
        from .scriptapi import zoneapi  # noqa: F401
    except Exception as e:
        problems.append(f"script runtime: {e}")
    return problems
