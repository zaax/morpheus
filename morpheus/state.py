"""Local state in SQLite (state/morpheus.db)."""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS jobs (
    id INTEGER PRIMARY KEY,           -- server job id
    kind TEXT NOT NULL,
    tool_slug TEXT,
    payload TEXT NOT NULL,            -- job JSON without user_key
    user_key TEXT,                    -- needed to flush data after a restart; NULLed once finished + drained
    pid INTEGER, pgid INTEGER, create_time REAL,
    log_path TEXT, out_path TEXT, exit_path TEXT,
    log_offset INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'starting',   -- starting|running|finished
    final_status TEXT, exit_code INTEGER, note TEXT,
    started REAL, finished REAL,
    timeout_seconds INTEGER,
    stop_reason TEXT,                 -- cancel|timeout|shutdown
    term_sent_at REAL, kill_sent_at REAL,
    tool_state TEXT,                  -- JSON from "state" events (e.g. acunetix scan id)
    progress TEXT,
    event_offset INTEGER NOT NULL DEFAULT 0,   -- read position in state/jobs/<id>.events (tools)
    workdir TEXT                      -- per-job work dir of sandboxed jobs
);
CREATE TABLE IF NOT EXISTS outbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id INTEGER NOT NULL,
    kind TEXT NOT NULL,               -- update|final|assets|findings
    path TEXT NOT NULL,
    payload TEXT NOT NULL,
    needs_user_key INTEGER NOT NULL DEFAULT 0,
    attempts INTEGER NOT NULL DEFAULT 0,
    next_at REAL NOT NULL DEFAULT 0,
    created REAL NOT NULL,
    last_error TEXT
);
CREATE INDEX IF NOT EXISTS outbox_job ON outbox(job_id, id);
CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL);
"""

JOB_COLUMNS = {
    "kind", "tool_slug", "payload", "user_key", "pid", "pgid", "create_time", "log_path", "out_path", "exit_path",
    "log_offset", "status", "final_status", "exit_code", "note", "started", "finished", "timeout_seconds",
    "stop_reason", "term_sent_at", "kill_sent_at", "tool_state", "progress", "event_offset", "workdir",
}
MIGRATIONS = {  # columns added after the first release: name -> DDL
    "event_offset": "ALTER TABLE jobs ADD COLUMN event_offset INTEGER NOT NULL DEFAULT 0",
    "workdir": "ALTER TABLE jobs ADD COLUMN workdir TEXT",
}


class StateDB:
    def __init__(self, path: Path | str):
        self.path = str(path)
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.path, check_same_thread=False, timeout=30, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.executescript(SCHEMA)
            have = {r[1] for r in self._conn.execute("PRAGMA table_info(jobs)")}
            for col, ddl in MIGRATIONS.items():
                if col not in have:
                    self._conn.execute(ddl)
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _exec(self, sql: str, args: tuple = ()) -> sqlite3.Cursor:
        with self._lock:
            return self._conn.execute(sql, args)

    def insert_job(self, job_id: int, **cols: Any) -> None:
        cols = {k: v for k, v in cols.items() if k in JOB_COLUMNS}
        keys = ["id", *cols]
        self._exec(
            f"INSERT OR REPLACE INTO jobs ({','.join(keys)}) VALUES ({','.join('?' * len(keys))})",
            (job_id, *cols.values()),
        )

    def update_job(self, job_id: int, **cols: Any) -> None:
        bad = set(cols) - JOB_COLUMNS
        if bad:
            raise KeyError(f"unknown job columns {bad}")
        if not cols:
            return
        sets = ",".join(f"{k}=?" for k in cols)
        self._exec(f"UPDATE jobs SET {sets} WHERE id=?", (*cols.values(), job_id))

    def get_job(self, job_id: int) -> dict | None:
        r = self._exec("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone()
        return dict(r) if r else None

    def active_jobs(self) -> list[dict]:
        return [dict(r) for r in self._exec("SELECT * FROM jobs WHERE status != 'finished' ORDER BY id")]

    def user_key(self, job_id: int) -> str | None:
        r = self._exec("SELECT user_key FROM jobs WHERE id=?", (job_id,)).fetchone()
        return r["user_key"] if r else None

    def forget_user_keys(self) -> int:
        """User keys are only kept while a job may still need them."""
        cur = self._exec(
            "UPDATE jobs SET user_key=NULL WHERE user_key IS NOT NULL AND status='finished' "
            "AND id NOT IN (SELECT job_id FROM outbox)")
        return cur.rowcount

    def purge_finished(self, older_than_s: float = 7 * 86400) -> int:
        cut = time.time() - older_than_s
        cur = self._exec(
            "DELETE FROM jobs WHERE status='finished' AND finished < ? AND id NOT IN (SELECT job_id FROM outbox)",
            (cut,),
        )
        return cur.rowcount

    def enqueue(self, job_id: int, kind: str, path: str, payload: dict, needs_user_key: bool = False) -> int:
        cur = self._exec(
            "INSERT INTO outbox (job_id, kind, path, payload, needs_user_key, created) VALUES (?,?,?,?,?,?)",
            (job_id, kind, path, json.dumps(payload, ensure_ascii=False, default=str), int(needs_user_key), time.time()),
        )
        return int(cur.lastrowid)

    def replace_pending_update(self, job_id: int, payload: dict) -> None:
        """Coalesce non-final 'update' items."""
        with self._lock:
            self._exec("DELETE FROM outbox WHERE job_id=? AND kind='update' AND attempts=0", (job_id,))
            self.enqueue(job_id, "update", f"job/update/{job_id}", payload)

    def drop_pending_updates(self, job_id: int) -> None:
        self._exec("DELETE FROM outbox WHERE job_id=? AND kind='update' AND attempts=0", (job_id,))

    def due_items(self, now: float | None = None, limit: int = 50) -> list[dict]:
        now = now or time.time()
        rows = self._exec(
            "SELECT o.* FROM outbox o JOIN (SELECT job_id, MIN(id) mid FROM outbox GROUP BY job_id) h "
            "ON o.id = h.mid WHERE o.next_at <= ? ORDER BY o.id LIMIT ?",
            (now, limit),
        ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["payload"] = json.loads(d["payload"])
            out.append(d)
        return out

    def outbox_done(self, item_id: int) -> None:
        self._exec("DELETE FROM outbox WHERE id=?", (item_id,))

    def outbox_retry(self, item_id: int, attempts: int, next_at: float, error: str) -> None:
        self._exec("UPDATE outbox SET attempts=?, next_at=?, last_error=? WHERE id=?",
                   (attempts, next_at, error[:500], item_id))

    def outbox_count(self, job_id: int | None = None) -> int:
        if job_id is None:
            return self._exec("SELECT COUNT(*) FROM outbox").fetchone()[0]
        return self._exec("SELECT COUNT(*) FROM outbox WHERE job_id=?", (job_id,)).fetchone()[0]

    def has_final(self, job_id: int) -> bool:
        return bool(self._exec("SELECT 1 FROM outbox WHERE job_id=? AND kind='final'", (job_id,)).fetchone())

    def kv_get(self, key: str, default: Any = None) -> Any:
        r = self._exec("SELECT v FROM kv WHERE k=?", (key,)).fetchone()
        return json.loads(r["v"]) if r else default

    def kv_set(self, key: str, value: Any) -> None:
        self._exec("INSERT OR REPLACE INTO kv (k, v) VALUES (?, ?)", (key, json.dumps(value, default=str)))
