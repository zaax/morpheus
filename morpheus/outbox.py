from __future__ import annotations

import logging
import time

from .api import ApiClient, ApiError, backoff_delay
from .state import StateDB

log = logging.getLogger("morpheus.outbox")

MAX_AGE_S = 7 * 86400
RETRY_STATUSES = {401, 408, 425, 429}


def flush_once(db: StateDB, api: ApiClient, now: float | None = None, limit: int = 50) -> tuple[int, int]:
    """Send due items (oldest per job first)."""
    sent = failed = 0
    for item in db.due_items(now, limit):
        user_key = None
        if item["needs_user_key"]:
            user_key = db.user_key(item["job_id"])
            if not user_key:
                log.warning("outbox: dropping %s for job %s: no user key", item["kind"], item["job_id"])
                db.outbox_done(item["id"])
                continue
        try:
            api.post(item["path"], item["payload"], user_key=user_key, attempts=1)
        except ApiError as e:
            failed += 1
            permanent = e.status is not None and 400 <= e.status < 500 and e.status not in RETRY_STATUSES
            too_old = time.time() - item["created"] > MAX_AGE_S
            if permanent or too_old:
                log.error("outbox: dropping %s for job %s after %d attempts: %s",
                          item["kind"], item["job_id"], item["attempts"] + 1, e)
                db.outbox_done(item["id"])
            else:
                attempts = item["attempts"] + 1
                delay = backoff_delay(min(attempts, 10), base=2.0, cap=600.0)
                db.outbox_retry(item["id"], attempts, time.time() + delay, str(e))
                if attempts in (1, 5) or attempts % 20 == 0:
                    log.warning("outbox: %s for job %s failed (attempt %d), retry in %.0fs: %s",
                                item["kind"], item["job_id"], attempts, delay, e)
            continue
        db.outbox_done(item["id"])
        sent += 1
    return sent, failed
