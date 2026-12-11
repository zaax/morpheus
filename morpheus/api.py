"""Dashboard API client."""
from __future__ import annotations

import base64
import json
import logging
import platform
import random
import time
from typing import Any

import psutil
import requests

from . import VERSION_STRING

log = logging.getLogger("morpheus.api")

TIMEOUT = (5, 30)


def envelope(payload: dict) -> bytes:
    raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    return json.dumps({"_b64": base64.b64encode(raw).decode("ascii")}).encode("ascii")


class ApiError(Exception):
    def __init__(self, message: str, status: int | None = None, retryable: bool = True):
        super().__init__(message)
        self.status = status
        self.retryable = retryable


def server_type() -> str:
    system = {"Darwin": "macOS", "Windows": "Windows"}.get(platform.system(), "Linux")
    ram_gb = int(psutil.virtual_memory().total / (1024 ** 3))
    return f"{system} {platform.release()} {ram_gb}GB (Morpheus)"


def backoff_delay(attempt: int, base: float = 1.0, cap: float = 60.0) -> float:
    """Exponential backoff with full jitter."""
    return random.uniform(0, min(cap, base * (2 ** attempt))) + base * 0.1


class ApiClient:
    def __init__(self, base_url: str, api_key: str, *, max_attempts: int = 4, sleep=time.sleep):
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.max_attempts = max_attempts
        self._sleep = sleep
        self.session = requests.Session()
        self.session.headers.update({
            "Content-Type": "application/json",
            "Accept": "application/json",
            "X-Api-Key": api_key,
            "X-Server-Type": server_type(),
            "User-Agent": VERSION_STRING,
            "Origin": self.base_url,
        })

    def post(self, path: str, payload: dict | None = None, *, user_key: str | None = None,
             attempts: int | None = None, timeout=TIMEOUT) -> Any:
        url = f"{self.base_url}/{path.lstrip('/')}"
        headers = {"X-User-Key": user_key} if user_key else None
        attempts = attempts or self.max_attempts
        last: ApiError | None = None
        for attempt in range(attempts):
            try:
                r = self.session.post(url, data=envelope(payload or {}), headers=headers, timeout=timeout,
                                      allow_redirects=False)
            except requests.RequestException as e:
                last = ApiError(f"POST {path}: {type(e).__name__}: {e}", None, True)
            else:
                if 200 <= r.status_code < 300:
                    if not r.content:
                        return {}
                    try:
                        return r.json()
                    except ValueError:
                        last = ApiError(f"POST {path}: invalid JSON response", r.status_code, True)
                else:
                    msg = _error_text(r)
                    retryable = r.status_code >= 500 or r.status_code == 429
                    last = ApiError(f"POST {path}: HTTP {r.status_code}: {msg}", r.status_code, retryable)
                    if not retryable:
                        log.warning("%s", last)
                        raise last
                    if r.status_code == 429:
                        ra = r.headers.get("Retry-After", "")
                        if ra.isdigit() and attempt < attempts - 1:
                            self._sleep(min(int(ra), 120))
                            continue
            if attempt < attempts - 1:
                d = backoff_delay(attempt)
                log.debug("retry %s in %.1fs (%s)", path, d, last)
                self._sleep(d)
        assert last is not None
        raise last

    def server_info(self) -> dict:
        return self.post("job/", {}, attempts=2)

    def claim(self, capacity: int, tools: list[str], shell: bool) -> list[dict]:
        res = self.post("job/claim", {"capacity": capacity, "tools": tools, "shell": shell}, attempts=2)
        jobs = res.get("jobs") if isinstance(res, dict) else None
        return jobs if isinstance(jobs, list) else []

    def heartbeat(self, running: list[int], capacity: int, capabilities: dict) -> dict:
        res = self.post("job/heartbeat", {"running": running, "version": VERSION_STRING, "capacity": capacity,
                                          "capabilities": capabilities}, attempts=2)
        return res if isinstance(res, dict) else {}

    def update_job(self, job_id: int, data: dict, attempts: int | None = None) -> dict:
        return self.post(f"job/update/{int(job_id)}", data, attempts=attempts)

    def assets_bulk(self, payload: dict, user_key: str) -> dict:
        return self.post("hacker/assetsBulk", payload, user_key=user_key)

    def findings_upsert(self, payload: dict, user_key: str) -> dict:
        return self.post("hacker/findingsUpsert", payload, user_key=user_key)


def _error_text(r: requests.Response) -> str:
    try:
        j = r.json()
        if isinstance(j, dict) and j.get("error"):
            return str(j["error"])[:300]
    except ValueError:
        pass
    return (r.text or "")[:300].replace("\n", " ")
