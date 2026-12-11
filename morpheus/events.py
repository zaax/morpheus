"""Event protocol between a native tool subprocess and the worker."""
from __future__ import annotations

import json
import os
import sys
import threading
from typing import Any

PREFIX = "@@morpheus "
EVENT_TYPES = {"assets", "findings", "progress", "state"}
MAX_EVENT_BYTES = 8 * 1024 * 1024

EVENT_FD_ENV = "MORPHEUS_EVENT_FD"

_lock = threading.Lock()
_fd: int | None = None


def _event_fd() -> int | None:
    global _fd
    if _fd is None:
        raw = os.environ.pop(EVENT_FD_ENV, None)
        if raw and raw.isdigit():
            _fd = int(raw)
            os.set_inheritable(_fd, False)  # never handed on to the tool's own subprocesses
    return _fd


def emit(type_: str, **data: Any) -> None:
    data["type"] = type_
    line = PREFIX + json.dumps(data, separators=(",", ":"), ensure_ascii=False, default=str) + "\n"
    with _lock:
        fd = _event_fd()
        if fd is None:
            sys.stdout.write(line)
            sys.stdout.flush()
            return
        b = line.encode("utf-8")
        while b:
            n = os.write(fd, b)
            b = b[n:]


class EventError(ValueError):
    pass


def parse_line(line: str) -> dict | None:
    if not line.startswith(PREFIX):
        return None
    payload = line[len(PREFIX):].strip()
    if len(payload) > MAX_EVENT_BYTES:
        raise EventError("event too large")
    try:
        ev = json.loads(payload)
    except json.JSONDecodeError as e:
        raise EventError(f"malformed event JSON: {e}") from None
    if not isinstance(ev, dict) or ev.get("type") not in EVENT_TYPES:
        raise EventError(f"unknown event type: {ev.get('type') if isinstance(ev, dict) else type(ev).__name__}")
    t = ev["type"]
    if t == "assets":
        if not isinstance(ev.get("assets", []), list) or not isinstance(ev.get("edges", []), list):
            raise EventError("assets event: assets/edges must be lists")
        ev.setdefault("assets", [])
        ev.setdefault("edges", [])
        for a in ev["assets"]:
            if not isinstance(a, dict) or not a.get("type") or not isinstance(a.get("value"), str):
                raise EventError("assets event: each asset needs type and value")
        for e in ev["edges"]:
            if not isinstance(e, dict) or not all(isinstance(e.get(k), dict) for k in ("src", "dst")) or not e.get("rel"):
                raise EventError("assets event: each edge needs src, dst, rel")
    elif t == "findings":
        if not isinstance(ev.get("findings"), list):
            raise EventError("findings event: findings must be a list")
        cl = ev.get("checklist")
        if not (isinstance(cl, dict) and (cl.get("name") or cl.get("id"))):
            raise EventError("findings event: checklist {name} required")
        for f in ev["findings"]:
            if not isinstance(f, dict) or not f.get("key") or not f.get("title"):
                raise EventError("findings event: each finding needs key and title")
    elif t == "progress":
        pct = ev.get("pct")
        if pct is not None:
            try:
                ev["pct"] = max(0, min(100, int(pct)))
            except (TypeError, ValueError):
                raise EventError("progress event: pct must be a number") from None
    elif t == "state":
        if not isinstance(ev.get("data"), dict):
            raise EventError("state event: data must be an object")
    return ev
