"""Check catalog, registration and the state of one target shared by its checks."""
from __future__ import annotations

import json
import secrets
from dataclasses import dataclass, field
from itertools import zip_longest
from pathlib import Path
from urllib.parse import urlsplit

from ..base import ToolContext
from .client import Client, Resp
from .html import PageParser

CHECKS: dict[str, dict] = json.loads((Path(__file__).parent / "web_checks.json").read_text())["checks"]


def interleave(points: list[dict], prio) -> list[dict]:
    """Order probe points by round-robin over priority classes, GET before POST within a class, so a limited
    parameter budget reaches every class instead of draining the largest one."""
    buckets: dict[int, list] = {}
    for p in points:
        buckets.setdefault(prio(p), []).append(p)
    for lst in buckets.values():
        lst.sort(key=lambda p: p.get("method") != "GET")
    return [p for row in zip_longest(*(buckets[k] for k in sorted(buckets))) for p in row if p is not None]


def check(*ids: str, active: bool = False):
    """Register a step that decides the given check ids; active steps only run with active probes on."""
    def wrap(fn):
        fn.checks, fn.active = ids, active
        return fn
    return wrap


@dataclass
class Result:
    check: str
    verdict: str
    url: str
    summary: str
    rows: list = field(default_factory=list)
    evidence: str = ""
    severity: str | None = None


class Scan:
    def __init__(self, ctx: ToolContext, root: str, client: Client, p: dict, auth=None, unauth: Client | None = None):
        self.ctx = ctx
        self.root = root
        self.c = client
        self.p = p
        # Authenticated scanning: auth drives the logged-in session on self.c; unauth is a parallel client with no
        # session, used only to re-request discovered resources for broken-access-control diffing. session_tokens
        # holds JWTs the session carries (Authorization, cookies) so the JWT check sees the real token.
        self.auth = auth
        self.unauth = unauth
        self.session_tokens: list[tuple[str, str]] = []
        self.results: dict[str, Result] = {}
        self.marker = "mz" + secrets.token_hex(4)
        # Probe header name, unique per scan and unbranded, used for CR LF and TRACE checks
        self.probe_header = "X-" + secrets.token_hex(4)
        self.base: Resp | None = None
        self.base_page: PageParser | None = None
        self.pages: list[tuple[Resp, PageParser]] = []
        self.points: list[dict] = []
        self.xml_forms: list[dict] = []
        self.script_texts: list[tuple[str, str]] = []
        self.probe_pages: list[Resp] = []
        self.hsts_ok: tuple | None = None
        self.extra_hits: list[tuple[str, Resp]] = []
        self.found: dict[str, list[str]] = {}

    def put(self, check: str, verdict: str, url: str, summary: str, rows=None, evidence: str = "", severity: str | None = None):
        if check not in self.results:
            self.results[check] = Result(check, verdict, url, summary, rows or [], evidence, severity)

    def na(self, checks, why: str) -> None:
        for c in checks:
            self.put(c, "na", self.root, why)

    @property
    def host(self) -> str:
        return (urlsplit(self.root).hostname or "").lower()

    @property
    def origin(self) -> str:
        u = urlsplit(self.base.final_url if self.base else self.root)
        return f"{u.scheme}://{u.netloc}"

    def html_pages(self) -> list[tuple[Resp, PageParser]]:
        return [(r, pg) for r, pg in self.pages if r.status and r.status < 400 and r.is_html]
