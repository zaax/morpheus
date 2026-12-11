"""Bounded, rate-limited, in-scope HTTP client for one target."""
from __future__ import annotations

import re
import threading
import time
from dataclasses import dataclass, field
from fnmatch import fnmatch
from urllib.parse import urljoin, urlsplit

from .. import parsers
from ..base import ToolContext

USER_AGENT = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36")
BODY_CAP = 262144
MAX_REDIRECTS = 5
REDIRECT_CODES = (301, 302, 303, 307, 308)


class BudgetExceeded(Exception):
    pass


def parse_cookie(raw: str) -> dict:
    parts = [p.strip() for p in raw.split(";")]
    name, _, value = parts[0].partition("=")
    attrs: dict[str, str] = {}
    for p in parts[1:]:
        k, _, v = p.partition("=")
        if k:
            attrs[k.strip().lower()] = v.strip()
    return {"name": name.strip(), "value": value.strip(), "attrs": attrs, "raw": raw}


def cookie_line(c: dict) -> str:
    """name=<hidden>; attributes (value never shown)."""
    attrs = [k if not v else f"{k}={v}" for k, v in c["attrs"].items() if k not in ("expires", "max-age")]
    return "; ".join([f"{c['name']}=[REDACTED]"] + attrs)


@dataclass
class Resp:
    method: str
    url: str
    status: int
    headers: dict[str, str] = field(default_factory=dict)
    cookies: list[str] = field(default_factory=list)
    body: bytes = b""
    error: str = ""
    req_headers: dict[str, str] = field(default_factory=dict)
    final_url: str = ""
    redirected_out: str = ""
    req_body: str = ""

    def h(self, name: str) -> str:
        return self.headers.get(name.lower(), "")

    @property
    def ctype(self) -> str:
        return self.h("content-type").lower()

    @property
    def text(self) -> str:
        m = re.search(r"charset=([\w-]+)", self.ctype)
        try:
            return self.body.decode(m.group(1) if m else "utf-8", "replace")
        except LookupError:
            return self.body.decode("utf-8", "replace")

    @property
    def is_html(self) -> bool:
        return "html" in self.ctype or (not self.ctype and bool(re.search(rb"(?i)<(?:!doctype html|html)\b", self.body[:1024])))

    def evidence(self, body_chars: int = 600, headers: tuple[str, ...] | None = None) -> str:
        lines = [f"{self.method} {self.url}"] + [f"{k}: {v}" for k, v in self.req_headers.items()]
        if self.req_body:
            lines += ["", self.req_body[:600]]
        if self.status == 0:
            return parsers.redact_http("\n".join(lines + ["", f"(no response: {self.error})"]))
        lines += ["", f"HTTP {self.status}"]
        for k, v in self.headers.items():
            if (headers is None or k in headers) and k != "set-cookie":
                lines.append(f"{k}: {v[:300]}")
        out = parsers.redact_http("\n".join(lines))
        for c in self.cookies:
            if headers is None or "set-cookie" in headers:
                out += "\nset-cookie: " + cookie_line(parse_cookie(c))[:300]
        if body_chars and self.body:
            out += "\n\n" + parsers.redact_http(self.text[:body_chars])
        return out


class RateLimiter:
    def __init__(self, rate: int):
        self.interval = 1.0 / max(1, rate)
        self._next: dict[str, float] = {}
        self._lock = threading.Lock()

    def wait(self, host: str, stop: threading.Event) -> None:
        with self._lock:
            now = time.monotonic()
            at = max(now, self._next.get(host, 0.0))
            self._next[host] = at + self.interval
        while not stop.is_set():
            d = at - time.monotonic()
            if d <= 0:
                return
            time.sleep(min(d, 0.25))


class Client:
    def __init__(self, ctx: ToolContext, allowed: list[str], policy, limiter: RateLimiter, max_requests: int, host_timeout: int):
        import requests
        import urllib3

        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        self.requests = requests
        self.ctx = ctx
        self.session = requests.Session()
        self.session.trust_env = False
        self.session.verify = False
        self.session.headers.update({"User-Agent": USER_AGENT, "Accept": "*/*"})
        self.allowed = allowed
        self.policy = policy
        self.limiter = limiter
        self.max_requests = max_requests
        self.deadline = time.monotonic() + host_timeout
        self.count = 0
        self.responses: list[Resp] = []
        self._lock = threading.Lock()

    def in_scope(self, url: str) -> bool:
        try:
            p = urlsplit(url)
            host = (p.hostname or "").lower()
        except ValueError:
            return False
        if p.scheme not in ("http", "https") or not host:
            return False
        if not any(host == a or (a.startswith("*.") and fnmatch(host, a)) for a in self.allowed):
            return False
        return self.policy.host_reason(host)[0] is None

    def get(self, url: str, **kw) -> Resp:
        return self.request("GET", url, **kw)

    def request(self, method: str, url: str, headers: dict | None = None, follow: bool = False, cap: int = BODY_CAP,
                record: bool = True, data: str | dict | None = None) -> Resp:
        r = self._one(method, url, headers or {}, cap, record, data)
        hops = 0
        while follow and r.status in REDIRECT_CODES and r.h("location") and hops < MAX_REDIRECTS:
            nxt = urljoin(r.url, r.h("location"))
            if not self.in_scope(nxt):
                r.redirected_out = nxt
                break
            hops += 1
            r = self._one("GET" if method != "HEAD" else "HEAD", nxt, headers or {}, cap, record, None)
        r.final_url = r.url
        return r

    def _one(self, method: str, url: str, headers: dict, cap: int, record: bool, data=None) -> Resp:
        self.ctx.check_stop()
        with self._lock:
            if self.count >= self.max_requests:
                raise BudgetExceeded(f"request budget of {self.max_requests} used")
            self.count += 1
        left = self.deadline - time.monotonic()
        if left <= 1:
            raise BudgetExceeded("host time limit reached")
        host = (urlsplit(url).hostname or "").lower()
        self.limiter.wait(host, self.ctx.stopped)
        self.ctx.check_stop()
        out = Resp(method, url, 0, req_headers=dict(headers), req_body=data if isinstance(data, str) else "")
        try:
            with self.session.request(method, url, headers=headers, allow_redirects=False, stream=True, data=data,
                                      timeout=(min(5.0, left), min(15.0, left))) as r:
                body = b""
                if method != "HEAD":
                    for chunk in r.iter_content(16384):
                        body += chunk
                        if len(body) >= cap:
                            break
                out.status = r.status_code
                out.headers = {k.lower(): v for k, v in r.headers.items()}
                raw = getattr(r.raw, "headers", None)
                out.cookies = list(raw.getlist("Set-Cookie")) if raw is not None and hasattr(raw, "getlist") else []
                out.body = body[:cap]
        except self.requests.exceptions.ConnectionError as e:
            msg = str(e)
            out.error = "refused" if "refused" in msg.lower() else ("tls" if "ssl" in msg.lower() else "connection")
        except self.requests.exceptions.Timeout:
            out.error = "timeout"
        except (self.requests.RequestException, ValueError) as e:
            out.error = type(e).__name__
        if record and out.status:
            with self._lock:
                self.responses.append(out)
        return out
