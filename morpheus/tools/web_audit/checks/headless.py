"""Headless DOM-based XSS: load in-scope pages in Chromium, drive URL sources into the page and confirm real
JavaScript execution. Off unless dom_xss is set and a Chromium binary is available."""
from __future__ import annotations

import re
import subprocess
import tempfile
import time
from urllib.parse import parse_qsl, quote, urlencode, urljoin, urlsplit, urlunsplit

from .... import bins
from ....config import env_int
from ..crawl import STATIC_EXT, UNSAFE_LINK, same_site_host
from ..scan import Scan, check

PAGE_CAP = 60
PARAM_CAP = 3
RUN_CAP = 340
ROUTE_CAP = 30
# Client-side routes a single-page app declares in its bundle: router config path:"/x", hash routes, and plain
# in-app path literals. Query-parameter names the app reads from the URL (so they are driven as DOM-XSS sources).
ROUTE_RX = re.compile(r"""(?:\bpath\s*:\s*|[\s([,])['"](#?/[A-Za-z][\w\-/]{0,48})['"]""")
# Quoted URL-parameter reads: .get("x") (searchParams/URL) or a "?x=" / "&x=" literal in the bundle.
PARAM_RX = re.compile(r"""\.get\(\s*['"]([A-Za-z_][\w-]{1,30})['"]\s*\)|[?&]([A-Za-z_][\w-]{1,30})=""")
# A .get("x")/Headers.get noise filter: real URL params read client-side look like lower-case words, not minified
# identifiers or HTTP header names.
PARAM_NAME_OK = re.compile(r"^[a-z][a-z0-9_]{3,29}$")
PARAM_STOPWORDS = {"invariant", "accept", "authorization", "cookie", "referer", "origin", "location", "host",
                   "content", "charset", "boundary", "default", "children", "current", "length", "message",
                   "status", "value", "target", "action", "method", "header", "params", "search", "window"}
STATIC_ROUTE = re.compile(r"(?i)\.(?:js|css|png|jpe?g|gif|svg|ico|woff2?|map|json|mjs)$|^/api/|^/assets?/|^/vendor/|^/static/")


def _codes(s: str) -> str:
    return ",".join(str(ord(c)) for c in s)


def sentinel(attr: str, value: str) -> str:
    """Quote-free JavaScript that marks real execution by setting a unique attribute on the document element."""
    return f"document.documentElement.setAttribute(String.fromCharCode({_codes(attr)}),String.fromCharCode({_codes(value)}))"


def payloads(attr: str, value: str) -> list[str]:
    """Source payloads that reach common HTML and JavaScript sinks; each fires the quote-free sentinel."""
    s = sentinel(attr, value)
    return [
        s,  # bare: direct eval/Function/setTimeout-string sinks (quote- and space-free, survives URL normalization)
        f'"><img src=x onerror={s}>',
        f"'><img src=x onerror={s}>",
        f'"><svg onload={s}>',
        f"<img src=x onerror={s}>",
        f"</script><img src=x onerror={s}>",
        f'";{s};x="',
        f"';{s};x='",
        f"javascript:{s}",
    ]


def inject(url: str, vector: str, payload: str, encode: bool) -> str:
    parts = urlsplit(url)
    if vector == "#":
        frag = quote(payload, safe="") if encode else payload
        return urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, frag))
    q = dict(parse_qsl(parts.query, keep_blank_values=True))
    q[vector] = payload
    # Encode spaces as %20, not +: single-page apps that read the raw value (not a full URL decode) otherwise see
    # "img+src" and the injected tag never parses.
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(q, quote_via=quote), parts.fragment))


def fired(dom: str, attr: str) -> bool:
    return f'{attr}="' in (dom or "")


def dump_dom(chrome: str, url: str, timeout: int) -> str:
    with tempfile.TemporaryDirectory() as ud:
        argv = [chrome, "--headless=new", "--disable-gpu", "--no-sandbox", "--disable-dev-shm-usage",
                f"--user-data-dir={ud}", "--virtual-time-budget=2500", "--dump-dom", url]
        try:
            p = subprocess.run(argv, capture_output=True, timeout=timeout, text=True, errors="replace")
        except (subprocess.TimeoutExpired, OSError):
            return ""
        return p.stdout or ""


def explore(s: Scan) -> tuple[list[str], dict[str, list[str]]]:
    """In-scope pages to drive and the query parameters seen on each: crawled pages, the links they expose (so deep
    link indexes like a test range are followed) and GET probe points."""
    order: list[str] = []
    params: dict[str, list[str]] = {}

    def add(url: str) -> None:
        parts = urlsplit(url)
        base = urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
        if not base or not s.c.in_scope(base) or not same_site_host(base, s.origin) \
                or STATIC_EXT.search(parts.path) or UNSAFE_LINK.search(base):
            return
        if base not in params:
            params[base] = []
            order.append(base)
        for n in dict(parse_qsl(parts.query, keep_blank_values=True)):
            if n not in params[base]:
                params[base].append(n)

    base = getattr(s, "base", None)
    if base is not None:
        add(base.final_url or s.root)
    for r, pg in s.html_pages():
        add((r.final_url or r.url).split("#")[0])
        for href in (pg.links if pg is not None else []):
            add(urljoin(r.final_url or r.url, href))
    for pt in s.points:
        if pt["method"] == "GET":
            q = urlencode({k: v for k, v in pt["fields"].items()})
            add(pt["url"] + ("?" + q if q else ""))
    # Single-page-app client-side routes declared in same-origin bundles, with the URL parameters the app reads.
    routes: list[str] = []
    url_params: list[str] = []
    for u, text in getattr(s, "script_texts", [])[:20]:
        for m in ROUTE_RX.finditer(text):
            r = m.group(1)
            if not STATIC_ROUTE.search(r) and r not in routes:
                routes.append(r)
        for m in PARAM_RX.finditer(text):
            n = m.group(1) or m.group(2)
            if n and n not in url_params and PARAM_NAME_OK.match(n) and n not in PARAM_STOPWORDS:
                url_params.append(n)
    for r in routes[:ROUTE_CAP]:
        add(urljoin(s.origin + "/", r.lstrip("/") if not r.startswith("#") else "/" + r))
    return order[:PAGE_CAP], params, url_params[:16]


@check("xss_dom")
def dom_xss(s: Scan) -> None:
    """Confirm DOM XSS by real execution in a headless browser; upgrades the static xss_dom result, never downgrades it.

    Drives its own source-to-sink exploration: every in-scope page and the links it exposes are loaded in Chromium with
    a sentinel payload in the fragment, then in each query parameter. Bounded by a run cap and a wall-clock budget."""
    if not s.p.get("dom_xss"):
        return
    chrome = bins.find_chrome()
    if not chrome:
        s.ctx.log(f"  {s.root}: dom_xss requested but no Chromium (set MORPHEUS_BIN_CHROME)")
        return
    attr = "data-" + s.marker
    per = env_int("MORPHEUS_DOMXSS_TIMEOUT", 10)
    deadline = time.monotonic() + env_int("MORPHEUS_DOMXSS_BUDGET", 420)
    order, params, url_params = explore(s)
    pls = payloads(attr, "v")
    roots = order[:2]  # the app roots where the SPA reads its URL parameters
    # Order of work:
    #  1) every URL parameter the SPA reads, driven on the app roots with every payload (page/param-major) so a
    #     parameter-into-sink flow like a React app reading ?x= is confirmed even though it is not a crawlable link;
    #  2) the fragment of every discovered page/route (payload-major) for hash-driven sinks;
    #  3) query parameters seen on each page.
    jobs = [(u, n, pay) for u in roots for n in url_params for pay in pls]
    jobs += [(u, "#", pay) for pay in pls for u in order]
    jobs += [(u, n, pay) for pay in pls for u in order for n in params[u][:PARAM_CAP]]
    runs = 0
    for url, vector, payload in jobs:
        if runs >= RUN_CAP or time.monotonic() >= deadline:
            break
        s.ctx.check_stop()
        for encode in ((False, True) if vector == "#" else (True,)):
            if runs >= RUN_CAP or time.monotonic() >= deadline:
                break
            runs += 1
            if fired(dump_dom(chrome, inject(url, vector, payload, encode), per), attr):
                src = "location.hash" if vector == "#" else f"parameter {vector}"
                s.results.pop("xss_dom", None)
                s.put("xss_dom", "fail", url,
                      "A URL-controlled value reaches a DOM sink and executes in a headless browser (confirmed DOM XSS).",
                      [("Source", src), ("URL", url), ("Payload", payload[:200])])
                return
