"""Error details, versions and internal addresses disclosed in responses."""
from __future__ import annotations

import re

from ..client import Resp
from ..crawl import script_points
from ..scan import Scan, check

VERSION_IN = re.compile(r"\d+\.\d+")
EDGE_SERVER = re.compile(r"(?i)^(?:awselb|cloudflare|cloudfront|akamaighost|gws|vercel|netlify)\b")
ERROR_PAGE_VERSION = re.compile(r"(?i)\b(?:apache|nginx|microsoft-iis|litespeed|openresty|tomcat|jetty|lighttpd|caddy|"
                                r"php|express)[/ ]v?\d+\.\d+")
STACK_TRACE = [re.compile(p) for p in (
    r"Traceback \(most recent call last\)", r"\bat [\w$.]+\([\w$]+\.java:\d+\)", r"(?:Fatal error|Parse error|Warning|Notice)</b>:.{0,300} on line <b>\d+",
    r"Stack trace:\s*(?:<br\s*/?>\s*)?#0", r"Server Error in '/' Application", r"Exception Details: </b>", r"\[HttpException \(0x",
    r"System\.[A-Za-z.]+Exception:", r"SQLSTATE\[", r"\bORA-\d{5}\b", r"You have an error in your SQL syntax", r"Microsoft OLE DB Provider",
    r"PG::[A-Za-z]+Error", r"(?i)unclosed quotation mark after the character string", r"You're seeing this error because you have <code>DEBUG = True",
    r"Whoops, looks like something went wrong", r"Illuminate\\[A-Za-z\\]+Exception", r"ActionController::RoutingError",
    r"\bat (?:[\w.<>]+ )?\(?/[^\s)]+\.js:\d+:\d+\)?", r"goroutine \d+ \[running\]", r"(?i)<title>[^<]*(?:exception|stack trace)[^<]*</title>")]
PRIVATE_IP = re.compile(r"(?<![\d.])(?:10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])|192\.168|127\.\d{1,3})\.\d{1,3}\.\d{1,3}(?![\d.])")


def disclosed_versions(r: Resp, generator: str = "") -> list[str]:
    out = []
    for h in ("x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"):
        if r.h(h):
            out.append(f"{h}: {r.h(h)}")
    for h in ("server", "x-generator", "x-server", "x-backend-server"):
        if r.h(h) and VERSION_IN.search(r.h(h)) and not EDGE_SERVER.match(r.h(h)):
            out.append(f"{h}: {r.h(h)}")
    if generator and VERSION_IN.search(generator):
        out.append(f"meta generator: {generator}")
    return out


def stack_trace(text: str) -> str | None:
    for rx in STACK_TRACE:
        m = rx.search(text)
        if m:
            return m.group(0)[:200]
    return None


@check("verbose_errors", "version_disclosure", "internal_disclosure")
def error_pages(s: Scan) -> None:
    o = s.origin
    probes = [f"{o}/{s.marker}", f"{o}/{s.marker}.php"]
    if s.p["active"]:
        probes.append(f"{o}/?{s.marker}[]=1")
    errs = [s.c.get(u) for u in probes]
    resps = list(s.c.responses)
    found = []
    for r in resps:
        hit = stack_trace(r.text) if r.body and (r.status >= 400 or any(r is e for e in errs)) else None
        if hit:
            found.append((r, hit))
    if found:
        r, hit = found[0]
        s.put("verbose_errors", "fail", r.url, "An error response contains a stack trace or internal error details.",
              [("URL", r.url), ("Status", r.status), ("Match", hit)], r.evidence(1200))
    elif any(e.status for e in errs):
        s.put("verbose_errors", "pass", errs[0].url, "Error responses contain no stack traces.",
              [("URLs", [e.url for e in errs if e.status])])
    disc = []
    gens = {id(r): pg.generator for r, pg in s.pages}
    for r in resps:
        for d in disclosed_versions(r, gens.get(id(r), "")):
            disc.append((r, d))
    for e in errs:
        if e.status >= 400 and e.body:
            m = ERROR_PAGE_VERSION.search(e.text)
            if m:
                disc.append((e, f"error page: {m.group(0)}"))
    if disc:
        items = list(dict.fromkeys(d for _, d in disc))
        s.put("version_disclosure", "fail", disc[0][0].url, "Responses disclose technologies or versions.",
              [("Disclosed", items[:15])], disc[0][0].evidence(300 if disc[0][1].startswith("error page") else 0))
    else:
        s.put("version_disclosure", "pass", s.base.final_url, "No version numbers in headers or error pages.",
              [("Server", s.base.h("server") or "(none)")], s.base.evidence(0, ("server", "x-powered-by")))
    ips = []
    for r in resps:
        for k, v in r.headers.items():
            if k != "set-cookie" and PRIVATE_IP.search(v):
                ips.append((r, f"{k}: {v[:200]}"))
    if ips:
        s.put("internal_disclosure", "fail", ips[0][0].url, "A response header contains an internal IP address.",
              [("Headers", list(dict.fromkeys(i for _, i in ips))[:10])], ips[0][0].evidence(0))
    else:
        s.put("internal_disclosure", "pass", s.base.final_url, "No internal addresses in response headers.")


@check("verbose_errors", active=True)
def api_errors(s: Scan) -> None:
    """An unknown path under each API prefix named in same-origin scripts is checked for verbose errors."""
    prefixes = script_points(s)
    if s.results.get("verbose_errors") and s.results["verbose_errors"].verdict == "fail":
        return
    for seg in sorted(prefixes)[:3]:
        r = s.c.get(f"{s.origin}/{seg}/{s.marker}")
        hit = stack_trace(r.text) if r.body and r.status >= 400 else None
        if hit:
            s.results.pop("verbose_errors", None)
            s.put("verbose_errors", "fail", r.url, "An error response contains a stack trace or internal error details.",
                  [("URL", r.url), ("Status", r.status), ("Match", hit)], r.evidence(1200))
            return
