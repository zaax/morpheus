"""Open redirects through redirect parameters."""
from __future__ import annotations

import re
from urllib.parse import quote, urljoin, urlsplit

from ..client import REDIRECT_CODES, Resp
from ..crawl import UNSAFE_LINK, same_site_host
from ..scan import Scan, check

REDIRECT_LINK = re.compile(r"(?i)log-?in|sign-?in|redirect|return|goto|/out\b|sso|auth|callback|exit|link")
REDIRECT_PARAMS = ("next", "url", "redirect", "redirect_uri", "redirect_url", "return", "returnUrl", "return_to",
                   "returnTo", "goto", "dest", "destination", "continue", "target", "r", "u")


@check("open_redirect", active=True)
def open_redirect(s: Scan) -> None:
    evil_host = f"{s.marker}.example"
    evil = f"https://{evil_host}/"
    base = s.base.final_url.split("?")[0].split("#")[0]
    paths = [base]
    for r, pg in s.html_pages():
        for href in pg.links:
            u = urljoin(r.url, href).split("#")[0].split("?")[0]
            if u not in paths and same_site_host(u, base) and REDIRECT_LINK.search(urlsplit(u).path) and not UNSAFE_LINK.search(u) \
                    and s.c.in_scope(u):
                paths.append(u)
    tested = []

    def hit(r: Resp) -> bool:
        loc = r.h("location")
        if r.status in REDIRECT_CODES and loc:
            return (urlsplit(urljoin(r.url, loc)).hostname or "").lower() == evil_host
        return bool(r.status == 200 and r.is_html and re.search(r"(?i)http-equiv=[\"']?refresh[^>]+url=\s*['\"]?https?://"
                                                                 + re.escape(evil_host), r.text))

    for u in paths[:3]:
        q = "&".join(f"{p}={quote(evil, safe='')}" for p in REDIRECT_PARAMS)
        r = s.c.get(f"{u}?{q}")
        if not r.status:
            continue
        tested.append(u)
        if hit(r):
            param = None
            for p in REDIRECT_PARAMS:
                one = s.c.get(f"{u}?{p}={quote(evil, safe='')}")
                if hit(one):
                    param, r = p, one
                    break
            s.put("open_redirect", "fail", r.url, f"{u} redirects to a foreign host taken from "
                  + (f"the {param} parameter." if param else "a redirect parameter."),
                  [("URL", r.url), ("Location", r.h("location"))], r.evidence(0))
            return
    if tested:
        s.put("open_redirect", "pass", tested[0], "No tested redirect parameter leads to a foreign host.", [("URLs", tested)])
    else:
        s.put("open_redirect", "na", base, "no answer")
