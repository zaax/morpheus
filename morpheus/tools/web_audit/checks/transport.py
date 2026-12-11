"""Transport security of pages and forms, and the plain HTTP entry point."""
from __future__ import annotations

import re
from urllib.parse import urljoin, urlsplit

from ..client import REDIRECT_CODES
from ..crawl import same_origin
from ..scan import Scan, check

ACCOUNT_PAGE = re.compile(r"(?i)/(?:log-?in|sign-?in|my-?account|account|profile|dashboard|settings|admin)\b")


@check("mixed_content", "subresource_integrity", "credential_transport", "cache_sensitive")
def page_content(s: Scan) -> None:
    pages = s.html_pages()
    if not pages:
        s.na(["mixed_content", "subresource_integrity", "credential_transport", "cache_sensitive"], "no HTML page")
        return
    mixed, nosri, forms, cacheable, sensitive = [], [], [], [], []
    https_pages = [r for r, _ in pages if r.url.startswith("https://")]
    for r, pg in pages:
        if r.url.startswith("https://"):
            for kind, src in pg.resources:
                if src.strip().lower().startswith("http://"):
                    mixed.append(f"{r.url}: {kind} {src}")
            for f in pg.forms:
                if f["action"].strip().lower().startswith("http://"):
                    mixed.append(f"{r.url}: form action {f['action']}")
        for src, integ in pg.scripts + pg.styles:
            u = urljoin(r.url, src)
            if u.startswith(("http://", "https://")) and not same_origin(u, r.url) and not integ:
                nosri.append(u)
        for f in pg.forms:
            if f["password"]:
                action = urljoin(r.url, f["action"] or r.url)
                forms.append((r, action, f["method"]))
        if any(f["password"] for f in pg.forms) or ACCOUNT_PAGE.search(urlsplit(r.url).path):
            cc = r.h("cache-control").lower()
            sensitive.append(r.url)
            if "no-store" not in cc and not ("private" in cc and "no-cache" in cc):
                cacheable.append((r, cc))
    if https_pages:
        urls = [r.url for r in https_pages][:10]
        if mixed:
            s.put("mixed_content", "fail", https_pages[0].url, "HTTPS pages load resources over plain HTTP.",
                  [("Pages", urls), ("Insecure", sorted(set(mixed))[:20])])
        else:
            s.put("mixed_content", "pass", https_pages[0].url, "No http:// resources on the inspected HTTPS pages.",
                  [("Pages", urls)])
    else:
        s.put("mixed_content", "na", s.root, "no HTTPS page")
    urls = [r.url for r, _ in pages][:10]
    if nosri:
        s.put("subresource_integrity", "fail", pages[0][0].url, "Scripts or stylesheets from other origins load without integrity.",
              [("Pages", urls), ("Resources", sorted(set(nosri))[:20])])
    else:
        s.put("subresource_integrity", "pass", pages[0][0].url, "No cross-origin script or stylesheet without integrity.",
              [("Pages", urls)])
    if forms:
        bad = [(r, a, m) for r, a, m in forms if not r.url.startswith("https://") or not a.startswith("https://") or m != "post"]
        rows = [("Forms", [f"{r.url} -> {m.upper()} {a}" for r, a, m in forms][:10])]
        if bad:
            s.put("credential_transport", "fail", bad[0][0].url, "A password form is served or submitted insecurely.", rows,
                  bad[0][0].evidence(400))
        else:
            s.put("credential_transport", "pass", forms[0][0].url, "Password forms are served over HTTPS and POST to HTTPS.", rows)
    else:
        s.put("credential_transport", "na", s.root, "no password form found")
    if cacheable:
        r, cc = cacheable[0]
        s.put("cache_sensitive", "fail", r.url, "A login or account page can be cached.",
              [("URL", r.url), ("Cache-Control", cc or "(missing)")], r.evidence(0, ("cache-control", "pragma", "expires", "set-cookie")))
    elif sensitive:
        s.put("cache_sensitive", "pass", sensitive[0], "Login and account pages send no-store.", [("URLs", sensitive[:10])])
    else:
        s.put("cache_sensitive", "na", s.root, "no login or account page found")


@check("https_redirect", "hsts")
def plain_http(s: Scan) -> None:
    u = urlsplit(s.root)
    if u.scheme == "http":
        url = s.root
    else:
        host = u.hostname if ":" not in (u.hostname or "") else f"[{u.hostname}]"
        url = f"http://{host}/"
    r = s.c.get(url)
    hsts = s.hsts_ok
    if r.status == 0:
        if r.error == "refused":
            s.put("https_redirect", "pass", url, "Port 80 refuses connections.", [("URL", url)])
            if hsts:
                s.put("hsts", "pass", hsts[0], f"HSTS {hsts[1]}; port 80 closed.", hsts[2], hsts[3])
        else:
            s.put("https_redirect", "na", url, f"no answer on HTTP ({r.error})")
            if hsts:
                s.put("hsts", "pass", hsts[0], f"HSTS {hsts[1]}.", hsts[2], hsts[3])
        return
    loc = urljoin(url, r.h("location")) if r.h("location") else ""
    if r.status in REDIRECT_CODES and loc.startswith("https://"):
        s.put("https_redirect", "pass", url, f"HTTP redirects to {loc}.", [("URL", url), ("Location", loc)], r.evidence(0))
        if hsts:
            s.put("hsts", "pass", hsts[0], f"HSTS {hsts[1]}; HTTP redirects to HTTPS.", hsts[2] + [("HTTP", f"{r.status} -> {loc}")],
                  hsts[3] + "\n\n" + r.evidence(0, ("location",)))
    elif r.status < 300:
        s.put("https_redirect", "fail", url, f"{url} serves content over HTTP without redirecting to HTTPS.",
              [("URL", url), ("Status", r.status)], r.evidence(300))
        if "hsts" not in s.results:
            s.put("hsts", "fail", url, "HTTP is not redirected to HTTPS, so HSTS is not reached on first visits.",
                  [("URL", url), ("Status", r.status)], r.evidence(0))
    else:
        s.put("https_redirect", "na", url, f"HTTP answers {r.status}", [("URL", url)])
        if hsts:
            s.put("hsts", "pass", hsts[0], f"HSTS {hsts[1]}.", hsts[2], hsts[3])
