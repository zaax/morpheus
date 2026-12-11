"""Security headers of the landing page and header-based request probes."""
from __future__ import annotations

import re
import secrets
from urllib.parse import urljoin

from ..client import REDIRECT_CODES
from ..html import PageParser
from ..scan import Scan, check

HSTS_MIN_AGE = 31536000


def parse_csp(value: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for policy in value.split(","):
        for part in policy.split(";"):
            bits = part.strip().split()
            if bits and bits[0].lower() not in out:
                out[bits[0].lower()] = [b.lower() for b in bits[1:]]
    return out


def csp_weaknesses(value: str) -> list[str]:
    d = parse_csp(value)
    out = []
    script = d.get("script-src", d.get("default-src"))
    if script is None:
        out.append("no script-src or default-src")
    else:
        hashed = any(s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for s in script)
        dynamic = "'strict-dynamic'" in script
        if "'unsafe-inline'" in script and not hashed:
            out.append("script-src allows 'unsafe-inline'")
        if "'unsafe-eval'" in script:
            out.append("script-src allows 'unsafe-eval'")
        wide = [s for s in script if s in ("*", "http:", "https:", "data:") or s.startswith("http://")]
        if wide and not dynamic:
            out.append(f"script-src allows {', '.join(wide)}")
    obj = d.get("object-src", d.get("default-src"))
    if obj is None:
        out.append("no object-src or default-src")
    elif "*" in obj or "data:" in obj:
        out.append("object-src is not restricted")
    return out


def hsts_max_age(value: str) -> int | None:
    m = re.search(r"(?i)max-age\s*=\s*\"?(\d+)", value or "")
    return int(m.group(1)) if m else None


@check("hsts", "csp_missing", "csp_weak", "clickjacking", "content_sniffing", "referrer_policy", "permissions_policy",
       "cross_origin_isolation", "content_type", "charset")
def security_headers(s: Scan) -> None:
    r = s.base
    hdr = ("strict-transport-security", "content-security-policy", "x-frame-options", "x-content-type-options",
           "referrer-policy", "permissions-policy", "feature-policy", "cross-origin-opener-policy",
           "cross-origin-resource-policy", "cross-origin-embedder-policy", "content-type")
    url = r.final_url
    ev = r.evidence(0, hdr)
    header_checks = ["hsts", "csp_missing", "csp_weak", "clickjacking", "content_sniffing", "referrer_policy",
                     "permissions_policy", "cross_origin_isolation", "content_type", "charset"]
    if r.status >= 400:
        s.na(header_checks, f"landing page answers {r.status}")
        return
    if r.status in REDIRECT_CODES:
        s.na(header_checks, f"landing page redirects out of scope to {r.redirected_out}")
        return
    https = url.startswith("https://")
    if https:
        sts = r.h("strict-transport-security")
        age = hsts_max_age(sts)
        row = [("URL", url), ("Strict-Transport-Security", sts or "(missing)")]
        if not sts:
            s.put("hsts", "fail", url, f"{url} sends no Strict-Transport-Security header.", row, ev)
        elif age is None or age < HSTS_MIN_AGE:
            s.put("hsts", "fail", url, f"max-age is {age if age is not None else 'missing'}, below one year.", row, ev)
        else:
            extra = ", ".join(x for x in ("includeSubDomains", "preload") if x.lower() in sts.lower())
            s.hsts_ok = (url, f"max-age={age}{'; ' + extra if extra else ''}", row, ev)
    else:
        s.put("hsts", "na", url, "the page is served over plain HTTP")
    page = s.base_page or PageParser()
    html = r.is_html
    csp = r.h("content-security-policy") or page.meta_csp
    if not html:
        s.na(["csp_missing", "csp_weak", "clickjacking", "referrer_policy", "permissions_policy",
              "cross_origin_isolation", "charset"], "landing page is not HTML")
    else:
        row = [("URL", url), ("Content-Security-Policy", csp or "(missing)")]
        if csp:
            s.put("csp_missing", "pass", url, "A Content-Security-Policy is enforced.", row, ev)
            weak = csp_weaknesses(csp)
            if weak:
                s.put("csp_weak", "fail", url, "The Content-Security-Policy does not restrict scripts: " + "; ".join(weak) + ".",
                      row + [("Weaknesses", weak)], ev)
            else:
                s.put("csp_weak", "pass", url, "The Content-Security-Policy restricts script and object sources.", row, ev)
        else:
            ro = r.h("content-security-policy-report-only")
            s.put("csp_missing", "fail", url, f"{url} sends no enforced Content-Security-Policy"
                  + (" (only Report-Only)." if ro else "."), row, ev)
            s.put("csp_weak", "na", url, "no Content-Security-Policy")
        xfo = r.h("x-frame-options").strip().lower()
        fa = parse_csp(r.h("content-security-policy")).get("frame-ancestors")
        row = [("URL", url), ("X-Frame-Options", xfo or "(missing)"), ("frame-ancestors", " ".join(fa) if fa is not None else "(missing)")]
        if (fa is not None and "*" not in fa and "https:" not in fa and "http:" not in fa) or xfo in ("deny", "sameorigin"):
            s.put("clickjacking", "pass", url, "Framing by other sites is restricted.", row, ev)
        else:
            s.put("clickjacking", "fail", url, f"{url} can be framed by any site.", row, ev)
        rp = [v.strip().lower() for v in r.h("referrer-policy").split(",") if v.strip()]
        pol = rp[-1] if rp else page.meta_referrer
        row = [("URL", url), ("Referrer-Policy", pol or "(missing)")]
        if not pol:
            s.put("referrer_policy", "fail", url, "No Referrer-Policy is set.", row, ev)
        elif pol in ("unsafe-url", "no-referrer-when-downgrade"):
            s.put("referrer_policy", "fail", url, f"Referrer-Policy {pol} sends full URLs to other sites.", row, ev)
        else:
            s.put("referrer_policy", "pass", url, f"Referrer-Policy is {pol}.", row, ev)
        pp = r.h("permissions-policy") or r.h("feature-policy")
        row = [("URL", url), ("Permissions-Policy", pp or "(missing)")]
        s.put("permissions_policy", "pass" if pp else "fail", url,
              "A Permissions-Policy is set." if pp else "No Permissions-Policy is set.", row, ev)
        coop = r.h("cross-origin-opener-policy").split(";")[0].strip().lower()
        corp = r.h("cross-origin-resource-policy").strip().lower()
        row = [("URL", url), ("Cross-Origin-Opener-Policy", coop or "(missing)"),
               ("Cross-Origin-Resource-Policy", corp or "(missing)")]
        if coop in ("same-origin", "same-origin-allow-popups") and corp in ("same-origin", "same-site"):
            s.put("cross_origin_isolation", "pass", url, "COOP and CORP are set.", row, ev)
        else:
            s.put("cross_origin_isolation", "fail", url, "Cross-origin isolation headers are missing or permissive.", row, ev)
        ct = r.ctype
        row = [("URL", url), ("Content-Type", ct or "(missing)")]
        if "charset=" in ct or page.meta_charset:
            s.put("charset", "pass", url, "The character set is specified.", row, ev)
        else:
            s.put("charset", "fail", url, "Neither the Content-Type header nor the document specifies a character set.", row, ev)
    nosniff = r.h("x-content-type-options").strip().lower()
    row = [("URL", url), ("X-Content-Type-Options", nosniff or "(missing)")]
    s.put("content_sniffing", "pass" if nosniff == "nosniff" else "fail", url,
          "X-Content-Type-Options: nosniff is set." if nosniff == "nosniff" else "X-Content-Type-Options: nosniff is not set.",
          row, ev)
    missing = [x.url for x, _ in s.pages if x.status == 200 and x.body and not x.ctype]
    if missing:
        s.put("content_type", "fail", missing[0], "Responses with a body lack a Content-Type header.",
              [("URLs", missing[:10])], ev)
    else:
        s.put("content_type", "pass", url, "Every inspected response with a body has a Content-Type.",
              [("URLs", [x.url for x, _ in s.pages][:10])], ev)


@check("url_override", active=True)
def url_override(s: Scan) -> None:
    url = s.base.final_url
    nx = f"/{s.marker}-nx"
    direct = s.c.get(urljoin(url, nx))
    if not direct.status or direct.status == s.base.status:
        s.put("url_override", "na", url, "a missing path answers like the page itself")
        return
    for hdr in ("X-Original-URL", "X-Rewrite-URL"):
        r = s.c.get(url, headers={hdr: nx})
        if r.status == direct.status and r.status != s.base.status:
            s.put("url_override", "fail", url, f"The {hdr} header overrides the requested path.",
                  [("URL", url), ("Header", f"{hdr}: {nx}"), ("Normal", s.base.status), ("With header", r.status)],
                  r.evidence(0))
            return
    s.put("url_override", "pass", url, "X-Original-URL and X-Rewrite-URL are ignored.", [("URL", url)])


@check("host_header", active=True)
def host_header(s: Scan) -> None:
    evil = f"{s.marker}.example"
    url = s.base.final_url
    sep = "&" if "?" in url else "?"
    tests = [({"X-Forwarded-Host": evil}, f"{url}{sep}cb={secrets.token_hex(4)}"),
             ({"Host": evil}, f"{url}{sep}cb={secrets.token_hex(4)}")]
    answered = []
    for hdr, u in tests:
        r = s.c.get(u, headers=hdr)
        if not r.status:
            continue
        answered.append(u)
        if (evil in r.h("location")) or (r.status < 400 and evil in r.text):
            name = next(iter(hdr))
            where = "Location" if evil in r.h("location") else "the response body"
            s.put("host_header", "fail", u, f"A foreign {name} header value is reflected in {where}.",
                  [("URL", url), ("Header", f"{name}: {evil}")], r.evidence(300, ("location",)))
            return
    if answered:
        s.put("host_header", "pass", url, "Foreign Host and X-Forwarded-Host values are not reflected.", [("URL", url)])
    else:
        s.put("host_header", "na", url, "no answer")
