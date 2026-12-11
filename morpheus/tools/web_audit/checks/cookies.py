"""Session and other cookie attributes."""
from __future__ import annotations

import re
from urllib.parse import urlsplit

from ..client import Resp, cookie_line, parse_cookie
from ..scan import CHECKS, Scan, check

SESSION_NAME = re.compile(r"(?i)sess|(?:^|[._-])sid$|auth|token|jwt|login|remember|identity|^\.aspnetcore\.|^jsessionid$|^asp\.net_")
NOT_SESSION = re.compile(r"(?i)csrf|xsrf|^_ga|^_gid|^_gat|^_gcl|^_fbp|^__utm|^_hj|^ajs_|^mp_|consent|^optanon|^__cf|^cf_|"
                         r"^awsalb|^awselb|^incap_|^visid_incap|^nlbi_|^bigipserver|^ts[0-9a-f]{6,}|^_dd_s$|^lang|^locale")


def is_session_cookie(name: str) -> bool:
    name = re.sub(r"^__(?:Host|Secure)-", "", name)
    return bool(SESSION_NAME.search(name)) and not NOT_SESSION.search(name)


def cookie_problems(c: dict, host: str) -> dict[str, str]:
    """check id -> problem for one session-like cookie."""
    a = c["attrs"]
    out = {}
    if "secure" not in a:
        out["cookie_secure"] = "no Secure"
    if "httponly" not in a:
        out["cookie_httponly"] = "no HttpOnly"
    ss = a.get("samesite", "").lower()
    if ss not in ("lax", "strict"):
        out["cookie_samesite"] = f"SameSite={a['samesite']}" if ss else "no SameSite"
    if not c["name"].startswith(("__Host-", "__Secure-")):
        out["cookie_prefix"] = "no __Host-/__Secure- prefix"
    dom = a.get("domain", "").lstrip(".").lower()
    if dom and dom != host and host.endswith("." + dom):
        out["cookie_domain"] = f"Domain={dom}"
    return out


@check("cookie_other", "cookie_secure", "cookie_httponly", "cookie_samesite", "cookie_prefix", "cookie_domain")
def cookies(s: Scan) -> None:
    found: dict[str, tuple[dict, Resp]] = {}
    for r in list(s.c.responses):
        for raw in r.cookies:
            ck = parse_cookie(raw)
            if ck["name"] and is_session_cookie(ck["name"]) and ck["name"] not in found:
                found[ck["name"]] = (ck, r)
    others = {}
    for r in list(s.c.responses):
        if r.url.startswith("https://"):
            for raw in r.cookies:
                ck = parse_cookie(raw)
                if ck["name"] and not is_session_cookie(ck["name"]):
                    others.setdefault(ck["name"], (ck, r))
    if others:
        insecure = sorted(n for n, (ck, _) in others.items() if "secure" not in ck["attrs"])
        rows = [("Cookies", [cookie_line(others[n][0]) for n in sorted(others)][:10])]
        ev = "\n\n".join(others[n][1].evidence(0, ("set-cookie",)) for n in (insecure or sorted(others))[:3])
        if insecure:
            s.put("cookie_other", "fail", others[insecure[0]][1].url,
                  f"Cookies set over HTTPS without Secure: {', '.join(insecure[:10])}.", rows, ev)
        else:
            s.put("cookie_other", "pass", next(iter(others.values()))[1].url, "Other cookies set over HTTPS have Secure.",
                  rows, ev)
    else:
        s.put("cookie_other", "na", s.root, "no other cookie set over HTTPS")
    checks = ["cookie_secure", "cookie_httponly", "cookie_samesite", "cookie_prefix", "cookie_domain"]
    if not found:
        s.na(checks, "no session-like cookie set on the inspected pages")
        return
    bad: dict[str, list[str]] = {c: [] for c in checks}
    for name, (ck, r) in found.items():
        host = (urlsplit(r.url).hostname or "").lower()
        for chk, why in cookie_problems(ck, host).items():
            bad[chk].append(f"{name}: {why}")
    names = sorted(found)
    first = found[names[0]][1]
    rows = [("Cookies", [cookie_line(found[n][0]) for n in names][:10])]
    ev = "\n\n".join(found[n][1].evidence(0, ("set-cookie",)) for n in names[:3])
    for chk in checks:
        title = CHECKS[chk]
        if bad[chk]:
            s.put(chk, "fail", first.url, f"{title['title']}: " + "; ".join(bad[chk][:10]) + ".", rows, ev)
        else:
            s.put(chk, "pass", first.url, f"Session-like cookies checked: {', '.join(names[:10])}.", rows, ev)
