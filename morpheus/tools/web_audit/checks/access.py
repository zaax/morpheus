"""Authenticated access-control checks: broken access control (an auth-required resource served without the
session) and IDOR (a neighbouring object id returning another owner's data to the logged-in user).

Both run only with an authenticated session and are read-only, non-destructive and in-scope. They are
conservative by design: broken access control requires the logged-in principal's identity marker to appear in
both the authenticated and the unauthenticated response (proving user-specific content leaks without a session),
and IDOR requires a clear ownership differential between neighbouring ids plus a control id that shows the
endpoint addresses distinct records. No credential or token ever reaches the evidence.
"""
from __future__ import annotations

import re
from urllib.parse import parse_qsl, urlsplit, urlunsplit

from ..scan import Scan, check
from .injection import similar

ID_PARAM = re.compile(r"(?i)^(?:id|[a-z]*_?id|uid|user|userid|account|acct|order|orderid|doc|docid|pid|num|number|"
                      r"invoice|ticket|record|item|object|customer|profile|msg|message|note|file|page)s?$")
NUMERIC = re.compile(r"^\d{1,12}$")
DENIED = re.compile(r"(?i)access denied|forbidden|not authori[sz]ed|unauthori[sz]ed|permission denied|"
                    r"you (?:are )?not allowed|login required|please log ?in|authentication required")
OWNER_KEY = re.compile(r"(?i)[\"']?(email|username|user_?name|owner|login|account|holder|name|user)[\"']?\s*[:=]\s*"
                       r"[\"']?([^\"',}\s<>&]{2,80})")
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


def candidates(s: Scan) -> list[tuple[str, object]]:
    """Clean authenticated GET responses (crawled pages and probe baselines), 2xx with a body, no scan marker."""
    out: dict[str, object] = {}
    for r, _ in s.pages:
        if r.status and r.status < 400 and r.body and s.marker not in r.url and r.method == "GET":
            out.setdefault(r.final_url or r.url, r)
    for pt in s.points:
        b = pt.get("baseline")
        if b is not None and b.status and b.status < 400 and b.body and s.marker not in b.url and b.method == "GET":
            out.setdefault(b.final_url or b.url, b)
    return list(out.items())


def has_id(url: str) -> bool:
    parts = urlsplit(url)
    for k, v in parse_qsl(parts.query, keep_blank_values=True):
        if ID_PARAM.search(k) or NUMERIC.match(v):
            return True
    return any(NUMERIC.match(seg) for seg in parts.path.split("/"))


def find_numeric_id(url: str):
    """(rebuild(n) -> url, current_n) for the first numeric id in the query, else the last numeric path segment."""
    parts = urlsplit(url)
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    for i, (k, v) in enumerate(pairs):
        if NUMERIC.match(v) and (ID_PARAM.search(k) or len(v) <= 9):
            def rebuild(n, i=i):
                np = [(kk, (str(n) if j == i else vv)) for j, (kk, vv) in enumerate(pairs)]
                q = "&".join(f"{kk}={vv}" for kk, vv in np)
                return urlunsplit((parts.scheme, parts.netloc, parts.path, q, ""))
            return rebuild, int(v)
    segs = parts.path.split("/")
    for i in range(len(segs) - 1, -1, -1):
        if NUMERIC.match(segs[i]):
            def rebuild(n, i=i):
                ns = list(segs)
                ns[i] = str(n)
                return urlunsplit((parts.scheme, parts.netloc, "/".join(ns), parts.query, ""))
            return rebuild, int(segs[i])
    return None


def owner(text: str) -> str | None:
    m = OWNER_KEY.search(text or "")
    if m:
        return m.group(2).strip().lower()
    e = EMAIL.search(text or "")
    return e.group(0).lower() if e else None


@check("broken_access", active=True)
def broken_access(s: Scan) -> None:
    if not s.auth or not s.unauth:
        s.na(("broken_access",), "unauthenticated scan")
        return
    markers = s.auth.identity_markers()
    if not markers:
        s.na(("broken_access",), "no identity marker to confirm protected content")
        return
    tested = []
    for url, r in candidates(s):
        if len(tested) >= 15:
            break
        if not has_id(url):
            continue
        present = [m for m in markers if m in r.text]
        if not present:
            continue
        tested.append(url)
        u = s.unauth.get(url, follow=True)
        if not u.status or u.status >= 400:
            continue
        if DENIED.search(u.text):
            continue
        leaked = [m for m in present if m in u.text]
        if leaked and similar(u.status, len(u.body), r.status, len(r.body)):
            s.put("broken_access", "fail", url, "A resource that serves content specific to the logged-in user "
                  "returns the same content without any session, so authorization is not enforced on the server.",
                  [("Resource", url), ("Authenticated", f"{r.status}, {len(r.body)} bytes"),
                   ("Without session", f"{u.status}, {len(u.body)} bytes"),
                   ("Protected marker present unauthenticated", "yes")],
                  "Authenticated:\n" + r.evidence(300) + "\n\nWithout session:\n" + u.evidence(300))
            return
    if tested:
        s.put("broken_access", "pass", s.root, f"{len(tested)} protected resource(s) re-requested without a session; "
              "none served the user's content unauthenticated.", [("Resources", tested[:20])])
    else:
        s.na(("broken_access",), "no object-id resource with the identity marker found")


@check("idor", active=True)
def idor(s: Scan) -> None:
    if not s.auth or not s.unauth:
        s.na(("idor",), "unauthenticated scan")
        return
    tested = 0
    for url, r in candidates(s):
        if tested >= 8:
            break
        loc = find_numeric_id(url)
        if not loc:
            continue
        rebuild, n = loc
        own0 = owner(r.text)
        if own0 is None:
            continue
        tested += 1
        control = s.c.get(rebuild(n + 100003), follow=True)
        distinct = control.status >= 400 or not control.body or not similar(control.status, len(control.body),
                                                                            r.status, len(r.body))
        if not distinct:
            continue
        for nb in (n + 1, n - 1):
            if nb < 0:
                continue
            nr = s.c.get(rebuild(nb), follow=True)
            if not nr.status or nr.status >= 400 or DENIED.search(nr.text):
                continue
            if not similar(nr.status, len(nr.body), r.status, len(r.body)) or nr.text == r.text:
                continue
            own1 = owner(nr.text)
            if own1 and own1 != own0:
                s.put("idor", "fail", url, "Changing the object id in the request returns another owner's object to "
                      "the logged-in user, so object-level authorization is not enforced.",
                      [("Resource", url), ("Own object id", str(n)), ("Neighbour id", str(nb)),
                       ("Owner differs", "yes"), ("Control id " + str(n + 100003), f"{control.status}, distinct")],
                      "Own object (id " + str(n) + "):\n" + r.evidence(300) + "\n\nNeighbour (id " + str(nb) + "):\n"
                      + nr.evidence(300))
                return
    if tested:
        s.put("idor", "pass", s.root, f"{tested} numeric-id resource(s) probed with a neighbouring id; "
              "no other owner's object was returned.")
    else:
        s.na(("idor",), "no numeric-id resource with an owner marker found")
