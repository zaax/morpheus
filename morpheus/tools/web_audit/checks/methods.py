"""Advertised HTTP methods and TRACE."""
from __future__ import annotations

from ..scan import Scan, check

DANGEROUS_METHODS = {"PUT", "DELETE", "CONNECT", "PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK"}


@check("http_methods", "trace_method", active=True)
def methods(s: Scan) -> None:
    url = s.base.final_url
    r = s.c.request("OPTIONS", url)
    if r.status == 0:
        s.put("http_methods", "na", url, f"OPTIONS got no answer ({r.error})")
    else:
        allow = {m.strip().upper() for m in (r.h("allow") + "," + r.h("public")).split(",") if m.strip()}
        bad = sorted(allow & DANGEROUS_METHODS) if 200 <= r.status < 300 else []
        rows = [("URL", url), ("Status", r.status), ("Allow", ", ".join(sorted(allow)) or "(none)")]
        if bad:
            s.put("http_methods", "fail", url, f"OPTIONS advertises {', '.join(bad)}.", rows, r.evidence(0))
        else:
            s.put("http_methods", "pass", url, "No dangerous methods are advertised.", rows, r.evidence(0))
    r = s.c.request("TRACE", url, headers={s.probe_header: s.marker})
    if r.status == 0:
        s.put("trace_method", "na", url, f"TRACE got no answer ({r.error})")
    elif 200 <= r.status < 300 and s.marker in r.text:
        s.put("trace_method", "fail", url, "TRACE echoes the request including its headers.", [("URL", url), ("Status", r.status)],
              r.evidence(400))
    else:
        s.put("trace_method", "pass", url, f"TRACE answers {r.status} without echoing the request.",
              [("URL", url), ("Status", r.status)], r.evidence(0))
