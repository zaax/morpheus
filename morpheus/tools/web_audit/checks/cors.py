"""Cross-origin resource sharing with foreign and null origins."""
from __future__ import annotations

from ..scan import Scan, check


@check("cors", active=True)
def cors(s: Scan) -> None:
    url = s.base.final_url
    evil = f"https://{s.marker}.example"
    out = []
    for origin in (evil, "null"):
        r = s.c.get(url, headers={"Origin": origin})
        if r.status == 0:
            continue
        acao = r.h("access-control-allow-origin").strip()
        cred = r.h("access-control-allow-credentials").strip().lower() == "true"
        out.append((origin, r, acao, cred))
    if not out:
        s.put("cors", "na", url, "no answer")
        return
    bad = [(o, r, a, c) for o, r, a, c in out if a and (a == o or (o != "null" and s.marker in a))]
    rows = [(f"Origin {o}", f"ACAO {a or '(none)'}{'; credentials' if c else ''}") for o, _, a, c in out]
    if bad:
        o, r, _a, c = bad[0]
        s.put("cors", "fail", url, f"The origin {o} is trusted" + (" with credentials." if c else "."),
              [("URL", url)] + rows, r.evidence(0), "high" if c else None)
    else:
        s.put("cors", "pass", url, "Foreign and null origins are not trusted.", [("URL", url)] + rows, out[0][1].evidence(0))
