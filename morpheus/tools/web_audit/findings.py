"""Check results to findings, and the target's assets."""
from __future__ import annotations

from urllib.parse import urlsplit

from .. import parsers
from ..base import ToolContext
from ..common import host_type, make_finding
from .client import Resp
from .scan import CHECKS, Result

SCANNER = "morpheus"


def to_finding(root: str, res: Result) -> dict | None:
    meta = CHECKS[res.check]
    if res.verdict not in ("pass", "fail") or (res.verdict == "pass" and not meta["marks_pass"]):
        return None
    rows = [("Check", res.check), ("Result", res.verdict)] + list(res.rows) + [("Method", meta["method"])]
    fail = res.verdict == "fail"
    f = make_finding(SCANNER, res.check, root, meta["title"] if fail else meta["pass_title"],
                     (res.severity or meta["severity"]) if fail else "info", summary=res.summary, rows=rows,
                     recommendation=meta["recommendation"] if fail else None, evidence=res.evidence or None,
                     refs=parsers.url_refs(root))
    if not fail:
        f["status"] = "passed"
        f["risk"] = None
    f["catalog_key"] = meta["item_key"]
    f["result"] = res.verdict
    return f


def emit_assets(ctx: ToolContext, root: str, base: Resp | None) -> None:
    if not base or not base.status:
        return
    ctx.asset("url", root.rstrip("/") if urlsplit(root).path in ("", "/") else root, status="verified", source=SCANNER,
              metadata={"status_code": base.status, "webserver": base.h("server")[:100] or None})
    host = urlsplit(root).hostname or ""
    if host:
        ht = host_type(host)
        ctx.asset(ht, host, status="verified", source=SCANNER)
        ctx.edge((ht, host), ("url", root.rstrip("/") if urlsplit(root).path in ("", "/") else root), "serves")
