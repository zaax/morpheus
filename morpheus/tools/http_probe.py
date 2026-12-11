"""http.probe - httpx on given hosts/URLs -> url + technology assets."""
from __future__ import annotations

import sys

from ..targets import policy_for
from ..validate import Exclusions, ValidationError, as_list, explicit_scope, target_url_or_host
from .base import ToolContext, run_cli
from .common import emit_http_result, run_httpx, tempdir

SLUG = "http.probe"
DESCRIPTION = "httpx on given hosts/URLs -> url assets (status, title, tech) + technology assets"
PARAMS = {"targets": "list of hosts or http(s) URLs (max 5000)", "exclude": "optional list of hosts/IPs/CIDRs",
          "scope": "optional explicit IPs/CIDRs (private addresses are only probed when in scope)"}
RESUMABLE = False


def validate(params: dict) -> dict:
    targets = []
    for i, t in enumerate(as_list(params.get("targets"), "targets", 5000)):
        targets.append(target_url_or_host(t, f"targets[{i}]"))
    if not targets:
        raise ValidationError("targets: at least one host or URL required")
    excl = [str(x) for x in as_list(params.get("exclude"), "exclude", 1000)]
    Exclusions(excl)  # validates
    return {"targets": list(dict.fromkeys(targets)), "exclude": excl, "scope": explicit_scope(params.get("scope"))}


def default_timeout(params: dict) -> int:
    return 1800


def run(ctx: ToolContext) -> int:
    excl = Exclusions(ctx.params["exclude"])
    targets = [t for t in ctx.params["targets"] if not excl.value(t)]
    targets = policy_for(ctx.params["targets"], ctx.params.get("scope")).filter_hosts(targets, ctx.log)
    ctx.log(f"http.probe: {len(targets)} target(s)")
    ctx.progress("web", 0, f"probing {len(targets)} targets")
    live = 0

    def on_result(r: dict):
        nonlocal live
        if emit_http_result(ctx, r, excl):
            live += 1
            ctx.log(f"  {r['status_code']} {r['url']}  [{r['title'] or ''}] {', '.join(r['tech'][:6])}")

    with tempdir() as wd:
        rc = run_httpx(ctx, targets, timeout=max(60, (ctx.job.get("timeout_seconds") or 1800) - 30),
                       on_result=on_result, workdir=wd)
    ctx.flush()
    ctx.progress("web", 100, f"{live} live web services", ctx.counts)
    ctx.log(f"done: {live} live URL(s)")
    return 0 if rc in (0, -9) or live else 1


if __name__ == "__main__":
    run_cli(sys.modules[__name__])
