"""takeover.check - subdomain takeover: nuclei takeover templates + dangling CNAME check."""
from __future__ import annotations

import re
import sys
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit

from ..targets import policy_for
from ..validate import Exclusions, ValidationError, as_list, explicit_scope, target_url_or_host
from . import dnswire, parsers
from .base import ToolContext, run_cli
from .common import checklist_name, emit_findings, host_type, job_timeout, make_finding, run_nuclei, tempdir
from .findings_policy import FindingFilter, severities_at_or_above, validate_common
from .nuclei_scan import ensure_templates

SLUG = "takeover.check"
DESCRIPTION = "Subdomain takeover: nuclei takeover templates + CNAMEs pointing at names that do not exist"
PARAMS = {"targets": "list of hosts or URLs (max 5000)", "min_severity": "info|low|medium|high|critical (default low)",
          "exclude": "optional hosts", "scope": "optional explicit IPs/CIDRs"}
RESUMABLE = False
SCANNER = "takeover"


def validate(params: dict) -> dict:
    hosts = []
    for i, t in enumerate(as_list(params.get("targets"), "targets", 5000)):
        v = target_url_or_host(t, f"targets[{i}]")
        hosts.append(urlsplit(v).hostname if re.match(r"^https?://", v) else v)
    if not hosts:
        raise ValidationError("targets: at least one host required")
    excl = [str(x) for x in as_list(params.get("exclude"), "exclude", 1000)]
    Exclusions(excl)
    return {"hosts": list(dict.fromkeys(hosts)), "exclude": excl, "scope": explicit_scope(params.get("scope")),
            **validate_common(params)}


def default_timeout(params: dict) -> int:
    return 3600


def cname_chain(host: str) -> tuple[list[str], str]:
    """(CNAME chain, rcode) of host's A lookup."""
    try:
        r = dnswire.query(host, "A")
    except dnswire.DNSError:
        return [], "ERROR"
    return [rr["data"] for rr in r["answers"] if rr["type"] == "CNAME"], r["rcode"]


def run(ctx: ToolContext) -> int:
    p = ctx.params
    excl = Exclusions(p["exclude"])
    hosts = [h for h in p["hosts"] if not excl.host(h)]
    hosts = policy_for(hosts, p.get("scope")).filter_hosts(hosts, ctx.log)
    if not hosts:
        ctx.log("[scope] no target left")
        return 2
    ctx.log(f"takeover.check: {len(hosts)} host(s)")
    ctx.progress("dns", 0, "resolving CNAMEs")
    with ThreadPoolExecutor(max_workers=16) as ex:
        chains = dict(zip(hosts, ex.map(cname_chain, hosts)))
    flt = FindingFilter(p["min_severity"], p["categories"])
    name = checklist_name("takeover", hosts)
    findings = []
    for h, (chain, rcode) in chains.items():
        if chain:
            ctx.asset(host_type(h), h, source=SCANNER, metadata={"cname": chain[:5]})
        if chain and rcode == "NXDOMAIN":
            findings.append(make_finding(
                SCANNER, "dangling-cname", h, f"Dangling CNAME to {chain[-1]}", "high",
                summary=f"{h} points (CNAME) to {chain[-1]}, which does not exist. Registering that name takes over {h}.",
                rows=[("Host", h), ("CNAME chain", chain)], recommendation="Remove the DNS record or reclaim the target.",
                refs=[parsers.host_ref(h)]))
    emit_findings(ctx, name, findings, flt)
    ctx.log(f"{sum(1 for c, _ in chains.values() if c)} host(s) with a CNAME, {len(findings)} dangling")
    ctx.progress("nuclei", 30, "nuclei takeover templates", flt.counts())
    ensure_templates(ctx)
    pending: list[dict] = []

    def on_finding(f: dict):
        if flt.accept(f["severity"]):
            pending.append(f)
            ctx.log(f"  [{f['severity']}] {f['title']}  {f['key'].split(':', 2)[2]}")

    with tempdir() as wd:
        rc = run_nuclei(ctx, hosts, severities=severities_at_or_above(p["min_severity"]), tags=["takeover"],
                        timeout=job_timeout(ctx, 3600) - 60, workdir=wd, on_finding=on_finding,
                        exclude_tags=["dos", "fuzz", "intrusive", "bruteforce"])
    if pending:
        ctx.findings(name, pending)
    c = flt.counts()
    ctx.progress("nuclei", 100, f"{c['imported']} findings", {**ctx.counts, **c})
    ctx.log(f"done: {c['found']} found, {c['imported']} imported")
    return 0 if rc in (0, -9) else rc


if __name__ == "__main__":
    run_cli(sys.modules[__name__])
