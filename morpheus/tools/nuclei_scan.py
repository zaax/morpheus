"""nuclei.scan - nuclei templates on URLs -> findingsUpsert (key nuclei:<template-id>:<matched-at>)."""
from __future__ import annotations

import os
import sys
from pathlib import Path
from urllib.parse import urlsplit

from .. import bins
from ..targets import policy_for
from ..validate import ValidationError, as_list, choice, explicit_scope, tag, target_url
from .base import ToolContext, run_cli
from .common import run_nuclei, tempdir
from .findings_policy import FindingFilter, nuclei_tags, severities_at_or_above, validate_common
from .parsers import SEVERITIES

SLUG = "nuclei.scan"
DESCRIPTION = "nuclei templates on URLs -> findings (checklist 'Hypnus – nuclei – <host>')"
PARAMS = {"targets": "list of http(s) URLs (max 2000)",
          "min_severity": "info|low|medium|high|critical (default low) - scan + import threshold",
          "categories": "list of categories -> nuclei tags; [] = safe default set",
          "severity": "optional explicit list of severities (intersected with min_severity)",
          "tags": "optional explicit nuclei tags (only way to enable dos/fuzz/intrusive)",
          "scope": "optional explicit IPs/CIDRs (private addresses are only scanned when in scope)"}
RESUMABLE = False


def validate(params: dict) -> dict:
    targets = [target_url(t, f"targets[{i}]") for i, t in enumerate(as_list(params.get("targets"), "targets", 2000))]
    if not targets:
        raise ValidationError("targets: at least one URL required")
    common = validate_common(params)
    allowed = severities_at_or_above(common["min_severity"])
    sev = [choice(s, "severity", SEVERITIES) for s in as_list(params.get("severity"), "severity", 5)]
    sev = [s for s in sev if s in allowed] if sev else allowed
    if not sev:
        raise ValidationError("severity: nothing left at or above min_severity")
    explicit = [tag(t, "tags") for t in as_list(params.get("tags"), "tags", 50)]
    tags, etags = nuclei_tags(common["categories"], explicit)
    return {"targets": list(dict.fromkeys(targets)), "severity": sev, "tags": tags, "exclude_tags": etags,
            "scope": explicit_scope(params.get("scope")), **common}


def default_timeout(params: dict) -> int:
    return 7200


def ensure_templates(ctx: ToolContext) -> None:
    home = Path(os.environ.get("HOME", str(Path.home())))
    tdir = home / "nuclei-templates"
    if tdir.is_dir() and any(tdir.iterdir()):
        return
    ctx.log("nuclei templates missing - installing (nuclei -ut)")
    ctx.run_lines([bins.require("nuclei"), "-ut", "-silent", "-nc"], timeout=600, on_line=lambda _line: None,
                  label="nuclei -ut")


def checklist_name(targets: list[str]) -> str:
    hosts = sorted({urlsplit(t).hostname or t for t in targets})
    label = hosts[0] if len(hosts) == 1 else f"{hosts[0]} +{len(hosts) - 1}"
    return f"Hypnus – nuclei – {label}"


def run(ctx: ToolContext) -> int:
    p = ctx.params
    targets = policy_for(p["targets"], p.get("scope")).filter_hosts(p["targets"], ctx.log)
    if not targets:
        ctx.log("[scope] no target left to scan")
        return 2
    p = {**p, "targets": targets}
    ensure_templates(ctx)
    name = checklist_name(p["targets"])
    ctx.log(f"nuclei: {len(p['targets'])} target(s), severity={','.join(p['severity'])}, tags={','.join(p['tags'])}")
    ctx.progress("scan", 0, "running nuclei")
    pending: list[dict] = []
    flt = FindingFilter(p["min_severity"])

    def on_finding(f: dict):
        if not flt.accept(f["severity"]):
            return
        pending.append(f)
        ctx.log(f"  [{f['severity']}] {f['title']}  {f['key'].split(':', 2)[2]}")
        if len(pending) >= 20:
            ctx.findings(name, pending[:])
            pending.clear()
            ctx.progress("scan", None, f"{flt.imported} findings", flt.counts())

    with tempdir() as wd:
        rc = run_nuclei(ctx, p["targets"], severities=p["severity"], tags=p["tags"],
                        timeout=max(60, (ctx.job.get("timeout_seconds") or 7200) - 30), workdir=wd,
                        on_finding=on_finding, exclude_tags=p["exclude_tags"])
    if pending:
        ctx.findings(name, pending)
    c = flt.counts()
    ctx.progress("scan", 100, f"{c['found']} found, {c['imported']} imported, {c['below_threshold']} below threshold", c)
    ctx.log(f"done: {c['found']} found, {c['imported']} imported, {c['below_threshold']} below threshold")
    return 0 if rc in (0, -9) else rc


if __name__ == "__main__":
    run_cli(sys.modules[__name__])
