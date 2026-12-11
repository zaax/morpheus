"""Shared building blocks for tools."""
from __future__ import annotations

import ipaddress
import os
import tempfile
from contextlib import contextmanager
from typing import Callable, Iterator

from .. import bins
from ..config import env_bool, env_int
from ..validate import Exclusions
from . import parsers
from .base import ToolContext


@contextmanager
def tempdir(prefix: str = "morpheus-") -> Iterator[str]:
    with tempfile.TemporaryDirectory(prefix=prefix) as d:
        os.chmod(d, 0o700)
        yield d


def write_list(directory: str, name: str, items) -> str:
    path = os.path.join(directory, name)
    with open(path, "w") as f:
        for it in items:
            f.write(f"{it}\n")
    return path


def host_type(host: str) -> str:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return "ip"
    except ValueError:
        pass
    from ..validate import root_domain
    return "domain" if root_domain(host) == host else "subdomain"


def run_httpx(ctx: ToolContext, targets: list[str], *, timeout: float, on_result: Callable[[dict], None],
              workdir: str, threads: int | None = None) -> int:
    if not targets:
        return 0
    httpx = bins.require("httpx")
    lst = write_list(workdir, "httpx-in.txt", targets)
    argv = [httpx, "-l", lst, "-json", "-silent", "-nc", "-duc", "-title", "-td", "-sc", "-server", "-cdn",
            "-ip", "-cname", "-location", "-timeout", str(env_int("MORPHEUS_HTTPX_TIMEOUT", 8)), "-retries", "1",
            "-t", str(threads or env_int("MORPHEUS_HTTPX_THREADS", 50)),
            "-rl", str(env_int("MORPHEUS_HTTPX_RATE", 150))]

    def _item(item: dict):
        r = parsers.parse_httpx(item)
        if r:
            on_result(r)

    return ctx.run_jsonl(argv, timeout=timeout, on_item=_item, label="httpx")


def emit_http_result(ctx: ToolContext, r: dict, excl: Exclusions, source: str = "httpx") -> bool:
    """url asset + serves edge from host (+ port) + technology assets with runs edges."""
    if excl.url(r["url"]):
        return False
    meta = {"status_code": r["status_code"], "title": r["title"], "tech": r["tech"], "webserver": r["webserver"],
            "port": r["port"], "ips": r["ips"][:10], "cdn": r["cdn"], "waf": r["cdn"] if r.get("cdn_type") == "waf" else None,
            "location": r["location"]}
    tags = ["live"]
    if r["cdn"]:
        tags.append("cdn")
    ctx.asset("url", r["url"], status="verified", tags=tags, metadata=meta, source=source)
    host = r["host"]
    if host:
        ht = host_type(host)
        ctx.asset(ht, host, status="verified", source=source)
        ctx.edge((ht, host), ("url", r["url"]), "serves")
    names: dict[str, str] = {}  # lowercase -> first spelling (Wappalyzer "Nginx" vs Server header "nginx")
    for t in r["tech"]:
        tv = parsers.tech_value(t)
        if tv:
            names.setdefault(tv.lower(), tv)
    ws = (r["webserver"] or "").strip()
    if ws and len(ws) < 100:
        names.setdefault(ws.lower(), ws)
    for tv in names.values():
        ctx.asset("technology", tv, status="verified", source=source)
        ctx.edge(("url", r["url"]), ("technology", tv), "runs")
    return True


def run_nuclei(ctx: ToolContext, targets: list[str], *, severities: list[str], tags: list[str], timeout: float,
               workdir: str, on_finding: Callable[[dict], None], exclude_tags: list[str] | None = None) -> int:
    if not targets:
        return 0
    nuclei = bins.require("nuclei")
    lst = write_list(workdir, "nuclei-in.txt", targets)
    argv = [nuclei, "-l", lst, "-jsonl", "-silent", "-nc", "-duc", "-severity", ",".join(severities),
            "-rl", str(env_int("MORPHEUS_NUCLEI_RATE", 50)), "-c", str(env_int("MORPHEUS_NUCLEI_CONCURRENCY", 10)),
            "-timeout", "10", "-retries", "1", "-no-mhe"]
    if tags:
        argv += ["-tags", ",".join(tags)]
    if exclude_tags:
        argv += ["-etags", ",".join(exclude_tags)]
    if not env_bool("MORPHEUS_NUCLEI_INTERACTSH", False):
        argv.append("-ni")

    def _item(item: dict):
        f = parsers.parse_nuclei(item)
        if f:
            on_finding(f)

    return ctx.run_jsonl(argv, timeout=timeout, on_item=_item, label="nuclei")


def checklist_name(tool: str, hosts: list[str]) -> str:
    hosts = sorted(set(h for h in hosts if h))
    if not hosts:
        return f"Hypnus – {tool}"
    label = hosts[0] if len(hosts) == 1 else f"{hosts[0]} +{len(hosts) - 1}"
    return f"Hypnus – {tool} – {label}"


def make_finding(scanner: str, fid: str, target: str, title: str, severity: str, *, summary: str,
                 rows: list[tuple[str, object]] | None = None, recommendation: str | None = None,
                 evidence: str | None = None, refs: list[dict] | None = None) -> dict:
    """Finding dict (key <scanner>:<id>:<target>) with escaped HTML."""
    esc = parsers.esc
    sev = parsers.norm_severity(severity)
    d = [f"<p>{esc(summary)}</p>"]
    table = [(k, v) for k, v in (rows or []) if v not in (None, "", [])]
    if table:
        d.append("<table>" + "".join(
            f"<tr><th>{esc(k)}</th><td>{esc(', '.join(map(str, v)) if isinstance(v, list) else v)}</td></tr>"
            for k, v in table) + "</table>")
    if recommendation:
        d.append(f"<p><strong>Recommendation:</strong> {esc(recommendation)}</p>")
    return {
        "key": f"{scanner}:{fid}:{target}",
        "scanner": scanner,
        "title": title[:250],
        "severity": sev,
        "description_html": "\n".join(d),
        "evidence_html": f"<pre>{esc(evidence[:6000])}</pre>" if evidence else None,
        "risk": parsers.risk(sev),
        "asset_refs": refs if refs is not None else parsers.target_refs(target),
        "status": "pending",
    }


def emit_findings(ctx: ToolContext, checklist: str, findings: list[dict], flt) -> int:
    """Threshold + category filter (categories via findings_policy.classify), then upsert."""
    from .findings_policy import classify

    keep = []
    for f in findings:
        cats = classify(f["title"], f["key"].split(":", 2)[1])
        if flt.accept(f["severity"], cats or None):
            keep.append(f)
            ctx.log(f"  [{f['severity']}] {f['title']}  {f['key'].split(':', 2)[2]}")
    if keep:
        ctx.findings(checklist, keep)
    return len(keep)


def job_timeout(ctx: ToolContext, default: int) -> float:
    return max(60, (ctx.job.get("timeout_seconds") or default) - 30)
