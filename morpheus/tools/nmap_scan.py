"""nmap.scan - nmap -sT -Pn -> port + service assets (has_port / runs edges)."""
from __future__ import annotations

import os
import re
import sys

from .. import bins
from ..targets import TargetPolicy
from ..validate import ValidationError, explicit_scope, is_ip, normalize_ports, root_domain, target_host
from .base import ToolContext, run_cli
from .common import tempdir
from .parsers import parse_nmap_xml, port_value, service_value

SLUG = "nmap.scan"
DESCRIPTION = "nmap TCP connect scan (+ optional -sV) -> port and service assets"
PARAMS = {"target": "IP or host", "ports": "top100 | top1000 | all | '22,80,8000-8100' (default top1000)",
          "service_detection": "bool (default true)",
          "scope": "optional explicit IPs/CIDRs (private addresses are only scanned when in scope)"}
RESUMABLE = False

_PCT = re.compile(r"About ([\d.]+)% done")


def validate(params: dict) -> dict:
    target = params.get("target")
    if not target:
        raise ValidationError("target: required")
    sd = params.get("service_detection", True)
    if isinstance(sd, str):
        sd = sd.strip().lower() in ("1", "true", "yes", "on")
    return {"target": target_host(target, "target"), "ports": normalize_ports(params.get("ports")),
            "service_detection": bool(sd), "scope": explicit_scope(params.get("scope"))}


def default_timeout(params: dict) -> int:
    ports = str((params or {}).get("ports") or "")
    return 6 * 3600 if ports == "all" else 7200


def scan_addresses(p: dict, resolver=None) -> tuple[list[str], str | None]:
    """The checked IPs nmap scans (a hostname is resolved here, so nmap never resolves it itself)."""
    policy = TargetPolicy(list(p.get("scope") or []) + ([p["target"]] if is_ip(p["target"]) else []))
    why, ips = policy.host_reason(p["target"], resolver)
    if why:
        return [], why
    if not ips:
        return [], f"{p['target']} does not resolve"
    return ips, None


def build_argv(nmap: str, p: dict, xml_path: str, addresses: list[str] | None = None) -> list[str]:
    addresses = addresses or [p["target"]]
    argv = [nmap, "-sT", "-Pn", "-T4", "-n", "--stats-every", "30s",
            "--max-retries", "2", "-oX", xml_path]
    ports = p["ports"]
    if ports == "top100":
        argv += ["--top-ports", "100"]
    elif ports == "top1000":
        argv += ["--top-ports", "1000"]
    elif ports == "all":
        argv += ["-p-"]
    else:
        argv += ["-p", ports]
    if p["service_detection"]:
        argv += ["-sV", "--version-intensity", "5"]
    v4 = [a for a in addresses if ":" not in a]
    if not v4:  # nmap scans one address family per run: IPv4 if there is any
        argv.append("-6")
    addresses = v4 or addresses
    argv += addresses
    return argv


def emit_hosts(ctx: ToolContext, hosts: list[dict], target: str) -> int:
    n_ports = 0
    target_is_ip = is_ip(target)
    ht = "domain" if not target_is_ip and root_domain(target) == target else "subdomain"
    for h in hosts:
        if h["state"] != "up" and not h["ports"]:
            continue
        for ip in h["addresses"]:
            ctx.asset("ip", ip, status="verified", source="nmap")
            if not target_is_ip:
                ctx.asset(ht, target, status="verified", source="nmap")
                ctx.edge((ht, target), ("ip", ip), "resolves_to")
            for pt in h["ports"]:
                pv = port_value(ip, pt["port"], pt["proto"])
                svc = pt["service"]
                ctx.asset("port", pv, status="verified", source="nmap",
                          metadata={"ip": ip, "port": pt["port"], "proto": pt["proto"], "service": svc.get("name"),
                                    "product": svc.get("product"), "version": svc.get("version")})
                ctx.edge(("ip", ip), ("port", pv), "has_port")
                n_ports += 1
                if svc.get("name"):
                    sv = service_value(ip, pt["port"], svc)
                    ctx.asset("service", sv, status="verified", source="nmap",
                              metadata={"port": pt["port"], "proto": pt["proto"], "product": svc.get("product"),
                                        "version": svc.get("version"), "extrainfo": svc.get("extrainfo"),
                                        "cpe": svc.get("cpe")})
                    ctx.edge(("port", pv), ("service", sv), "runs")
                desc = " ".join(x for x in (svc.get("product"), svc.get("version"), svc.get("extrainfo")) if x)
                ctx.log(f"  {pt['port']}/{pt['proto']:<4} open  {svc.get('name') or '?':<12} {desc}")
    return n_ports


def run(ctx: ToolContext) -> int:
    p = ctx.params
    nmap = bins.require("nmap")
    ctx.log(f"nmap: target={p['target']} ports={p['ports']} service_detection={p['service_detection']}")
    addresses, why = scan_addresses(p)
    if why:
        ctx.log(f"[scope] refused: {why}")
        return 2
    ctx.progress("scan", 0, "starting nmap")
    with tempdir() as wd:
        xml_path = os.path.join(wd, "nmap.xml")
        argv = build_argv(nmap, p, xml_path, addresses)
        ctx.log("$ " + " ".join(argv[1:]))

        def on_line(line: str):
            m = _PCT.search(line)
            if m:
                ctx.progress("scan", float(m.group(1)), line.strip()[:200])
            print(line, flush=True)

        timeout = max(60, (ctx.job.get("timeout_seconds") or default_timeout(p)) - 30)
        rc = ctx.run_lines(argv, timeout=timeout, on_line=on_line, label="nmap")
        try:
            with open(xml_path) as f:
                xml = f.read()
        except OSError:
            xml = ""
    if not xml.strip():
        ctx.log("nmap produced no XML output")
        return rc or 1
    try:
        hosts = parse_nmap_xml(xml)
    except Exception as e:  # truncated XML after a timeout
        ctx.log(f"could not parse nmap XML ({e})")
        return rc or 1
    n = emit_hosts(ctx, hosts, p["target"])
    ctx.flush()
    ctx.progress("scan", 100, f"{n} open ports", ctx.counts)
    ctx.log(f"done: {n} open port(s) on {sum(1 for h in hosts if h['state'] == 'up')} host(s) up")
    return 0 if rc == 0 else rc


if __name__ == "__main__":
    run_cli(sys.modules[__name__])
