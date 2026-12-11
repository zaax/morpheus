"""dns.audit - mail and DNS hygiene of a domain (SPF, DMARC, DKIM, MTA-STS, CAA, DNSSEC, AXFR, dangling CNAMEs)."""
from __future__ import annotations

import re
import sys
from concurrent.futures import ThreadPoolExecutor

from .. import bins
from ..targets import TargetPolicy, policy_for
from ..validate import Exclusions, ValidationError, as_list, root_domain, target_domain
from . import dnswire, parsers
from .base import ToolContext, run_cli
from .common import checklist_name, emit_findings, host_type, job_timeout, make_finding, tempdir, write_list
from .findings_policy import FindingFilter, validate_common

SLUG = "dns.audit"
DESCRIPTION = "Mail and DNS checks of a domain (SPF, DMARC, DKIM, MTA-STS, CAA, DNSSEC, zone transfer, dangling CNAMEs)"
PARAMS = {"domain": "domain to audit", "hosts": "optional subdomains to check for dangling CNAMEs (max 2000)",
          "selectors": "optional extra DKIM selectors", "min_severity": "info|low|medium|high|critical (default low)",
          "categories": "finding categories", "exclude": "optional hosts"}
RESUMABLE = False
SCANNER = "dnsaudit"
DKIM_SELECTORS = ("default", "selector1", "selector2", "google", "k1", "k2", "k3", "s1", "s2", "dkim", "mail", "smtp",
                  "mx", "email", "everlytickey1", "everlytickey2", "mandrill", "mailjet", "pm", "sendgrid", "smtpapi",
                  "zoho", "protonmail", "protonmail2", "protonmail3", "fm1", "fm2", "fm3", "sig1", "key1", "dkim1", "mxvault",
                  "amazonses", "cm", "ctct1", "ctct2", "turbo-smtp", "hs1", "hs2", "sf1", "sf2", "mailchimp", "intercom")
_SELECTOR = re.compile(r"^[a-z0-9][a-z0-9._-]{0,62}$")


def validate(params: dict) -> dict:
    domain = target_domain(params.get("domain") or "", "domain")
    hosts = []
    for i, h in enumerate(as_list(params.get("hosts"), "hosts", 2000)):
        h = target_domain(h, f"hosts[{i}]")
        if h == domain or h.endswith("." + domain) or root_domain(h) == root_domain(domain):
            hosts.append(h)
    sels = []
    for s in as_list(params.get("selectors"), "selectors", 50):
        s = str(s).strip().lower()
        if not _SELECTOR.match(s):
            raise ValidationError(f"selectors: invalid selector {s!r}")
        sels.append(s)
    excl = [str(x) for x in as_list(params.get("exclude"), "exclude", 1000)]
    Exclusions(excl)
    return {"domain": domain, "hosts": list(dict.fromkeys(hosts)), "selectors": sels, "exclude": excl,
            **validate_common(params)}


def default_timeout(params: dict) -> int:
    return 1800


def run_dnsx(ctx: ToolContext, names: list[str], timeout: float, wd: str) -> dict[str, dict]:
    """host -> dnsx record (a, aaaa, mx, ns, txt, cname)."""
    out: dict[str, dict] = {}
    lst = write_list(wd, "dnsx-in.txt", names)
    argv = [bins.require("dnsx"), "-l", lst, "-json", "-silent", "-nc", "-duc", "-a", "-aaaa", "-mx", "-ns", "-txt",
            "-cname", "-retry", "2", "-t", "20"]

    def on_item(item: dict):
        h = str(item.get("host") or "").lower().rstrip(".")
        if h:
            out[h] = item

    ctx.run_jsonl(argv, timeout=timeout, on_item=on_item, label="dnsx")
    return out


def _txt(rec: dict | None) -> list[str]:
    return [str(t) for t in (rec or {}).get("txt") or []]


def spf_findings(domain: str, txts: list[str], has_mx: bool, dmarc_policy: str | None) -> list[tuple]:
    spf = [t for t in txts if t.lower().startswith("v=spf1")]
    rows = [("Domain", domain), ("SPF", spf)]
    if not spf:
        return [("spf-missing", "No SPF record", "medium" if has_mx else "low",
                 f"{domain} publishes no SPF record, so any server can send mail claiming to be from it.", rows,
                 "Publish an SPF record listing the authorised senders, ending in -all (or 'v=spf1 -all' if the domain sends no mail).")]
    if len(spf) > 1:
        return [("spf-multiple", "Multiple SPF records", "medium",
                 f"{domain} publishes {len(spf)} SPF records; receivers treat this as a permanent error.", rows,
                 "Merge them into a single SPF record.")]
    rec = spf[0].lower().split()
    all_mech = next((m for m in rec if m.endswith("all") and m.lstrip("+-~?") == "all"), None)
    if all_mech in ("all", "+all"):
        return [("spf-permissive", "SPF allows every sender (+all)", "high",
                 f"The SPF record of {domain} ends in {all_mech}, authorising any server.", rows, "End the record in -all.")]
    if all_mech == "?all":
        return [("spf-permissive", "SPF neutral policy (?all)", "medium",
                 f"The SPF record of {domain} ends in ?all, which gives no protection.", rows, "End the record in -all.")]
    if all_mech is None and not any(m.startswith("redirect=") for m in rec):
        return [("spf-no-all", "SPF record without an 'all' mechanism", "low",
                 f"The SPF record of {domain} does not say what to do with other senders.", rows, "End the record in -all.")]
    if all_mech == "~all" and dmarc_policy not in ("quarantine", "reject"):
        return [("spf-softfail", "SPF softfail without an enforcing DMARC policy", "info",
                 f"The SPF record of {domain} ends in ~all and DMARC does not enforce, so spoofed mail is still delivered.",
                 rows, "Use -all, or enforce DMARC (p=quarantine or p=reject).")]
    return []


def dmarc_tags(record: str) -> dict[str, str]:
    tags = {}
    for part in record.split(";"):
        k, _, v = part.strip().partition("=")
        if k:
            tags[k.strip().lower()] = v.strip().lower()
    return tags


def dmarc_findings(domain: str, txts: list[str], has_mx: bool) -> tuple[list[tuple], str | None]:
    recs = [t for t in txts if t.lower().replace(" ", "").startswith("v=dmarc1")]
    rows = [("Domain", domain), ("DMARC", recs)]
    if not recs:
        return [("dmarc-missing", "No DMARC record", "medium" if has_mx else "low",
                 f"_dmarc.{domain} has no DMARC record: receivers get no policy for mail failing SPF/DKIM.", rows,
                 "Publish a DMARC record, starting with p=none and reporting, then move to p=quarantine or p=reject.")], None
    tags = dmarc_tags(recs[0])
    p = tags.get("p", "")
    out = []
    if p not in ("quarantine", "reject"):
        out.append(("dmarc-none", "DMARC policy does not enforce (p=none)", "low",
                    f"The DMARC policy of {domain} is p={p or '(missing)'}: spoofed mail is still delivered.", rows,
                    "Move to p=quarantine or p=reject once reports show legitimate mail passes."))
    elif tags.get("pct", "100") not in ("100", ""):
        out.append(("dmarc-partial", f"DMARC applies to {tags['pct']}% of mail only", "low",
                    f"The DMARC policy of {domain} has pct={tags['pct']}.", rows, "Remove pct or set pct=100."))
    return out, p or None


def check_dangling(host: str) -> str | None:
    """CNAME target when host has a CNAME whose target does not exist."""
    try:
        r = dnswire.query(host, "A")
    except dnswire.DNSError:
        return None
    cnames = [rr["data"] for rr in r["answers"] if rr["type"] == "CNAME"]
    if r["rcode"] == "NXDOMAIN" and cnames:
        return cnames[-1]
    return None


def try_axfr(ctx: ToolContext, domain: str, nameservers: list[str], policy: TargetPolicy) -> tuple[str, list[dict]] | None:
    for ns in nameservers[:6]:
        for ip in dnswire.resolve_ips(ns)[:2]:
            if not policy.ip_ok(ip):
                continue
            try:
                recs = dnswire.axfr(domain, ip)
            except (OSError, dnswire.DNSError):
                continue
            if recs:
                return ns, recs
    return None


def run(ctx: ToolContext) -> int:
    p = ctx.params
    domain = p["domain"]
    excl = Exclusions(p["exclude"])
    root = root_domain(domain)
    deadline = job_timeout(ctx, 1800)
    selectors = list(dict.fromkeys(list(DKIM_SELECTORS) + p["selectors"]))
    names = [domain, f"_dmarc.{domain}", f"_mta-sts.{domain}", f"_smtp._tls.{domain}"] + \
            [f"{s}._domainkey.{domain}" for s in selectors]
    ctx.log(f"dns.audit: {domain}, {len(p['hosts'])} host(s) for dangling CNAMEs")
    ctx.progress("dns", 0, "querying records")
    with tempdir() as wd:
        recs = run_dnsx(ctx, names, min(300, deadline / 3), wd)
    base = recs.get(domain, {})
    dt = host_type(domain)
    ctx.asset(dt, domain, status="verified" if base else None, source=SCANNER)
    mx = sorted({str(m).rstrip(".").lower() for m in base.get("mx") or []})
    ns = sorted({str(n).rstrip(".").lower() for n in base.get("ns") or []})
    if not ns and domain != root:
        ns = sorted({str(n).rstrip(".").lower() for n in (recs.get(root) or {}).get("ns") or []})
    for m in mx:
        ctx.asset("dns_mx", m, status="active", source=SCANNER)
        ctx.edge(("dns_mx", m), (dt, domain), "child_of")
    for n in ns:
        ctx.asset("dns_ns", n, status="active", source=SCANNER)
        ctx.edge(("dns_ns", n), (dt, domain), "child_of")
    for t in _txt(base)[:50]:
        ctx.asset("dns_txt", t[:2000], source=SCANNER, metadata={"name": domain})
        ctx.edge(("dns_txt", t[:2000]), (dt, domain), "child_of")
    has_mx = bool(mx)
    out: list[tuple] = []

    dmarc_txt = _txt(recs.get(f"_dmarc.{domain}"))
    for t in dmarc_txt[:5]:
        ctx.asset("dns_txt", t[:2000], source=SCANNER, metadata={"name": f"_dmarc.{domain}"})
        ctx.edge(("dns_txt", t[:2000]), (dt, domain), "child_of")
    dm, policy = dmarc_findings(domain, dmarc_txt, has_mx)
    out += spf_findings(domain, _txt(base), has_mx, policy)
    out += dm
    found_sel = [s for s in selectors if any("p=" in t.lower() or "k=" in t.lower()
                                             for t in _txt(recs.get(f"{s}._domainkey.{domain}")))]
    if has_mx and not found_sel:
        out.append(("dkim-not-found", "No DKIM key found for common selectors", "info",
                    f"None of {len(selectors)} common DKIM selectors of {domain} has a key. DKIM may use another selector.",
                    [("Domain", domain), ("Selectors tried", ", ".join(selectors[:15]) + " ...")],
                    "Sign outgoing mail with DKIM and publish the key."))
    if has_mx and not any(t.lower().startswith("v=stsv1") for t in _txt(recs.get(f"_mta-sts.{domain}"))):
        out.append(("mta-sts-missing", "No MTA-STS policy", "info",
                    f"{domain} receives mail but publishes no MTA-STS policy, so senders may deliver over unencrypted SMTP.",
                    [("Domain", domain), ("MX", mx)], "Publish an MTA-STS policy (and TLS-RPT) for inbound mail."))
    ctx.progress("dns", 40, "CAA, DNSSEC, zone transfer")

    caa_found = None
    labels = domain.split(".")
    for i in range(len(labels) - 1):
        name = ".".join(labels[i:])
        try:
            ans = [rr for rr in dnswire.query(name, "CAA")["answers"] if rr["type"] == "CAA"]
        except dnswire.DNSError:
            ans = []
        if ans:
            caa_found = (name, [a["data"] for a in ans])
            break
        if name == root:
            break
    if not caa_found:
        out.append(("caa-missing", "No CAA record", "info",
                    f"{domain} has no CAA record, so any certificate authority may issue certificates for it.",
                    [("Domain", domain)], "Publish CAA records naming the CAs you use."))
    try:
        ds = [rr for rr in dnswire.query(root, "DS")["answers"] if rr["type"] == "DS"]
    except dnswire.DNSError:
        ds = None
    if ds == []:
        out.append(("dnssec-missing", "DNSSEC not enabled", "low",
                    f"{root} is not DNSSEC-signed (no DS record at the parent), so DNS answers can be spoofed.",
                    [("Domain", root)], "Sign the zone and publish the DS record at the registrar."))
    pol = policy_for([])
    axfr = try_axfr(ctx, root, ns, pol) if ns else None
    if axfr:
        server, records = axfr
        names_in_zone = sorted({r["name"] for r in records if r["name"].endswith(root)})
        out.append(("zone-transfer", "DNS zone transfer allowed (AXFR)", "high",
                    f"Name server {server} hands out the full zone of {root} ({len(records)} records) to anyone.",
                    [("Zone", root), ("Name server", server), ("Records", len(records))],
                    "Allow AXFR only to the secondary name servers (by IP or TSIG).",))
        for n in names_in_zone[:2000]:
            if n != root and not excl.host(n):
                ctx.asset("subdomain", n, source="axfr")
                ctx.edge(("subdomain", n), ("domain", root), "child_of")
    ctx.progress("dns", 70, "dangling CNAMEs")

    hosts = [h for h in dict.fromkeys([domain] + p["hosts"]) if not excl.host(h)]
    with ThreadPoolExecutor(max_workers=16) as ex:
        dangling = [(h, t) for h, t in zip(hosts, ex.map(check_dangling, hosts)) if t]
    findings = [make_finding(SCANNER, fid, domain, title, sev, summary=summary, rows=rows, recommendation=rec,
                             refs=[parsers.host_ref(domain)])
                for fid, title, sev, summary, rows, rec in out]
    for h, target in dangling:
        ctx.asset(host_type(h), h, source=SCANNER, metadata={"cname": [target], "dangling": True})
        findings.append(make_finding(
            SCANNER, "dangling-cname", h, f"Dangling CNAME to {target}", "high",
            summary=f"{h} is a CNAME to {target}, which does not exist. Whoever registers {target} controls {h}.",
            rows=[("Host", h), ("CNAME", target)], recommendation="Remove the CNAME or reclaim the target.",
            refs=[parsers.host_ref(h)]))
    flt = FindingFilter(p["min_severity"], p["categories"])
    emit_findings(ctx, checklist_name("dns", [domain]), findings, flt)
    c = flt.counts()
    ctx.progress("dns", 100, f"{c['imported']} findings", {**ctx.counts, **c})
    ctx.log(f"done: {c['found']} found, {c['imported']} imported; MX {len(mx)}, NS {len(ns)}, "
            f"DKIM selectors {', '.join(found_sel) or '-'}, CAA {'yes' if caa_found else 'no'}, "
            f"DNSSEC {'yes' if ds else 'no' if ds == [] else '?'}, AXFR {'open' if axfr else 'refused'}")
    return 0


if __name__ == "__main__":
    run_cli(sys.modules[__name__])
