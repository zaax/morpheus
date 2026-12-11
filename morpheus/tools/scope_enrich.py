"""scope.enrich - classify hosts and IPs into scope buckets (websites, services, edge, third party, internal, data)."""
from __future__ import annotations

import ipaddress
import json
import os
import re
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import urlsplit

from .. import bins
from ..config import env_int
from ..targets import TargetPolicy, blocked_reason, is_private
from ..validate import (Exclusions, ValidationError, as_list, enum_roots, normalize_domain, normalize_ip,
                        root_domain, shared_host, target_domain)
from . import dnswire, parsers
from .base import ToolContext, run_cli
from .common import checklist_name, emit_findings, make_finding, tempdir, write_list
from .findings_policy import FindingFilter, validate_common

SLUG = "scope.enrich"
DESCRIPTION = "Scope enrichment: DNS, edge/CDN, third-party SaaS, internal IPs, IP owner (ASN/RDAP), web check -> buckets"
PARAMS = {"roots": "root domains of the client", "hosts": "domains/subdomains (max 20000)", "ips": "IPs (max 20000)",
          "company": "optional client name (owner matching)", "web": "probe websites (default true)",
          "exclude": "optional hosts/IPs/CIDRs", "min_severity": "for the internal-IP finding (default low)"}
RESUMABLE = False
SCANNER = "scope"
DATA = Path(__file__).parent / "data"
BUCKETS = ("websites", "services", "edge", "third_party", "internal", "data")
RDAP_URL = "https://rdap.org/ip/{ip}"
RDAP_DOMAIN_URL = "https://rdap.org/domain/{domain}"
REDACTED = re.compile(r"redact|privacy|private|proxy|whois|protect|withheld|not disclosed|gdpr|masking|registrant", re.IGNORECASE)
RANGE_SOURCES = {
    "cloudflare": ["https://www.cloudflare.com/ips-v4", "https://www.cloudflare.com/ips-v6"],
    "fastly": ["https://api.fastly.com/public-ip-list"],
    "cloudfront": ["https://ip-ranges.amazonaws.com/ip-ranges.json"],
    "imperva": ["https://my.imperva.com/api/integration/v1/ips"],
}
STOP_WORDS = {"www", "mail", "online", "group", "global", "the", "and", "net", "com", "org", "inc", "ltd", "corp",
              "company", "services", "hosting", "network", "networks", "internet", "data", "cloud", "limited",
              "corporation", "holding", "holdings", "international", "technologies", "technology", "solutions",
              "systems", "communications", "telecom", "digital", "media", "nets", "host", "block", "pool", "cust",
              "customer", "static", "dynamic", "assigned", "infra", "space", "backbone", "peer", "transit"}


def validate(params: dict) -> dict:
    roots = [target_domain(d, f"roots[{i}]") for i, d in enumerate(as_list(params.get("roots"), "roots", 2000))]
    hosts, ips = [], []
    for i, h in enumerate(as_list(params.get("hosts"), "hosts", 20000)):
        try:
            hosts.append(normalize_domain(h, f"hosts[{i}]"))
        except ValidationError:
            continue
    for i, x in enumerate(as_list(params.get("ips"), "ips", 20000)):
        try:
            ips.append(normalize_ip(x, f"ips[{i}]"))
        except ValidationError:
            continue
    if not (hosts or ips or roots):
        raise ValidationError("hosts/ips: nothing to enrich")
    company = str(params.get("company") or "").strip()[:200]
    excl = [str(x) for x in as_list(params.get("exclude"), "exclude", 5000)]
    Exclusions(excl)
    web = params.get("web", True)
    web = web if isinstance(web, bool) else str(web).strip().lower() in ("1", "true", "yes", "on")
    common = validate_common({"min_severity": params.get("min_severity") or "low", "categories": params.get("categories")})
    return {"roots": list(dict.fromkeys(roots)), "hosts": list(dict.fromkeys(roots + hosts)), "ips": list(dict.fromkeys(ips)),
            "company": company, "web": web, "exclude": excl, **common}


def default_timeout(params: dict) -> int:
    n = len((params or {}).get("hosts") or []) + len((params or {}).get("ips") or [])
    return min(4 * 3600, 900 + n)


# ---------------------------------------------------------------- data

def load_patterns() -> dict:
    with open(DATA / "scope.json") as f:
        return json.load(f)


def load_ranges() -> dict[str, list]:
    try:
        with open(DATA / "edge_ranges.json") as f:
            raw = json.load(f)
    except (OSError, ValueError):
        return {}
    out = {}
    for name, nets in (raw.get("ranges") or {}).items():
        out[name] = [ipaddress.ip_network(n) for n in nets]
    return out


def refresh_ranges(path: Path = DATA / "edge_ranges.json", http=None) -> dict:
    """Download the published edge ranges (Cloudflare, Fastly, CloudFront, Imperva) into edge_ranges.json."""
    import requests

    http = http or requests
    ranges: dict[str, list[str]] = {}
    for name, urls in RANGE_SOURCES.items():
        nets: list[str] = []
        for url in urls:
            if name == "imperva":
                r = http.post(url, data={"resp_format": "json"}, timeout=30)
            else:
                r = http.get(url, timeout=30)
            r.raise_for_status()
            if name == "cloudflare":
                nets += [x.strip() for x in r.text.split() if x.strip()]
            elif name == "fastly":
                d = r.json()
                nets += d.get("addresses", []) + d.get("ipv6_addresses", [])
            elif name == "cloudfront":
                d = r.json()
                nets += [p["ip_prefix"] for p in d.get("prefixes", []) if p.get("service") == "CLOUDFRONT"]
                nets += [p["ipv6_prefix"] for p in d.get("ipv6_prefixes", []) if p.get("service") == "CLOUDFRONT"]
            elif name == "imperva":
                d = r.json()
                nets += d.get("ipRanges", []) + d.get("ipv6Ranges", [])
        ranges[name] = sorted({str(ipaddress.ip_network(n, strict=False)) for n in nets})
    doc = {"updated": time.strftime("%Y-%m-%d"), "ranges": ranges}
    path.write_text(json.dumps(doc, indent=1) + "\n")
    return doc


def match_asn(as_name: str | None, table: dict[str, list[str]]) -> str | None:
    head = str(as_name or "").split(" - ")[0].upper()
    for provider, names in table.items():
        if any(head == n or head.startswith(n + "-") or head.startswith(n) for n in names):
            return provider
    return None


def match_suffix(name: str, table: dict[str, list[str]]) -> str | None:
    n = name.lower().rstrip(".")
    for provider, suffixes in table.items():
        for s in suffixes:
            s = s.lower()
            if n == s.lstrip(".") or n.endswith(s if s.startswith(".") else "." + s):
                return provider
    return None


# ---------------------------------------------------------------- IP owner (ASN via Team Cymru DNS, org via RDAP)

class OwnerCache:
    """Netblock-keyed cache in the state dir: ASN prefixes and RDAP networks are reused across jobs."""

    def __init__(self, path: Path | None):
        self.path = path
        self.lock = threading.Lock()
        self.asn: dict[str, dict] = {}     # prefix -> {asn, prefix, cc}
        self.as_names: dict[str, str] = {}
        self.rdap: list[dict] = []         # {start, end, name, org, descr, country, handle}
        self.domains: dict[str, str] = {}  # domain -> registrant org ("" when redacted or unknown)
        if path and path.exists():
            try:
                d = json.loads(path.read_text())
                self.asn, self.as_names = d.get("asn", {}), d.get("as_names", {})
                if d.get("v", 1) >= 2:  # v1 RDAP entries lack descr
                    self.rdap, self.domains = d.get("rdap", []), d.get("domains", {})
            except (OSError, ValueError):
                pass
        self._nets = [(ipaddress.ip_network(p), v) for p, v in self.asn.items()]

    def save(self) -> None:
        if not self.path:
            return
        with self.lock:
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps({"v": 2, "asn": self.asn, "as_names": self.as_names, "rdap": self.rdap[-50000:],
                                       "domains": dict(list(self.domains.items())[-5000:])}))
            os.replace(tmp, self.path)

    def asn_for(self, ip: str) -> dict | None:
        a = ipaddress.ip_address(ip)
        best = None
        for net, v in self._nets:
            if a.version == net.version and a in net and (best is None or net.prefixlen > best[0].prefixlen):
                best = (net, v)
        return best[1] if best else None

    def add_asn(self, v: dict) -> None:
        with self.lock:
            if v["prefix"] not in self.asn:
                self.asn[v["prefix"]] = v
                self._nets.append((ipaddress.ip_network(v["prefix"]), v))

    def rdap_for(self, ip: str) -> dict | None:
        a = int(ipaddress.ip_address(ip))
        for r in self.rdap:
            if r["start"] <= a <= r["end"]:
                return r
        return None


def cymru_origin(ip: str) -> dict | None:
    a = ipaddress.ip_address(ip)
    if a.version == 4:
        name = ".".join(reversed(ip.split("."))) + ".origin.asn.cymru.com"
    else:
        name = ".".join(reversed(a.exploded.replace(":", ""))) + ".origin6.asn.cymru.com"
    try:
        r = dnswire.query(name, "TXT")
    except dnswire.DNSError:
        return None
    best = None
    for rr in r["answers"]:
        if rr["type"] != "TXT":
            continue
        parts = [p.strip() for p in rr["data"].split("|")]
        if len(parts) >= 3 and parts[0].split()[0].isdigit():
            try:
                net = ipaddress.ip_network(parts[1], strict=False)
            except ValueError:
                continue
            if best is None or net.prefixlen > ipaddress.ip_network(best["prefix"]).prefixlen:
                best = {"asn": int(parts[0].split()[0]), "prefix": str(net), "cc": parts[2]}
    return best


def cymru_as_name(asn: int) -> str | None:
    try:
        r = dnswire.query(f"AS{asn}.asn.cymru.com", "TXT")
    except dnswire.DNSError:
        return None
    for rr in r["answers"]:
        parts = [p.strip() for p in rr["data"].split("|")]
        if len(parts) >= 5:
            return parts[4]
    return None


def parse_rdap(d: dict) -> dict | None:
    try:
        start, end = ipaddress.ip_address(d["startAddress"]), ipaddress.ip_address(d["endAddress"])
    except (KeyError, ValueError):
        return None
    org = entity_org(d, ("registrant", "customer"))
    # untitled remarks are the registry "descr" lines (RIPE: often the customer of a reassigned block)
    descr = " ".join(" ".join(map(str, r.get("description") or [])) for r in d.get("remarks") or []
                     if not r.get("title") or str(r.get("title")).lower() == "description")
    return {"start": int(start), "end": int(end), "name": str(d.get("name") or "")[:100], "org": org,
            "descr": descr[:200] or None, "country": d.get("country"), "handle": str(d.get("handle") or "")[:100],
            "cidr": f"{d['startAddress']} - {d['endAddress']}"}


def entity_org(d: dict, roles: tuple[str, ...]) -> str | None:
    """Name of the first entity with one of the roles (nested entities included), maintainers and AS names skipped."""
    stack = list(d.get("entities") or [])
    while stack:
        e = stack.pop(0)
        if set(e.get("roles") or []) & set(roles):
            for v in (e.get("vcardArray") or [None, []])[1]:
                if isinstance(v, list) and len(v) > 3 and v[0] in ("fn", "org") and str(v[3]).strip() \
                        and not re.search(r"-MNT$|^AS\d", str(v[3])):
                    return str(v[3]).strip()[:200]
        stack.extend(e.get("entities") or [])
    return None


def rdap_domain_org(domain: str, http=None, timeout: float = 15.0) -> str:
    """Registrant organisation of a domain from RDAP, "" when redacted or unknown."""
    import requests

    http = http or requests
    try:
        r = http.get(RDAP_DOMAIN_URL.format(domain=domain), timeout=timeout, headers={"Accept": "application/rdap+json"})
        if r.status_code != 200:
            return ""
        org = entity_org(r.json(), ("registrant",)) or ""
    except (requests.RequestException, ValueError):
        return ""
    return "" if REDACTED.search(org) else org


def rdap_lookup(ip: str, http=None, timeout: float = 15.0) -> dict | None:
    import requests

    http = http or requests
    try:
        r = http.get(RDAP_URL.format(ip=ip), timeout=timeout, headers={"Accept": "application/rdap+json"})
    except requests.RequestException:
        return None
    if r.status_code != 200:
        return None
    try:
        return parse_rdap(r.json())
    except ValueError:
        return None


# ---------------------------------------------------------------- classification (pure)

def org_tokens(roots: list[str], company: str, orgs: list[str] | tuple = ()) -> set[str]:
    """Client name tokens: the registrable name of each root, the company name, the roots' registrant orgs."""
    toks = set()
    for r in roots:
        if shared_host(r):
            continue
        label = root_domain(r).split(".")[0].lower()
        if len(label) >= 4 and label not in STOP_WORDS:
            toks.add(label)
    for name in [company, *orgs]:
        for w in re.findall(r"[a-z0-9]{4,}", str(name or "").lower()):
            if w not in STOP_WORDS:
                toks.add(w)
    return toks


def registrant_words(orgs: list[str]) -> list[str]:
    """Words shared by the registrants of two or more roots (one org alone may be a local reseller)."""
    if len(orgs) < 2:
        return list(orgs)
    seen: dict[str, int] = {}
    for org in orgs:
        for w in set(re.findall(r"[a-z0-9]{4,}", org.lower())):
            seen[w] = seen.get(w, 0) + 1
    return sorted(w for w, n in seen.items() if n >= 2)


def owner_text(o: dict | None) -> str:
    if not o:
        return ""
    return " ".join(str(o.get(k) or "") for k in ("org", "netname", "descr", "as_name")).lower()


def handle_match(netname: str | None, tokens: set[str]) -> bool:
    """Abbreviated network handles: EXMP0-NETS matches the token example."""
    for part in re.split(r"[-_.\s]+", str(netname or "").lower()):
        w = re.sub(r"\d+$", "", part)
        if len(w) >= 4 and w.isalpha() and w not in STOP_WORDS and any(t.startswith(w) for t in tokens):
            return True
    return False


def client_owned(o: dict | None, tokens: set[str], client_orgs: set[str]) -> bool:
    text = owner_text(o)
    if not text:
        return False
    if any(t in text for t in tokens) or handle_match(o.get("netname"), tokens):
        return True
    return bool(o.get("org") and o["org"].lower() in client_orgs)


def classify_ip(ip: str, info: dict, client: bool, linked_hosts: list[str]) -> dict:
    if info.get("internal"):
        return {"bucket": "internal", "suggest": "ignored", "reason": "private address"}
    if info.get("edge"):
        return {"bucket": "edge", "suggest": "ignored", "reason": f"{info['edge']} edge"}
    if client:
        return {"bucket": "services", "suggest": "in_scope", "reason": f"client network ({owner_label(info.get('owner'))})"}
    who = info.get("cloud") or owner_label(info.get("owner")) or "unknown owner"
    if linked_hosts:
        return {"bucket": "data", "suggest": None, "reason": f"{who}, serves {linked_hosts[0]}"
                + (f" +{len(linked_hosts) - 1}" if len(linked_hosts) > 1 else "")}
    return {"bucket": "data", "suggest": "ignored", "reason": f"{who}, no host"}


def owner_label(o: dict | None) -> str:
    if not o:
        return ""
    return str(o.get("org") or o.get("descr") or o.get("netname") or o.get("as_name") or "")[:60]


def classify_host(h: dict, client_ips: set[str]) -> dict:
    ips, cname = h.get("ips") or [], h.get("cname") or []
    if not h.get("resolves"):
        return {"bucket": "data", "suggest": "ignored", "reason": "no DNS answer" + (f" (CNAME {cname[-1]})" if cname else "")}
    if ips and all(h["ip_internal"].get(ip) for ip in ips):
        return {"bucket": "internal", "suggest": "ignored", "reason": f"resolves to private {ips[0]}"}
    if h.get("third_party"):
        return {"bucket": "third_party", "suggest": "out_of_scope", "reason": f"CNAME to {h['third_party']} ({cname[-1]})"}
    web = h.get("web") or {}
    site = web.get("site")
    behind = f", behind {h['edge']}" if h.get("edge") else ""
    if web.get("has_web"):
        if site and site != h["host"] and web.get("redirect_dupe"):
            return {"bucket": "websites", "suggest": "ignored", "reason": f"redirects to {site}{behind}"}
        label = f"HTTP {web.get('status_code')}" + (f" {web['title'][:40]}" if web.get("title") else "")
        return {"bucket": "websites", "suggest": "in_scope", "reason": label + behind}
    if h.get("edge"):
        return {"bucket": "edge", "suggest": "ignored", "reason": f"{h['edge']}, no website"}
    if any(ip in client_ips for ip in ips):
        return {"bucket": "services", "suggest": "in_scope", "reason": "client network, no website"}
    return {"bucket": "data", "suggest": None, "reason": "no website, not client network"}


def mark_redirect_groups(hosts: dict[str, dict]) -> None:
    """Hosts whose final site is another probed host (or shared with others) are redirect duplicates."""
    by_site: dict[str, list[str]] = {}
    for name, h in hosts.items():
        site = (h.get("web") or {}).get("site")
        if site:
            by_site.setdefault(site, []).append(name)
    for site, members in by_site.items():
        keep = site if site in members else sorted(members, key=lambda n: (n.count("."), n))[0]
        for n in members:
            hosts[n]["web"]["group"] = site
            hosts[n]["web"]["redirect_dupe"] = n != keep


def internal_finding(root: str, hosts: list[tuple[str, list[str]]]) -> dict:
    hosts = sorted(hosts)
    lines = "\n".join(f"{h}  {', '.join(ips[:4])}" for h, ips in hosts[:200])
    return make_finding(
        SCANNER, "internal-ip", root, f"Internal IP addresses in public DNS ({len(hosts)} under {root})", "low",
        summary=f"{len(hosts)} public DNS name(s) under {root} point to private addresses. This discloses internal "
                "host names and addressing to anyone.",
        rows=[("Domain", root), ("Hosts", len(hosts))],
        recommendation="Serve internal names from internal DNS only (split-horizon) and remove them from public zones.",
        evidence=lines, refs=[r for r in (parsers.host_ref(h) for h, _ in hosts[:50]) if r])


# ---------------------------------------------------------------- run

def resolve_hosts(ctx: ToolContext, hosts: list[str], wd: str, timeout: float) -> dict[str, dict]:
    out: dict[str, dict] = {}
    if not hosts:
        return out
    lst = write_list(wd, "scope-hosts.txt", hosts)
    argv = [bins.require("dnsx"), "-l", lst, "-json", "-silent", "-nc", "-duc", "-a", "-aaaa", "-cname", "-resp",
            "-retry", "2", "-t", str(env_int("MORPHEUS_DNSX_THREADS", 50))]

    def on_item(item: dict):
        h = str(item.get("host") or "").lower().rstrip(".")
        if not h or item.get("status_code") not in (None, "NOERROR"):
            return
        ips = sorted({str(x) for x in (item.get("a") or []) + (item.get("aaaa") or [])})
        out[h] = {"ips": ips, "cname": [str(c).rstrip(".").lower() for c in item.get("cname") or []]}

    ctx.run_jsonl(argv, timeout=timeout, on_item=on_item, label="dnsx")
    return out


def run_cdncheck(ctx: ToolContext, ips: list[str], wd: str) -> dict[str, tuple[str, str]]:
    found: dict[str, tuple[str, str]] = {}
    cdncheck = bins.find("cdncheck")
    if not cdncheck or not ips:
        return found
    lst = write_list(wd, "scope-ips.txt", ips)

    def on_item(item: dict):
        r = parsers.parse_cdncheck(item)
        if r:
            found[r["ip"]] = (r["name"], r["kind"])

    ctx.run_jsonl([cdncheck, "-i", lst, "-jsonl", "-silent", "-nc", "-duc"], timeout=120, on_item=on_item, label="cdncheck")
    return found


def probe_web(ctx: ToolContext, hosts: list[str], wd: str, timeout: float) -> dict[str, dict]:
    out: dict[str, dict] = {}
    if not hosts:
        return out
    lst = write_list(wd, "scope-web.txt", hosts)
    argv = [bins.require("httpx"), "-l", lst, "-json", "-silent", "-nc", "-duc", "-fr", "-maxr", "5", "-sc", "-title",
            "-td", "-cdn", "-server", "-timeout", str(env_int("MORPHEUS_HTTPX_TIMEOUT", 8)), "-retries", "1",
            "-t", str(env_int("MORPHEUS_HTTPX_THREADS", 50)), "-rl", str(env_int("MORPHEUS_HTTPX_RATE", 150))]

    def on_item(item: dict):
        if item.get("failed") or not item.get("url"):
            return
        inp = str(item.get("input") or "").lower()
        host = inp.split("://")[-1].split("/")[0].split(":")[0] or str(item.get("host") or "").lower()
        final = item.get("final_url") or item.get("url")
        try:
            site = (urlsplit(final).hostname or "").lower()
        except ValueError:
            site = ""
        prev = out.get(host)
        if prev and str(prev.get("url", "")).startswith("https://") and not str(item["url"]).startswith("https://"):
            return
        out[host] = {"has_web": True, "url": str(item["url"]).rstrip("/"), "final_url": final,
                     "status_code": item.get("status_code"), "title": (item.get("title") or "")[:200] or None,
                     "tech": [parsers.tech_value(t) for t in item.get("tech") or []][:15], "site": site or None,
                     "waf": item.get("cdn_name") if item.get("cdn_type") == "waf" else None,
                     "webserver": item.get("webserver")}

    ctx.run_jsonl(argv, timeout=timeout, on_item=on_item, label="httpx")
    return out


def lookup_owners(ctx: ToolContext, ips: list[str], cache: OwnerCache, rdap_budget: int, rdap_delay: float,
                  rdap_fn=rdap_lookup, skip_rdap: set[str] | None = None) -> dict[str, dict]:
    """ip -> {asn, as_name, prefix, cc, org, netname, country}; ASN for all via DNS, RDAP per uncached netblock."""
    out: dict[str, dict] = {ip: {} for ip in ips}
    todo = [ip for ip in ips if not cache.asn_for(ip)]
    with ThreadPoolExecutor(max_workers=16) as ex:
        for ip, v in zip(todo, ex.map(cymru_origin, todo)):
            if v:
                cache.add_asn(v)
    for ip in ips:
        v = cache.asn_for(ip)
        if v:
            out[ip].update(asn=v["asn"], prefix=v["prefix"], cc=v.get("cc"))
    asns = sorted({o["asn"] for o in out.values() if o.get("asn") and str(o["asn"]) not in cache.as_names})
    with ThreadPoolExecutor(max_workers=8) as ex:
        for asn, name in zip(asns, ex.map(cymru_as_name, asns)):
            if name:
                cache.as_names[str(asn)] = name
    for o in out.values():
        if o.get("asn"):
            o["as_name"] = cache.as_names.get(str(o["asn"]))
    used = 0
    for ip in ips:
        r = cache.rdap_for(ip)
        if r is None and used < rdap_budget and ip not in (skip_rdap or ()):
            ctx.check_stop()
            used += 1
            r = rdap_fn(ip)
            if r:
                cache.rdap.append(r)
            time.sleep(rdap_delay)
        if r:
            out[ip].update(org=r.get("org"), netname=r.get("name"), descr=r.get("descr"), country=r.get("country"),
                           netblock=r.get("cidr"))
    ctx.log(f"[owner] {len(ips)} IP(s): ASN for {sum(1 for o in out.values() if o.get('asn'))}, "
            f"RDAP for {sum(1 for o in out.values() if o.get('netname'))} ({used} new lookup(s))")
    return out


def enrich(ctx: ToolContext, p: dict, wd: str, deadline: float | None = None) -> dict[str, int]:
    """Enrich hosts + IPs, emit assets with metadata scope/owner/web, return bucket counts."""
    t0 = time.monotonic()
    deadline = deadline or max(300.0, (ctx.job.get("timeout_seconds") or default_timeout(p)) - 60)
    excl = Exclusions(p.get("exclude") or [])
    roots = set(p["roots"])
    pats = load_patterns()
    ranges = load_ranges()
    hosts = [h for h in p["hosts"] if not excl.host(h)]
    ctx.progress("scope", 5, f"resolving {len(hosts)} hosts")
    dns = resolve_hosts(ctx, hosts, wd, min(900, deadline * 0.2))
    all_ips = sorted({ip for d in dns.values() for ip in d["ips"]} | {ip for ip in p["ips"] if not excl.host(ip)})
    internal = {ip: bool(is_private(ip) or blocked_reason(ip)) for ip in all_ips}
    public = [ip for ip in all_ips if not internal[ip]]
    ctx.progress("scope", 20, f"{len(all_ips)} IPs")
    cdn = run_cdncheck(ctx, public, wd)
    ipinfo: dict[str, dict] = {}
    for ip in all_ips:
        info: dict = {"internal": internal[ip]}
        name, kind = cdn.get(ip, (None, None))
        if kind in ("cdn", "waf"):
            info["edge"] = name
        elif kind == "cloud":
            info["cloud"] = name
        if not info.get("edge") and not internal[ip]:
            a = ipaddress.ip_address(ip)
            for prov, nets in ranges.items():
                if any(a.version == n.version and a in n for n in nets):
                    info["edge"] = prov
                    break
        ipinfo[ip] = info
    state_dir = os.environ.get("MORPHEUS_STATE_DIR")
    cache = OwnerCache(Path(state_dir) / "owner-cache.json" if state_dir else None)
    owner_ips = [ip for ip in public if not ipinfo[ip].get("edge")]
    rdap_skip = {ip for ip in owner_ips if ipinfo[ip].get("cloud")}  # provider known: ASN only
    ctx.progress("scope", 30, f"owner of {len(owner_ips)} IPs")
    owners = lookup_owners(ctx, owner_ips, cache, env_int("MORPHEUS_RDAP_BUDGET", 400),
                           float(os.environ.get("MORPHEUS_RDAP_DELAY", "1.0")), skip_rdap=rdap_skip)
    cache.save()
    for ip, o in owners.items():
        ipinfo[ip]["owner"] = {k: v for k, v in o.items() if v}
        edge = match_asn(o.get("as_name"), pats.get("edge_asn") or {})
        if edge and not ipinfo[ip].get("edge"):
            ipinfo[ip]["edge"] = edge

    # client netblocks: name tokens (roots, company, registrant orgs), then owners of the roots' own IPs
    reg_roots = enum_roots(sorted(roots))
    todo = [r for r in reg_roots if r not in cache.domains][:env_int("MORPHEUS_RDAP_DOMAIN_BUDGET", 30)]
    with ThreadPoolExecutor(max_workers=4) as ex:
        for r, org in zip(todo, ex.map(rdap_domain_org, todo)):
            cache.domains[r] = org
    reg_orgs = sorted({cache.domains.get(r) for r in reg_roots if cache.domains.get(r)})
    cache.save()
    tokens = org_tokens(reg_roots, p.get("company") or "", registrant_words(reg_orgs))
    client_orgs: set[str] = set()
    for r in roots:
        for ip in (dns.get(r) or {}).get("ips", []):
            i = ipinfo.get(ip) or {}
            o = i.get("owner") or {}
            if not i.get("edge") and not i.get("cloud") and o.get("org") and client_owned(o, tokens, set()):
                client_orgs.add(o["org"].lower())
    client_ips = {ip for ip, i in ipinfo.items() if not i.get("internal") and not i.get("edge")
                  and client_owned(i.get("owner"), tokens, client_orgs)}
    # an IP without registry data in the same announced prefix as a client IP
    client_prefixes = {ipinfo[ip]["owner"].get("prefix") for ip in client_ips if (ipinfo[ip].get("owner") or {}).get("prefix")}
    client_ips |= {ip for ip, i in ipinfo.items() if not i.get("internal") and not i.get("edge") and not i.get("cloud")
                   and (i.get("owner") or {}).get("prefix") in client_prefixes and not (i.get("owner") or {}).get("netname")}
    client_nets = sorted({owner_label(ipinfo[ip].get("owner")) or "?" for ip in client_ips})

    # hosts
    H: dict[str, dict] = {}
    for h in hosts:
        d = dns.get(h)
        cname = (d or {}).get("cname", [])
        rec = {"host": h, "resolves": bool(d and (d["ips"] or cname)), "ips": (d or {}).get("ips", []), "cname": cname,
               "ip_internal": {ip: internal.get(ip, False) for ip in (d or {}).get("ips", [])}}
        tp = next((match_suffix(c, pats["third_party_cname"]) for c in cname if match_suffix(c, pats["third_party_cname"])), None)
        edge = next((match_suffix(c, pats["edge_cname"]) for c in cname if match_suffix(c, pats["edge_cname"])), None)
        if not edge:
            edge = next((ipinfo[ip]["edge"] for ip in rec["ips"] if ipinfo.get(ip, {}).get("edge")), None)
        rec["third_party"], rec["edge"] = tp, edge
        H[h] = rec
    if p.get("web", True):
        policy = TargetPolicy()
        cand = [h for h, r in H.items() if r["resolves"] and r["ips"] and not all(r["ip_internal"].values())
                and not any(policy.ip_reason(ip) for ip in r["ips"])]
        ctx.progress("scope", 55, f"web check of {len(cand)} hosts")
        web = probe_web(ctx, cand, wd, max(120, deadline - (time.monotonic() - t0) - 120))
        for h, r in H.items():
            r["web"] = web.get(h) or {"has_web": False} if r["resolves"] else {}
        mark_redirect_groups({h: r for h, r in H.items() if (r.get("web") or {}).get("has_web")})
    counts = {b: 0 for b in BUCKETS}
    hcounts = {b: 0 for b in BUCKETS}
    icounts = {b: 0 for b in BUCKETS}
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    linked: dict[str, list[str]] = {}
    internal_hosts: dict[str, list[tuple[str, list[str]]]] = {}
    for h, r in H.items():
        c = classify_host(r, client_ips)
        counts[c["bucket"]] += 1
        hcounts[c["bucket"]] += 1
        if c["suggest"] == "in_scope":
            for ip in r["ips"]:
                linked.setdefault(ip, []).append(h)
        web = r.get("web") or {}
        meta = {"scope": {**c, "at": now}, "cname": r["cname"][:5] or None, "ips": r["ips"][:10] or None,
                "edge": r["edge"], "third_party": r["third_party"],
                "internal": True if c["bucket"] == "internal" else None,
                "has_web": web.get("has_web") if r["resolves"] else None,
                "status_code": web.get("status_code"), "title": web.get("title"), "final_url": web.get("final_url"),
                "site": web.get("group") or web.get("site"), "tech": web.get("tech"), "waf": web.get("waf")}
        ht = "domain" if root_domain(h) == h else "subdomain"
        ctx.asset(ht, h, status="verified" if r["resolves"] else None, metadata=meta, source=SCANNER)
        for ip in r["ips"][:10]:
            ctx.edge((ht, h), ("ipv6" if ":" in ip else "ip", ip), "resolves_to")
        if web.get("has_web") and web.get("url"):
            ctx.asset("url", web["url"], status="verified", source=SCANNER,
                      metadata={"status_code": web.get("status_code"), "title": web.get("title"),
                                "final_url": web.get("final_url"), "tech": web.get("tech"), "waf": web.get("waf")})
            ctx.edge((ht, h), ("url", web["url"]), "serves")
        if c["bucket"] == "internal":
            internal_hosts.setdefault(root_domain(h), []).append((h, [ip for ip in r["ips"] if r["ip_internal"].get(ip)]))
    for ip, info in ipinfo.items():
        c = classify_ip(ip, info, ip in client_ips, sorted(set(linked.get(ip, []))))
        counts[c["bucket"]] += 1
        icounts[c["bucket"]] += 1
        o = info.get("owner") or {}
        meta = {"scope": {**c, "at": now}, "owner": o or None, "asn": o.get("asn"), "org": owner_label(o) or None,
                "internal": True if info.get("internal") else None, "edge": info.get("edge"), "cloud": info.get("cloud"),
                "cdn": info.get("edge")}
        ctx.asset("ipv6" if ":" in ip else "ip", ip, metadata={k: v for k, v in meta.items() if v is not None},
                  source=SCANNER)
    ctx.flush()
    findings = [internal_finding(root, lst) for root, lst in sorted(internal_hosts.items())]
    if findings:
        flt = FindingFilter(p.get("min_severity", "low"), p.get("categories") or [])
        emit_findings(ctx, checklist_name("scope", p["roots"][:1] or [findings[0]["key"].split(":", 2)[2]]), findings, flt)
    ctx.log("[scope] hosts: " + ", ".join(f"{b} {n}" for b, n in hcounts.items()) +
            "; IPs: " + ", ".join(f"{b} {n}" for b, n in icounts.items()) +
            f"; client netblocks: {', '.join(client_nets) or '-'}; tokens: {', '.join(sorted(tokens)) or '-'}"
            + (f"; registrant: {', '.join(reg_orgs)}" if reg_orgs else ""))
    return counts


def run(ctx: ToolContext) -> int:
    p = ctx.params
    ctx.log(f"scope.enrich: {len(p['hosts'])} host(s), {len(p['ips'])} IP(s), roots {', '.join(p['roots'][:10]) or '-'}")
    with tempdir("morpheus-scope-") as wd:
        counts = enrich(ctx, p, wd)
    ctx.progress("scope", 100, ", ".join(f"{b} {n}" for b, n in counts.items()), {**ctx.counts, **counts})
    return 0


if __name__ == "__main__":
    if "--refresh-ranges" in sys.argv:
        doc = refresh_ranges()
        print(", ".join(f"{k} {len(v)}" for k, v in doc["ranges"].items()))
    else:
        run_cli(sys.modules[__name__])
