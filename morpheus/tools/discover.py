"""hypnus.discover: the discovery pipeline."""
from __future__ import annotations

import ipaddress
import json
import os
import re
import secrets
import socket
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, wait
from urllib.parse import urlsplit

import requests

from .. import bins
from ..config import env_int
from ..targets import TargetPolicy
from ..validate import (Exclusions, ValidationError, as_list, choice, enum_roots, normalize_domain, root_domain,
                        shared_host, target_cidr, target_domain, target_ip)
from . import parsers
from .base import ToolContext, run_cli
from .common import emit_http_result, run_httpx, run_nuclei, tempdir, write_list
from .findings_policy import FindingFilter, nuclei_tags, severities_at_or_above, validate_common

SLUG = "hypnus.discover"
DESCRIPTION = "Hypnus discovery pipeline: subdomains, DNS, ports, web, crawl"
PARAMS = {"scope": {"domains": "domains and hosts (enumerated once per registrable root)", "ips": "list of IPs",
                    "cidrs": "list of CIDRs", "exclude": "hosts (incl. subdomains), IPs, CIDRs to skip"},
          "mode": "quick | standard | deep (default standard)",
          "quickwins": "true adds a nuclei stage on the web roots (default false)",
          "min_severity": "quickwins threshold (default medium)", "categories": "quickwins categories (§9)"}
RESUMABLE = False

MODES = ("quick", "standard", "deep")
STAGES = {
    "quick": ["passive", "resolve", "scope"],
    "standard": ["passive", "resolve", "ports", "web", "scope"],
    "deep": ["passive", "resolve", "ports", "web", "crawl", "scope"],
}
# per-stage time limits (seconds) per mode; subfinder/crtsh per root, passive for the whole stage
LIMITS = {
    "quick": {"subfinder": 120, "crtsh": 45, "passive": 240, "resolve": 120, "scope": 600},
    "standard": {"subfinder": 240, "crtsh": 60, "passive": 900, "resolve": 180, "ports": 240, "web": 240, "scope": 900},
    "deep": {"subfinder": 480, "crtsh": 90, "passive": 1800, "resolve": 300, "ports": 1200, "web": 900, "crawl": 900,
             "quickwins": 1800, "scope": 1800},
}
STATS_RE = re.compile(r"^\s*([a-z0-9_-]+)\s+\S+\s+(\d+)\s+(\d+)\s+(\d+)\s*$")
SKIP_EXT = "png,jpg,jpeg,gif,svg,ico,webp,bmp,css,woff,woff2,ttf,eot,otf,mp3,mp4,avi,mov,webm,map,pdf"

# subfinder provider name -> env var(s)
PROVIDERS = {
    "virustotal": ["VIRUSTOTAL_API_KEY"],
    "alienvault": ["ALIENVAULT_API_KEY"],
    "hackertarget": ["HACKERTARGET_API_KEY"],
    "leakix": ["LEAKIX_API_KEY"],
    "netlas": ["NETLAS_API_KEY"],
    "censys": ["CENSYS_PAT"],
    "securitytrails": ["SECURITYTRAILS_API_KEY"],
    "shodan": ["SHODAN_API_KEY"],
    "chaos": ["CHAOS_API_KEY"],
    "github": ["GITHUB_TOKEN"],
    "urlscan": ["URLSCAN_API_KEY"],
    "bevigil": ["BEVIGIL_API_KEY"],
    "fullhunt": ["FULLHUNT_API_KEY"],
    "intelx": ["INTELX_API_KEY"],
}


def validate(params: dict) -> dict:
    scope = params.get("scope") or {}
    if not isinstance(scope, dict):
        raise ValidationError("scope: expected an object")
    domains = [target_domain(d, f"scope.domains[{i}]") for i, d in enumerate(as_list(scope.get("domains"), "scope.domains", 100))]
    ips = [target_ip(x, f"scope.ips[{i}]") for i, x in enumerate(as_list(scope.get("ips"), "scope.ips", 4096))]
    max_cidr = env_int("DISCOVER_MAX_CIDR_ADDRESSES", 65536)
    cidrs = [target_cidr(x, f"scope.cidrs[{i}]", max_cidr) for i, x in enumerate(as_list(scope.get("cidrs"), "scope.cidrs", 64))]
    exclude = [str(x).strip() for x in as_list(scope.get("exclude"), "scope.exclude", 1000) if str(x).strip()]
    Exclusions(exclude)  # validates entries
    if not (domains or ips or cidrs):
        raise ValidationError("scope: at least one domain, IP or CIDR required")
    common = validate_common({"min_severity": params.get("min_severity") or "medium",
                              "categories": params.get("categories")})
    return {**common, "domains": list(dict.fromkeys(domains)), "ips": list(dict.fromkeys(ips)),
            "cidrs": list(dict.fromkeys(cidrs)), "exclude": exclude,
            "mode": choice(params.get("mode"), "mode", MODES, "standard"),
            "quickwins": params.get("quickwins") is True, "company": str(params.get("company") or "")[:200]}


def default_timeout(params: dict) -> int:
    mode = str((params or {}).get("mode") or "standard")
    return {"quick": 900, "standard": 2700, "deep": 4 * 3600}.get(mode, 2700)


DEFAULT_EXCLUDE_SOURCES = "subdomaincenter"


def subfinder_exclude_sources() -> list[str]:
    raw = os.environ.get("MORPHEUS_SUBFINDER_EXCLUDE_SOURCES")
    raw = DEFAULT_EXCLUDE_SOURCES if raw is None else raw
    return [x for x in (p.strip().lower() for p in raw.split(",")) if x and x.replace("-", "").isalnum()]


def subfinder_provider_yaml() -> str:
    """Provider config from env (JSON strings are valid YAML scalars)."""
    lines = []
    for provider, names in PROVIDERS.items():
        vals = [os.environ.get(n, "").strip() for n in names]
        vals = [v for v in vals if v]
        if provider == "censys" and vals and os.environ.get("CENSYS_ORG_ID"):
            vals = [f"{vals[0]}:{os.environ['CENSYS_ORG_ID'].strip()}"]
        if vals:
            lines.append(f"{provider}:")
            lines.extend(f"  - {json.dumps(v)}" for v in vals)
    return "\n".join(lines) + "\n"


def wildcard_match(ips: list[str], wildcard_ips: set[str]) -> bool:
    if not wildcard_ips or not ips:
        return False
    fams = {ipaddress.ip_address(w).version for w in wildcard_ips}
    cmp = {ip for ip in ips if ipaddress.ip_address(ip).version in fams}
    return bool(cmp) and cmp <= wildcard_ips


def distinct_response(r: dict, baseline: list[dict]) -> bool:
    """True if an httpx result differs from every catch-all (wildcard) response of the same scheme."""
    for b in baseline:
        if b.get("scheme") != r.get("scheme"):
            continue
        if b.get("status_code") != r.get("status_code") or (b.get("title") or "") != (r.get("title") or ""):
            continue
        bl, rl = b.get("content_length"), r.get("content_length")
        if bl is None or rl is None or abs(int(bl) - int(rl)) <= max(64, 0.05 * max(int(bl), int(rl))):
            return False
    return True


class Discovery:
    def __init__(self, ctx: ToolContext):
        self.ctx = ctx
        p = ctx.params
        self.mode = p["mode"]
        self.stages = list(STAGES[self.mode])
        if p.get("quickwins") and "web" in self.stages:
            self.stages.insert(self.stages.index("scope"), "quickwins")
        self.limits = LIMITS[self.mode]
        self.excl = Exclusions(p["exclude"])
        self.targets = {d for d in p["domains"] if not self.excl.host(d)}
        self.roots = {r for r in enum_roots(sorted(self.targets)) if not self.excl.host(r)}
        self.exact = {d for d in self.targets if shared_host(d)}
        self.max_subs = env_int("DISCOVER_MAX_SUBDOMAINS", 5000)
        self.max_ips = env_int("DISCOVER_MAX_IPS", 1024)
        self.max_web = env_int("DISCOVER_MAX_WEB_TARGETS", 2000)
        self.crawl_cap = env_int("DISCOVER_CRAWL_PER_HOST", 500)
        self.max_crawl_roots = env_int("DISCOVER_MAX_CRAWL_ROOTS", 50)
        self.candidates: dict[str, set[str]] = {}          # host -> sources
        self.resolved: dict[str, list[str]] = {}            # host -> ips
        self.wildcard_hosts: set[str] = set()
        self.wildcard_ips: dict[str, set[str]] = {}         # root -> ips
        self.open_ports: dict[str, set[int]] = {}           # ip -> ports
        self.cdn_ips: dict[str, str] = {}                   # ip -> cdn/waf name
        self.host_cdn: dict[str, tuple[str, str]] = {}      # host -> (name, type) from dnsx -cdn
        self.unresolved: set[str] = set()
        # never probed: always-blocked ranges, private addresses unless in scope ips/cidrs
        self.policy = TargetPolicy(list(p["ips"]) + list(p["cidrs"]))
        self.unprobed: set[str] = set()                     # hosts that resolve to a refused address
        self.wildcard_baseline: dict[str, list[dict]] = {}  # root -> httpx results of random names
        self.live: dict[str, dict] = {}                     # url -> httpx result
        self._lock = threading.Lock()
        self.timings: dict[str, float] = {}
        self.wd = ""

    def root_of(self, host: str) -> str | None:
        """Enumerated root covering host, or host itself for an exact target."""
        best = None
        for r in self.roots:
            if host == r or host.endswith("." + r):
                if best is None or len(r) > len(best):
                    best = r
        return best or (host if host in self.targets else None)

    @staticmethod
    def htype(host: str) -> str:
        return "domain" if root_domain(host) == host else "subdomain"

    def pct(self, stage: str, frac: float = 0.0) -> int:
        i = self.stages.index(stage)
        return int((i + max(0.0, min(1.0, frac))) / len(self.stages) * 100)

    def progress(self, stage: str, frac: float, msg: str) -> None:
        self.ctx.progress(stage, self.pct(stage, frac), msg, self.ctx.counts)

    def add_candidate(self, host: str, source: str) -> bool:
        host = host.strip().lower().rstrip(".")
        if host.startswith("*."):
            host = host[2:]
        if not host or " " in host:
            return False
        root = self.root_of(host)
        if not root or self.excl.host(host):
            return False
        try:
            host = normalize_domain(host)
        except ValidationError:
            return False
        with self._lock:
            if host not in self.candidates:
                if len(self.candidates) >= self.max_subs:
                    return False
                self.candidates[host] = set()
                new = True
            else:
                new = False
            self.candidates[host].add(source)
        if new and host not in self.roots and host not in self.targets:
            ht = self.htype(host)
            self.ctx.asset(ht, host, status="unverified", source=source, metadata={"root": root},
                           description=f"Subdomain of {root}" if ht == "subdomain" else None)
            if ht == "subdomain":
                self.ctx.edge((ht, host), ("domain", root), "child_of")
        return new

    def stage_passive(self) -> None:
        ctx = self.ctx
        self.progress("passive", 0, f"passive enumeration of {len(self.roots)} root domain(s)")
        for r in sorted(self.roots - self.targets):
            ctx.asset("domain", r, source="scope")
        for t in sorted(self.targets):
            ht = self.htype(t)
            ctx.asset(ht, t, status="active", source="scope")
            root = root_domain(t)
            if ht == "subdomain" and root in self.roots:
                ctx.edge((ht, t), ("domain", root), "child_of")
        with self._lock:
            for h in self.targets | self.roots:
                self.candidates.setdefault(h, set()).add("scope")
        for ip in self.ctx.params["ips"]:
            if not self.excl.host(ip):
                ctx.asset("ip", ip, source="scope")
        for c in self.ctx.params["cidrs"]:
            ctx.asset("ip_range", c, source="scope")
        if self.targets:
            ctx.log(f"[passive] {len(self.targets)} scope host(s) -> {len(self.roots)} root domain(s) to enumerate: "
                    f"{', '.join(sorted(self.roots)[:20]) or '-'}{' ...' if len(self.roots) > 20 else ''}"
                    + (f"; {len(self.exact)} shared-provider host(s) kept as exact targets" if self.exact else ""))
        if not self.roots:
            return
        budget = self._passive_budget()
        threads = [threading.Thread(target=self._crtsh_all, args=(budget,), daemon=True, name="crtsh")]
        for t in threads:
            t.start()
        self._subfinder(budget)
        for t in threads:
            t.join(timeout=budget + 15)
        n = sum(1 for h in self.candidates if h not in self.roots and h not in self.targets)
        ctx.log(f"passive: {n} subdomain candidate(s)"
                + (f" (capped at {self.max_subs})" if len(self.candidates) >= self.max_subs else ""))

    def _workers(self) -> int:
        return max(1, min(len(self.roots), env_int("DISCOVER_SUBFINDER_PARALLEL", 6)))

    def _passive_budget(self) -> int:
        """Seconds for the passive stage: one per-root limit per batch of parallel roots, capped per mode."""
        batches = -(-len(self.roots) // self._workers())
        return min(self.limits["passive"], max(self.limits["subfinder"], batches * self.limits["subfinder"]))

    def _subfinder(self, budget: int) -> None:
        ctx = self.ctx
        sf = bins.find("subfinder")
        if not sf:
            ctx.log("[passive] subfinder not installed - skipping")
            return
        pc = os.path.join(self.wd, "provider-config.yaml")
        fd = os.open(pc, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(subfinder_provider_yaml())
        roots = sorted(self.roots)
        workers = self._workers()
        per_root = max(60, min(self.limits["subfinder"], budget // -(-len(roots) // workers)))
        base = [sf, "-json", "-nc", "-duc", "-stats", "-pc", pc, "-max-time", str(max(1, per_root // 60)),
                "-timeout", "20", "-t", "10"]
        if self.mode != "quick":
            base.append("-all")
        es = subfinder_exclude_sources()
        if es:
            base += ["-es", ",".join(es)]
        stats: dict[str, list[int]] = {}  # source -> [results, errors]
        found: dict[str, int] = {}
        count = 0

        def one(root: str) -> None:
            def on_item(item: dict):
                nonlocal count
                host = item.get("host")
                if host and self.add_candidate(str(host), f"subfinder:{item.get('source') or '?'}"):
                    with self._lock:
                        count += 1
                        found[root] = found.get(root, 0) + 1
                        if count % 200 == 0:
                            self.progress("passive", 0.5, f"{count} subdomains")

            def on_stderr(line: str):
                m = STATS_RE.match(line)
                if m:
                    with self._lock:
                        st = stats.setdefault(m.group(1), [0, 0])
                        st[0] += int(m.group(2))
                        st[1] += int(m.group(4))

            if not ctx.stopped.is_set():
                ctx.run_jsonl(base + ["-d", root], timeout=per_root + 30, on_item=on_item, on_stderr=on_stderr,
                              label=f"subfinder {root}")

        t0 = time.monotonic()
        self.progress("passive", 0.1, f"subfinder on {len(roots)} root(s), {workers} in parallel")
        with ThreadPoolExecutor(max_workers=workers) as ex:
            list(ex.map(one, roots))
        per = ", ".join(f"{r} {found.get(r, 0)}" for r in roots[:30])
        ctx.log(f"[passive] subfinder: {count} new host(s) in {time.monotonic() - t0:.0f}s ({per})")
        failing = sorted(s for s, (res, err) in stats.items() if err and not res)
        if failing:
            msg = f"subfinder sources failing (errors, no results): {', '.join(failing)}"
            ctx.log(f"[passive] {msg}")
            self.progress("passive", 0.6, msg)

    def _crtsh_all(self, budget: int) -> None:
        deadline = time.monotonic() + budget
        roots = sorted(self.roots)
        fails: list[str] = []
        ok = 0
        lock = threading.Lock()

        def one(r: str) -> None:
            nonlocal ok
            with lock:
                if not ok and len(fails) >= 3:
                    return  # unavailable from here: no point in hammering it
            if time.monotonic() > deadline or self.ctx.stopped.is_set():
                return
            try:
                n, err = self._crtsh(r, deadline)
            except Exception as e:
                n, err = 0, type(e).__name__
            with lock:
                if err:
                    fails.append(err)
                else:
                    ok += 1
            self.ctx.log(f"[passive] crt.sh {r}: " + (f"failed ({err})" if err else f"{n} new host(s)"))

        with ThreadPoolExecutor(max_workers=3) as ex:
            list(ex.map(one, roots))
        if fails and not ok:
            why = ", ".join(sorted(set(fails)))
            msg = f"crt.sh unavailable from this worker ({why}); blocked, rate-limited or down"
            self.ctx.log(f"[passive] {msg}")
            self.progress("passive", 0.6, msg)

    def _crtsh(self, root: str, deadline: float) -> tuple[int, str | None]:
        """(new hosts, None) or (0, why it failed)."""
        url = "https://crt.sh/"
        data = None
        err = "time limit"
        for attempt in range(3):
            left = deadline - time.monotonic()
            if left < 5:
                break
            try:
                r = requests.get(url, params={"q": f"%.{root}", "output": "json"}, timeout=(5, min(self.limits["crtsh"], left)),
                                 headers={"User-Agent": "Mozilla/5.0 (Morpheus)"})
                if r.status_code == 200:
                    data = r.json()
                    break
                err = f"HTTP {r.status_code}"
            except requests.Timeout:
                err = "timeout"
            except requests.RequestException as e:
                err = type(e).__name__
            except ValueError:
                err = "invalid JSON"
            time.sleep(min(2 ** attempt * 2, max(0, deadline - time.monotonic())))
        if data is None:
            return 0, err
        n = 0
        for cert in data or []:
            for name in str(cert.get("name_value", "")).split("\n"):
                if self.add_candidate(name, "crtsh"):
                    n += 1
        return n, None

    def _wildcard_probe(self, root: str) -> set[str]:
        ips: set[str] = set()
        for _ in range(2):
            name = f"mrph-{secrets.token_hex(6)}.{root}"
            try:
                for info in socket.getaddrinfo(name, None):
                    ips.add(info[4][0])
            except (socket.gaierror, UnicodeError, OSError):
                pass
        return ips

    def stage_resolve(self) -> None:
        ctx = self.ctx
        hosts = sorted(self.candidates)
        self.progress("resolve", 0, f"resolving {len(hosts)} hosts")
        if self.roots:
            with ThreadPoolExecutor(max_workers=8) as ex:
                futs = {ex.submit(self._wildcard_probe, r): r for r in self.roots}
                done, _ = wait(futs, timeout=20)
                for f in done:
                    if f.result():
                        self.wildcard_ips[futs[f]] = f.result()
                        ctx.log(f"[resolve] wildcard DNS detected for *.{futs[f]} -> {', '.join(sorted(f.result())[:6])}")
        if not hosts:
            return
        dnsx = bins.find("dnsx")
        if not dnsx:
            ctx.log("[resolve] dnsx not installed - skipping resolution")
            return
        lst = write_list(self.wd, "hosts.txt", hosts)
        argv = [dnsx, "-l", lst, "-json", "-a", "-aaaa", "-cname", "-cdn", "-resp", "-omit-raw", "-silent", "-nc",
                "-duc", "-retry", "2", "-t", str(env_int("DISCOVER_DNSX_THREADS", 100))]
        n = 0

        def on_item(item: dict):
            nonlocal n
            r = parsers.parse_dnsx(item)
            if not r or r["host"] not in self.candidates:
                return
            ips = r["a"] + r["aaaa"]
            if not ips and not r["cname"]:
                return
            n += 1
            host = r["host"]
            root = self.root_of(host)
            w = self.wildcard_ips.get(root or "", set())
            is_wild = host not in self.roots and host not in self.targets and wildcard_match(ips, w)
            ht = self.htype(host)
            meta = {"ips": ips[:20], "cname": r["cname"][0] if r["cname"] else None}
            if r.get("cdn"):
                self.host_cdn[host] = (r["cdn"], r.get("cdn_type") or "cdn")
            refused = next((why for why in map(self.policy.ip_reason, ips) if why), None)
            if refused:
                # recorded as an asset, never probed (ports/web/crawl)
                self.unprobed.add(host)
                meta["not_probed"] = refused
                ctx.asset(ht, host, status="unverified", tags=["resolves", "internal"], metadata=meta, source="dnsx")
                ctx.log(f"[resolve] {host}: not probed ({refused})")
            elif is_wild:
                # answers equal the wildcard answer set: not proof of existence
                self.wildcard_hosts.add(host)
                ctx.asset(ht, host, status="unverified", tags=["resolves", "wildcard"], metadata=meta, source="dnsx")
            else:
                ctx.asset(ht, host, status="verified", tags=["resolves"], metadata=meta, source="dnsx")
            self.resolved[host] = ips
            for ip in ips:
                if self.excl.host(ip):
                    continue
                ctx.asset("ip", ip, status="verified", source="dnsx",
                          tags=["internal"] if not self.policy.ip_ok(ip) else None)
                ctx.edge((ht, host), ("ip", ip), "resolves_to")
            if n % 250 == 0:
                self.progress("resolve", n / max(1, len(hosts)), f"{n}/{len(hosts)} resolved")

        rc = ctx.run_jsonl(argv, timeout=self.limits["resolve"], on_item=on_item, label="dnsx")
        ctx.log(f"[resolve] {n}/{len(hosts)} host(s) resolve"
                + (f", {len(self.wildcard_hosts)} only match wildcard DNS" if self.wildcard_hosts else ""))
        if rc == 0:
            self._mark_unresolved()
        else:
            ctx.log(f"[resolve] dnsx did not finish cleanly (rc={rc}) - not marking unresolved hosts")
        self._detect_cdn()

    def _mark_unresolved(self) -> None:
        for host in sorted(self.candidates):
            if host in self.resolved or host in self.roots or host in self.targets:
                continue
            self.unresolved.add(host)
            self.ctx.asset(self.htype(host), host, status="inactive", tags=["unresolved"])
        if self.unresolved:
            self.ctx.counts["unresolved"] = len(self.unresolved)
            self.ctx.log(f"[resolve] {len(self.unresolved)} subdomain(s) do not resolve -> inactive/unresolved")

    def _detect_cdn(self) -> None:
        ctx = self.ctx
        ips = sorted({ip for host_ips in self.resolved.values() for ip in host_ips} | set(ctx.params["ips"]))
        ips = [ip for ip in ips if not self.excl.host(ip)]
        if not ips:
            return
        found: dict[str, tuple[str, str]] = {}
        cdncheck = bins.find("cdncheck")
        if cdncheck:
            lst = write_list(self.wd, "cdn-in.txt", ips)

            def on_item(item: dict):
                r = parsers.parse_cdncheck(item)
                if r:
                    found[r["ip"]] = (r["name"], r["kind"])

            ctx.run_jsonl([cdncheck, "-i", lst, "-jsonl", "-silent", "-nc", "-duc"], timeout=60, on_item=on_item,
                          label="cdncheck")
        else:
            for host, (name, kind) in self.host_cdn.items():
                for ip in self.resolved.get(host, []):
                    found.setdefault(ip, (name, kind))
        for ip, (name, kind) in sorted(found.items()):
            if ip not in ips:
                continue
            if kind in ("cdn", "waf"):
                self.cdn_ips[ip] = name
                ctx.asset("ip", ip, tags=["cdn"], metadata={"cdn": name, "cdn_type": kind})
            else:
                ctx.asset("ip", ip, metadata={"cloud": name})
        if self.cdn_ips:
            names = sorted(set(self.cdn_ips.values()))
            ctx.counts["cdn_ips"] = len(self.cdn_ips)
            ctx.log(f"[resolve] {len(self.cdn_ips)} CDN/WAF IP(s) ({', '.join(names)}) - excluded from port scans"
                    + ("" if cdncheck else " [dnsx -cdn; install cdncheck for per-IP detection]"))

    def _scan_ips(self) -> list[str]:
        ips: list[str] = []
        seen: set[str] = set()

        def add(ip: str):
            if ip in seen or self.excl.host(ip) or not self.policy.ip_ok(ip):
                return
            try:
                if ipaddress.ip_address(ip).version != 4:
                    return
            except ValueError:
                return
            seen.add(ip)
            ips.append(ip)

        for ip in self.ctx.params["ips"]:
            add(ip)
        for host in sorted(self.resolved, key=lambda h: (h in self.wildcard_hosts, h)):
            if host in self.unprobed:
                continue
            for ip in self.resolved[host]:
                add(ip)
        for c in self.ctx.params["cidrs"]:
            for ip in ipaddress.ip_network(c).hosts() if ipaddress.ip_network(c).num_addresses > 2 else ipaddress.ip_network(c):
                if len(ips) >= self.max_ips:
                    break
                add(str(ip))
        if len(ips) > self.max_ips:
            self.ctx.log(f"[ports] {len(ips)} IPs, capped at {self.max_ips}")
        return ips[:self.max_ips]

    def stage_ports(self) -> None:
        ctx = self.ctx
        ips = self._scan_ips()
        skipped = [ip for ip in ips if ip in self.cdn_ips]
        if skipped:
            ips = [ip for ip in ips if ip not in self.cdn_ips]
            ctx.log(f"[ports] skipping {len(skipped)} CDN/WAF IP(s): {', '.join(skipped[:10])}"
                    + (" …" if len(skipped) > 10 else ""))
        top = "1000" if self.mode == "deep" else "100"
        self.progress("ports", 0, f"naabu top-{top} on {len(ips)} IPs")
        if not ips:
            return
        naabu = bins.find("naabu")
        if not naabu:
            ctx.log("[ports] naabu not installed - skipping")
            return
        lst = write_list(self.wd, "ips.txt", ips)
        argv = [naabu, "-l", lst, "-tp", top, "-s", "c", "-json", "-silent", "-nc", "-duc", "-Pn", "-ec",
                "-c", str(env_int("DISCOVER_NAABU_WORKERS", 50)), "-rate", str(env_int("DISCOVER_NAABU_RATE", 1000)),
                "-timeout", "1500", "-retries", "1", "-warm-up-time", "1"]
        n = 0

        def on_item(item: dict):
            nonlocal n
            r = parsers.parse_naabu(item)
            if not r or self.excl.host(r["ip"]):
                return
            n += 1
            pv = parsers.port_value(r["ip"], r["port"], r["proto"])
            ctx.asset("ip", r["ip"], status="verified", source="naabu")
            ctx.asset("port", pv, status="verified", source="naabu",
                      metadata={"ip": r["ip"], "port": r["port"], "proto": r["proto"], "tls": r["tls"] or None})
            ctx.edge(("ip", r["ip"]), ("port", pv), "has_port")
            self.open_ports.setdefault(r["ip"], set()).add(r["port"])
            if n % 100 == 0:
                self.progress("ports", 0.5, f"{n} open ports")

        ctx.run_jsonl(argv, timeout=self.limits["ports"], on_item=on_item, label="naabu")
        ctx.log(f"[ports] {n} open port(s) on {len(self.open_ports)} IP(s)")

    def _web_targets(self) -> list[str]:
        targets: list[str] = []
        seen: set[str] = set()

        def add(t: str):
            if t not in seen and len(targets) < self.max_web:
                seen.add(t)
                targets.append(t)

        hosts = sorted((h for h in self.resolved if h not in self.unprobed),
                       key=lambda h: (h in self.wildcard_hosts, h))
        ip_hosts: dict[str, list[str]] = {}
        for h in hosts:
            add(h)
            for ip in self.resolved[h]:
                ip_hosts.setdefault(ip, []).append(h)
        for ip, ports in sorted(self.open_ports.items()):
            for port in sorted(ports):
                if port in (80, 443):
                    if not ip_hosts.get(ip):
                        add(ip)
                    continue
                names = ip_hosts.get(ip, [])[:20]
                for h in names:
                    add(f"{h}:{port}")
                if not names:
                    add(f"{ip}:{port}")
        return targets

    def _wildcard_probe_names(self) -> dict[str, str]:
        """Random never-existing names under each wildcard root, probed with httpx as the catch-all baseline."""
        roots = {self.root_of(h) for h in self.wildcard_hosts} & set(self.wildcard_ips)
        roots = {r for r in roots if r and all(self.policy.ip_ok(ip) for ip in self.wildcard_ips[r])}
        return {f"mrph-{secrets.token_hex(6)}.{r}": r for r in sorted(r for r in roots if r)}

    def stage_web(self) -> None:
        ctx = self.ctx
        targets = self._web_targets()
        self.progress("web", 0, f"httpx on {len(targets)} targets")
        if not targets:
            return
        if not bins.find("httpx"):
            ctx.log("[web] httpx not installed - skipping")
            return
        probes = self._wildcard_probe_names()
        n = 0
        held: list[dict] = []

        def on_result(r: dict):
            nonlocal n
            host = r["host"]
            if host in probes:
                self.wildcard_baseline.setdefault(probes[host], []).append(r)
                return
            if host in self.wildcard_hosts:
                held.append(r)  # decided after the baseline is known
                return
            self._emit_live(r)
            n += 1
            if n % 50 == 0:
                self.progress("web", 0.5, f"{n} live web services")

        run_httpx(ctx, targets + list(probes), timeout=self.limits["web"], on_result=on_result, workdir=self.wd)
        same = 0
        for r in held:
            if distinct_response(r, self.wildcard_baseline.get(self.root_of(r["host"]) or "", [])):
                self._emit_live(r)
                n += 1
            else:
                same += 1
        ctx.log(f"[web] {n} live web service(s)"
                + (f"; {same} wildcard host response(s) identical to the catch-all - skipped" if same else ""))

    def _emit_live(self, r: dict) -> None:
        if not emit_http_result(self.ctx, r, self.excl):
            return
        self.live[r["url"]] = r
        for ip in r["ips"]:
            if r["port"] in self.open_ports.get(ip, set()):
                self.ctx.edge(("port", parsers.port_value(ip, r["port"])), ("url", r["url"]), "serves")

    def _live_roots(self) -> list[str]:
        roots = [u for u, r in self.live.items() if r.get("status_code") and int(r["status_code"]) < 500]
        roots.sort(key=lambda u: (urlsplit(u).hostname in self.wildcard_hosts, u))
        return roots

    def stage_crawl(self) -> None:
        ctx = self.ctx
        roots = self._live_roots()[:self.max_crawl_roots]
        self.progress("crawl", 0, f"crawling {len(roots)} web roots")
        per_host: dict[str, int] = {}
        root_by_host = {}
        for u in roots:
            root_by_host.setdefault(urlsplit(u).hostname or "", u)
        n = 0
        lock = threading.Lock()

        def add_url(url: str, source: str, found_on: str | None):
            nonlocal n
            try:
                host = (urlsplit(url).hostname or "").lower()
            except ValueError:
                return
            if not host or not self.root_of(host) or self.excl.url(url) or len(url) > 4000:
                return
            with lock:
                if per_host.get(host, 0) >= self.crawl_cap or ctx.seen("endpoint", url) or url in self.live:
                    return
                per_host[host] = per_host.get(host, 0) + 1
                n += 1
            ctx.asset("endpoint", url, status="active", source=source)
            parent = found_on or root_by_host.get(host)
            if parent:
                ctx.edge(("endpoint", url), ("url", parent), "found_on")
            else:
                ctx.edge(("endpoint", url), (self.htype(host), host), "found_on")

        def run_gau():
            gau = bins.find("gau")  # absolute path; in zsh `gau` is a git alias
            if not gau or not self.roots:
                return
            for r in sorted(self.roots):
                if ctx.stopped.is_set():
                    return
                argv = [gau, "--threads", "5", "--timeout", "30", "--retries", "1", "--subs", "--blacklist", SKIP_EXT,
                        "--providers", "wayback,commoncrawl,otx,urlscan", r]
                ctx.run_lines(argv, timeout=max(60, self.limits["crawl"] // max(1, len(self.roots))),
                              on_line=lambda line: add_url(line.strip(), "gau", None), label="gau")

        t = threading.Thread(target=run_gau, daemon=True, name="gau")
        t.start()
        katana = bins.find("katana")
        if katana and roots:
            lst = write_list(self.wd, "crawl.txt", roots)
            argv = [katana, "-list", lst, "-d", "2", "-jsonl", "-silent", "-nc", "-duc", "-or", "-ob", "-c", "10",
                    "-p", "10", "-rl", str(env_int("DISCOVER_KATANA_RATE", 50)), "-timeout", "10", "-ct", "180s",
                    "-ef", SKIP_EXT, "-fs", "fqdn"]  # stay on the checked hosts (no internal subdomains)

            def on_item(item: dict):
                url = parsers.parse_katana(item)
                if url:
                    src = (item.get("request") or {}).get("source")
                    add_url(url, "katana", src if src in self.live else None)

            ctx.run_jsonl(argv, timeout=self.limits["crawl"], on_item=on_item, label="katana")
        t.join(timeout=self.limits["crawl"])
        ctx.log(f"[crawl] {n} endpoint(s)")

    def stage_quickwins(self) -> None:
        ctx = self.ctx
        roots = self._live_roots()
        self.progress("quickwins", 0, f"nuclei on {len(roots)} web roots")
        if not roots or not bins.find("nuclei"):
            return
        from .nuclei_scan import ensure_templates
        ensure_templates(ctx)
        pending: list[dict] = []
        flt = FindingFilter(ctx.params["min_severity"])

        def on_finding(f: dict):
            if not flt.accept(f["severity"]):
                return
            pending.append(f)
            ctx.log(f"  [{f['severity']}] {f['title']}")
            if len(pending) >= 20:
                ctx.findings("Hypnus – quick wins", pending[:])
                pending.clear()

        tags, etags = nuclei_tags(ctx.params["categories"])
        run_nuclei(ctx, roots, severities=severities_at_or_above(ctx.params["min_severity"]), tags=tags,
                   exclude_tags=etags, timeout=self.limits.get("quickwins", 1800), workdir=self.wd, on_finding=on_finding)
        if pending:
            ctx.findings("Hypnus – quick wins", pending)
        for k, v in flt.counts().items():
            ctx.counts[k] = v
        ctx.log(f"[quickwins] {flt.found} found, {flt.imported} imported, {flt.below_threshold} below threshold")

    def stage_scope(self) -> None:
        """Scope buckets for every host and IP (web check included, also in quick mode)."""
        from . import scope_enrich

        p = self.ctx.params
        hosts = sorted(h for h in set(self.candidates) | self.roots if h not in self.wildcard_hosts)
        ips = sorted({ip for v in self.resolved.values() for ip in v} | set(p["ips"]))
        sp = {"roots": sorted(self.roots), "hosts": hosts, "ips": ips, "company": p.get("company") or "",
              "web": True, "exclude": p["exclude"], "min_severity": "low", "categories": []}
        counts = scope_enrich.enrich(self.ctx, sp, self.wd, deadline=self.limits.get("scope", 900))
        self.ctx.counts.update({f"scope_{k}": v for k, v in counts.items() if v})

    def run(self) -> int:
        ctx = self.ctx
        p = ctx.params
        ctx.log(f"hypnus.discover mode={self.mode} domains={','.join(p['domains']) or '-'} ips={len(p['ips'])} "
                f"cidrs={len(p['cidrs'])} exclude={len(p['exclude'])}")
        t_all = time.monotonic()
        with tempdir("morpheus-discover-") as wd:
            self.wd = wd
            for stage in self.stages:
                ctx.check_stop()
                t0 = time.monotonic()
                try:
                    getattr(self, f"stage_{stage}")()
                except Exception as e:  # one failing stage must not lose the others
                    if ctx.stopped.is_set():
                        raise
                    ctx.log(f"[{stage}] failed: {type(e).__name__}: {e}")
                ctx.flush()
                self.timings[stage] = round(time.monotonic() - t0, 1)
                self.progress(stage, 1.0, f"{stage} done in {self.timings[stage]}s")
        total = round(time.monotonic() - t_all, 1)
        summary = ", ".join(f"{k}={v}" for k, v in sorted(ctx.counts.items()))
        ctx.progress("done", 100, f"finished in {total}s: {summary}", ctx.counts)
        ctx.log(f"done in {total}s ({', '.join(f'{k} {v}s' for k, v in self.timings.items())}); {summary}")
        return 0


def run(ctx: ToolContext) -> int:
    return Discovery(ctx).run()


if __name__ == "__main__":
    run_cli(sys.modules[__name__])
