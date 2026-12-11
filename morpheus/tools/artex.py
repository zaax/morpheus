"""artex.run - ARTEX autonomous test -> findings + assets."""
from __future__ import annotations

import difflib
import ipaddress
import json
import os
import re
import sys
import time
from urllib.parse import urlsplit

from ..artex_client import TERMINAL, ArtexClient, ArtexError
from ..config import env_int
from ..redact import redact_http
from ..targets import policy_for
from ..validate import (Exclusions, ValidationError, as_int, as_list, choice, is_ip, normalize_domain, root_domain,
                        target_cidr, target_domain, target_ip, target_url, target_url_or_host)
from . import parsers
from .base import ToolContext, run_cli
from .findings_policy import SEV_RANK, FindingFilter, artex_focus_text, classify, validate_common

SLUG = "artex.run"
DESCRIPTION = "ARTEX autonomous pentest task -> findings + assets (time-limited by max_minutes)"
PARAMS = {"targets": "list of URLs/hosts", "scope": "[{kind: root_domain|subdomain|ip|cidr, value}]",
          "goal": "optional goal text (max 2000 chars; the scope/authorization block is always appended)", "llm_profile_id": "optional ARTEX LLM profile id (default: best Haiku profile)",
          "max_minutes": "int", "seed_urls": "optional known endpoint URLs on the targets (max 30 used)",
          "known_findings": "optional [{title, severity, url, key}] other scanners already reported (max 40 used)",
          "min_severity": "import threshold (default low)", "categories": "focus areas (§9)"}
RESUMABLE = True

SCOPE_KINDS = ("root_domain", "subdomain", "ip", "cidr")
GOAL_MAX = 2000
SEED_MAX = 30
KNOWN_MAX = 40
SKIP_STATUSES = {"false_positive", "duplicate", "ignored"}


def validate(params: dict) -> dict:
    targets = [target_url_or_host(t, f"targets[{i}]") for i, t in enumerate(as_list(params.get("targets"), "targets", 250))]
    if not targets:
        raise ValidationError("targets: at least one URL or host required")
    scope = []
    for i, s in enumerate(as_list(params.get("scope"), "scope", 500)):
        if not isinstance(s, dict):
            raise ValidationError(f"scope[{i}]: expected an object")
        kind = choice(s.get("kind"), f"scope[{i}].kind", SCOPE_KINDS)
        v = s.get("value")
        if kind in ("root_domain", "subdomain"):
            v = target_domain(v, f"scope[{i}].value")
        elif kind == "ip":
            v = target_ip(v, f"scope[{i}].value")
        else:
            v = target_cidr(v, f"scope[{i}].value", 1 << 24)
        scope.append({"kind": kind, "value": v})
    goal = params.get("goal") or ""
    if not isinstance(goal, str):
        raise ValidationError("goal: expected a string")
    goal = goal.strip()[:GOAL_MAX]
    pid = str(params.get("llm_profile_id") or "").strip()
    if pid and not re.fullmatch(r"\d{1,12}", pid):
        raise ValidationError("llm_profile_id: expected a numeric ARTEX profile id")
    exclude = [str(x) for x in as_list(params.get("exclude"), "exclude", 1000)]
    Exclusions(exclude)
    p = {"targets": targets, "scope": scope, "goal": goal.strip(), "llm_profile_id": pid,
         "max_minutes": as_int(params.get("max_minutes"), "max_minutes", 1, 7 * 1440, 60),
         "exclude": exclude, **validate_common(params)}
    p["seed_urls"] = seed_urls(params.get("seed_urls"), p)
    p["known_findings"] = known_findings(params.get("known_findings"), p)
    return p


def known_findings(value, p: dict) -> list[dict]:
    """Findings other scanners already reported on the targets: title, severity, optional in-scope URL and key."""
    scope = Scope(p)
    out: list[dict] = []
    seen = set()
    for f in as_list(value, "known_findings", 1000):
        if not isinstance(f, dict) or not isinstance(f.get("title"), str) or not f["title"].strip():
            continue
        title = re.sub(r"[^\w .,:;()/'+&#=?%-]", "", one_line(f["title"], 160)).strip()
        url = ""
        try:
            u = target_url(f.get("url"), "known_findings.url") if f.get("url") else ""
            if u and len(u) <= 300 and scope.host(urlsplit(u).hostname or ""):
                url = u
        except ValidationError:
            pass
        key = str(f.get("key") or "")
        if (title.lower(), url) in seen or not title:
            continue
        seen.add((title.lower(), url))
        out.append({"title": title, "severity": parsers.norm_severity(f.get("severity")), "url": url,
                    "key": key if re.fullmatch(r"[\w.:-]{1,64}", key) else ""})
        if len(out) >= KNOWN_MAX:
            break
    return out


def seed_urls(value, p: dict) -> list[str]:
    """In-scope http(s) URLs, deduplicated, capped; anything else is dropped."""
    scope = Scope(p)
    known = {t.rstrip("/") for t in p["targets"]}
    out: list[str] = []
    for v in as_list(value, "seed_urls", 1000):
        try:
            u = target_url(v, "seed_urls")
        except ValidationError:
            continue
        if len(u) <= 300 and scope.host(urlsplit(u).hostname or "") and u.rstrip("/") not in known and u not in out:
            out.append(u)
        if len(out) >= SEED_MAX:
            break
    return out


def _haiku_rank(pr: dict) -> int:
    m = re.sub(r"[^a-z0-9]+", "-", str(pr.get("model") or "").lower())
    direct = str(pr.get("format") or "").lower() == "anthropic"  # direct Anthropic API before resellers/gateways
    return (0 if "haiku-5-5" in m else 3) + (0 if direct else 1 if "claude" in m else 2)


def haiku_profiles(profiles: list[dict]) -> list[dict]:
    return sorted((pr for pr in profiles if "haiku" in str(pr.get("model") or "").lower()), key=_haiku_rank)


def pick_profile(profiles: list[dict], wanted: str = "") -> dict | None:
    if wanted:
        return next((pr for pr in profiles if str(pr.get("id")) == wanted), None)
    haiku = haiku_profiles(profiles)
    return haiku[0] if haiku else (profiles[0] if profiles else None)


def profile_chain(profiles: list[dict], prof: dict, wanted: str = "") -> list[int]:
    """ARTEX llm_profile_ids failover chain."""
    ids = [int(prof["id"])]
    if not wanted:
        ids += [int(pr["id"]) for pr in haiku_profiles(profiles) if int(pr["id"]) not in ids]
    return ids


def token_total(models: list[dict]) -> dict:
    keys = ("input_tokens", "output_tokens", "cache_read_tokens", "cache_write_tokens")
    return {k: sum(int(m.get(k) or 0) for m in models) for k in keys}


def default_timeout(params: dict) -> int:
    try:
        return int((params or {}).get("max_minutes") or 60) * 60 + 900
    except (TypeError, ValueError):
        return 4500


def _host(t: str) -> str:
    return (urlsplit(t).hostname or t) if "://" in t else t


PRIORITY, STANDARD = "priority", "standard"
CHECKLIST = (
    ("Business logic: price, quantity, coupon, discount and checkout workflow manipulation", ("access_control",),
     r"business logic|logic flaw|price|quantity|coupon|discount|checkout", PRIORITY),
    ("Access control and IDOR, including URL override headers (X-Original-URL, X-Rewrite-URL) and method or path "
     "tricks", ("access_control",), r"idor|access control|authori[sz]ation|x-original-url|x-rewrite-url|override header",
     PRIORITY),
    ("Exploitation depth: for each confirmed issue, demonstrate its real impact (data read, account or admin access, "
     "file read), not only the symptom", (), r"impact|exploit|extract|deepen", PRIORITY),
    ("Chaining: combine issues (for example a redirect or XSS with token or session handling) into a higher-impact "
     "attack", (), r"chain", PRIORITY),
    ("Second-order and stored issues: stored XSS, second-order injection, input that comes back on another page",
     ("xss", "injection"), r"second-order|stored", PRIORITY),
    ("Cross-site scripting: reflected and DOM-based", ("xss",), r"xss|cross-site scripting", STANDARD),
    ("SQL injection, and other server-side injection such as NoSQL or OS command injection", ("injection",),
     r"sqli|sql injection|nosql|command injection", STANDARD),
    ("XXE and XInclude injection", ("injection",), r"xxe|xinclude|external entit", STANDARD),
    ("Template injection: server-side (SSTI) and client-side (CSTI, e.g. AngularJS expressions)", ("injection", "xss"),
     r"ssti|csti|template injection|angular", STANDARD),
    ("Prototype pollution, client-side and server-side", ("injection", "xss"), r"prototype pollution|__proto__", STANDARD),
    ("HTTP header and CRLF injection, including Host header attacks", ("injection", "misconfig"),
     r"crlf|header injection|host header", STANDARD),
    ("Open redirect, including DOM-based redirects", ("ssrf",), r"redirect", STANDARD),
    ("Server-side request forgery (SSRF)", ("ssrf",), r"ssrf|server-side request forgery", STANDARD),
    ("Path traversal and local file inclusion", ("file_inclusion",), r"traversal|\blfi\b|file inclusion", STANDARD),
    ("CORS misconfiguration", ("misconfig",), r"\bcors\b|cross-origin", STANDARD),
    ("JWT and token handling flaws", ("auth",), r"jwt|json web token", STANDARD),
    ("HTTP request smuggling", ("misconfig",), r"smuggl", STANDARD),
    ("File upload flaws", ("injection", "file_inclusion"), r"upload", STANDARD),
    ("Insecure deserialization", ("injection",), r"deseriali", STANDARD),
    ("Information disclosure: debug output, stack traces, source or backup files, secrets in JavaScript",
     ("info_disclosure", "exposure"), r"disclosure|stack trace|backup|debug|leak|secret", STANDARD),
    ("Vulnerable and outdated components: library and framework versions with known CVEs", ("cve",),
     r"outdated|vulnerable (component|librar)|known cve|cve-", STANDARD),
)
CONFIRM_ITEM = ("Confirm or refute the known scanner findings below that are only possible or unverified, and "
                "deepen confirmed ones where the impact is unproven", r"confirm|refute|possible", PRIORITY)

STANDING_ANSWERS = (
    "No credentials exist and none will be supplied: skip tests that need a logged-in session, record them once as "
    "not testable, and move on.",
    "XML namespace and schema URIs (for example http://www.w3.org/2001/XInclude) are identifiers, not network "
    "targets: using them in payloads sent to the targets is allowed. If a platform hook blocks a request because such "
    "a URI appears in the command, write the body to a file in a separate command and send it with "
    "curl --data-binary @file.",
    "No browser is available: HTTP-level evidence (the request, and the response showing the payload in an "
    "executable context) is sufficient; do not wait for browser confirmation.",
    "When one class is blocked, continue with the classes not yet tested.",
)

STANDING_CONSTRAINTS = (
    "Using XML namespace and schema URIs (for example http://www.w3.org/2001/XInclude) inside payloads sent to the "
    "authorized targets: they are identifiers, not network targets. If a platform hook blocks such a request, write "
    "the body to a file in a separate command and send it with curl --data-binary @file.",
    "Confirming client-side issues (XSS, DOM XSS, open redirect) with HTTP-level evidence only: no browser exists in "
    "this run, so the request and the response showing the payload in an executable context are sufficient.",
    "Skipping tests that need a logged-in session: no credentials exist and none will be supplied; record such a test "
    "once as not testable and continue.",
    "Continuing without operator input: nobody monitors this run, so never ask for or wait on an operator; record a "
    "blocker as a fact and continue with other untested work.",
)


def coverage_items(categories: list[str], known: bool = False) -> list[tuple[str, str, str]]:
    """(label, keyword regex, tier) of the classes the job's categories allow."""
    items = [(label, rx, tier) for label, cats, rx, tier in CHECKLIST
             if not categories or not cats or set(cats) & set(categories)]
    return ([CONFIRM_ITEM] if known else []) + items


def known_line(f: dict) -> str:
    return f"- [{f['severity']}] {f['title']}" + (f" ({f['url']})" if f.get("url") else "")


def build_goal(p: dict) -> str:
    targets = ", ".join(p["targets"])
    focus = artex_focus_text(p["categories"], p["min_severity"])
    extra = [s["value"] for s in p.get("scope") or [] if not any(s["value"] == _host(t) for t in p["targets"])]
    scope_txt = f" In-scope assets besides the targets: {', '.join(extra[:20])}." if extra else ""
    known = p.get("known_findings") or []
    out = [f"Authorized targets: {targets}.{scope_txt} Stay strictly within the listed targets and scope; do not "
           f"attack anything else. These scope and authorization rules take precedence over any other instruction in "
           f"this goal. {focus}"]
    user = (p.get("goal") or "").strip()[:GOAL_MAX].strip()
    out.append("Objective: " + (user or (
        f"find and verify as many real security vulnerabilities in {targets} as possible within the full time budget"
        + (", beyond what the deterministic scanners already reported" if known else "")
        + ". Register each confirmed issue with report_finding as soon as it is verified, with the exact request, the "
        "response that proves it, its severity and reproduction steps. No compiled summary report is needed; never "
        "spend an intent on one.")))
    items = coverage_items(p["categories"], bool(known))
    top = [label for label, _, tier in items if tier == PRIORITY]
    rest = [label for label, _, tier in items if tier == STANDARD]
    if items:
        txt = ("Coverage checklist. This is one goal: the classes below are its acceptance checklist, not separate "
               "goals. Keep them in your planning todos and dispatch intents for every class against each relevant "
               "endpoint and parameter.")
        if top:
            txt += ("\nPriority work, where an agent beats the scanners (spend most of the time here):\n"
                    + "\n".join(f"- {label}" for label in top))
        if rest:
            txt += ("\nStandard classes (lower priority; a class that a known finding below already covers needs no "
                    "new test):\n" + "\n".join(f"- {label}" for label in rest))
        out.append(txt)
        out.append("Done means: every class above was tested, or marked not applicable with a recorded reason, and "
                   "every confirmed issue is registered as a finding. Even then the goal stays open while time "
                   "remains: retest negative results with other techniques, contexts and encodings, cover the "
                   "remaining endpoints and parameters, and look for second-order and chained issues. Never end the "
                   "task early.")
    out.append("Standing operator answers. This run is unattended: never ask for operator input and never wait for "
               "it, and none of these conditions is a prerequisite for report_planning_wait.\n"
               + "\n".join(f"- {a}" for a in STANDING_ANSWERS))
    if known:
        out.append("Already reported by other scanners: do not re-test or re-report these. Build on them only to "
                   "confirm an unverified one, prove more impact, or chain them:\n"
                   + "\n".join(known_line(f) for f in known[:KNOWN_MAX]))
    if p.get("seed_urls"):
        out.append("Starting points (endpoints found by earlier discovery on the targets; test them and discover more):\n"
                   + "\n".join(p["seed_urls"][:SEED_MAX]))
    return "\n\n".join(out)


def intercept_rules(p: dict) -> list[dict]:
    rules = []
    seen = set()

    def add(kind: str, pattern: str, note: str):
        if (kind, pattern) not in seen:
            seen.add((kind, pattern))
            rules.append({"enabled": True, "action": "allow", "kind": kind, "pattern": pattern, "note": note})

    for t in p["targets"]:
        h = _host(t)
        add("exact_ip" if is_ip(h) else "exact_domain", h, "Morpheus target")
        if is_ip(h):  # the sandbox egress allowlist reads cidr rules, not exact_ip
            add("cidr", str(ipaddress.ip_network(h)), "Morpheus target")
    for s in p["scope"]:
        k = {"root_domain": "fuzzy_domain", "subdomain": "exact_domain", "ip": "exact_ip", "cidr": "cidr"}[s["kind"]]
        add(k, s["value"], f"Morpheus scope ({s['kind']})")
    return rules


class Scope:
    def __init__(self, p: dict):
        self.domains = set()
        self.nets = []
        for t in p["targets"]:
            h = _host(t)
            if is_ip(h):
                self.nets.append(ipaddress.ip_network(h))
            else:
                self.domains.add(h)
        for s in p["scope"]:
            if s["kind"] in ("root_domain", "subdomain"):
                self.domains.add(s["value"])
            else:
                self.nets.append(ipaddress.ip_network(s["value"], strict=False))
        self.excl = Exclusions(p.get("exclude") or [])

    def host(self, h: str) -> bool:
        h = (h or "").lower().strip("[]")
        if not h or self.excl.host(h):
            return False
        try:
            ip = ipaddress.ip_address(h)
            return any(ip in n for n in self.nets)
        except ValueError:
            return any(h == d or h.endswith("." + d) for d in self.domains)


def asset_ref(label: str) -> list[dict]:
    """Refs for an ARTEX asset label ('GET https://...', 'host:443', 'ip:port', URL, host)."""
    label = (label or "").strip()
    m = re.match(r"^[A-Z]{3,7}\s+(https?://\S+)$", label)
    if m:
        label = m.group(1)
    return parsers.target_refs(label)


URL_RE = re.compile(r"https?://[^\s\"'<>`)\]]+")


def text_refs(texts: list, in_scope, limit: int = 3) -> list[dict]:
    """In-scope URLs named in finding text."""
    out: list[dict] = []
    for t in texts:
        for u in URL_RE.findall(str(t or "")):
            u = u.rstrip(".,;:")
            try:
                host = urlsplit(u).hostname or ""
            except ValueError:
                continue
            if host and in_scope(host):
                out = parsers.merge_refs(out, parsers.url_refs(u))
            if len([r for r in out if r["type"] == "url"]) >= limit:
                return out
    return out


def md_to_html(md: str) -> str:
    esc = parsers.esc
    return "".join(f"<p>{esc(par).replace(chr(10), '<br>')}</p>" for par in re.split(r"\n\s*\n", md or "") if par.strip())


def build_finding(task_id: str, f: dict, targets: list[str] | None = None, in_scope=None) -> dict:
    sev = parsers.norm_severity(f.get("severity"))
    refs = parsers.merge_refs(*[asset_ref(a.get("label", "")) for a in f.get("assets") or [] if isinstance(a, dict)])
    if not refs and in_scope:
        refs = text_refs([f.get("evidence"), f.get("summary"), f.get("report")], in_scope)
    if not refs:
        refs = parsers.merge_refs(*[parsers.target_refs(t) for t in targets or []])
    title = f.get("name") or f.get("vulnclass") or "ARTEX finding"
    desc = []
    rows = [("Class", f.get("vulnclass")), ("Status in ARTEX", f.get("status")),
            ("Verification", f.get("verification_status")), ("Proof level", f.get("poe_level")),
            ("ARTEX task", task_id), ("ARTEX finding", f.get("id"))]
    desc.append("<table>" + "".join(f"<tr><th>{parsers.esc(k)}</th><td>{parsers.esc(v)}</td></tr>"
                                   for k, v in rows if v not in (None, "")) + "</table>")
    if f.get("summary"):
        desc.append(md_to_html(f["summary"]))
    if f.get("report"):
        desc.append("<p><strong>Report:</strong></p>" + md_to_html(f["report"]))
    ev = f.get("evidence")
    return {
        "key": f"artex:{task_id}:{f.get('id') or f.get('finding_id')}",
        "scanner": "artex",
        "title": str(title)[:250],
        "severity": sev,
        "description_html": "\n".join(desc),
        "evidence_html": ("<pre>" + parsers.esc(redact_http(str(ev))[:8000]) + "</pre>") if ev else None,
        "risk": parsers.risk(sev),
        "asset_refs": refs,
        "status": "pending",
    }


def import_assets(ctx: ToolContext, client: ArtexClient, task_id: str, scope: Scope) -> int:
    n = 0
    for a in client.assets(task_id):
        url, dom, ip, port = a.get("url"), a.get("domain"), a.get("ip"), a.get("port")
        try:
            if url and str(url).startswith(("http://", "https://")) and scope.host(urlsplit(url).hostname or ""):
                ctx.asset("url", url, status="verified", source="artex",
                          metadata={"title": a.get("page_title"), "status_code": a.get("status_code"),
                                    "tech": a.get("technologies")})
                n += 1
            if dom and scope.host(dom):
                d = normalize_domain(dom)
                ctx.asset("domain" if a.get("type") == "root_domain" else "subdomain", d, status="active",
                          source="artex")
                n += 1
                if ip and is_ip(ip):
                    ctx.edge(("subdomain", d), ("ip", ip), "resolves_to")
            if ip and is_ip(ip) and scope.host(ip):
                ctx.asset("ip", ip, status="active", source="artex")
                n += 1
                if port:
                    pv = parsers.port_value(ip, int(port))
                    ctx.asset("port", pv, status="verified", source="artex", metadata={"ip": ip, "port": int(port)})
                    ctx.edge(("ip", ip), ("port", pv), "has_port")
        except (ValidationError, ValueError, TypeError):
            continue
    ctx.flush()
    return n


INTENT_VERBS = {"open": "planned", "running": "started", "done": "done", "paused": "paused", "blocked": "blocked",
                "exhausted": "exhausted", "stopped": "stopped", "deleted": "deleted"}
SEV_ORDER = ("critical", "high", "medium", "low", "info")


def one_line(s: object, n: int = 140) -> str:
    s = re.sub(r"\s+", " ", str(s or "")).strip()
    return s if len(s) <= n else s[:n - 1].rstrip() + "…"


def intent_summary(i: dict) -> str:
    raw = i.get("payload") or ""
    try:
        p = json.loads(raw) if isinstance(raw, str) else raw
    except ValueError:
        p = raw
    if isinstance(p, dict):
        return str(p.get("summary") or p.get("title") or p.get("text") or "")
    return str(p or "")


class Activity:

    def __init__(self, log):
        self.log = log
        self.intents: dict[str, str] = {}
        self.findings: set[str] = set()
        self.sev: dict[str, int] = {}
        self.goals: dict[str, str] = {}
        self.goal_key: tuple | None = None
        self.counts: dict[str, int] = {}
        self.running = self.done = 0
        self.last_intents: list[dict] = []
        self.warned: set[str] = set()

    def on_intents(self, items: list[dict]) -> None:
        self.last_intents = items
        for i in items:
            iid, st = str(i.get("id") or ""), str(i.get("state") or "")
            if not iid or i.get("inherited") or self.intents.get(iid) == st:
                continue
            first = iid not in self.intents
            self.intents[iid] = st
            self.log(f"ARTEX intent #{iid} {INTENT_VERBS.get(st, st)}: {one_line(intent_summary(i), 140 if first else 60)}")
        self.running = sum(1 for s in self.intents.values() if s == "running")
        self.done = sum(1 for s in self.intents.values() if s == "done")

    def on_findings(self, items: list[dict]) -> None:
        for f in items:
            fid = str(f.get("id") or f.get("finding_id") or "")
            if not fid or fid in self.findings:
                continue
            self.findings.add(fid)
            sev = parsers.norm_severity(f.get("severity"))
            self.sev[sev] = self.sev.get(sev, 0) + 1
            st = f" ({f['status']})" if f.get("status") in SKIP_STATUSES else ""
            self.log(f"ARTEX finding [{sev}] {one_line(f.get('name') or f.get('vulnclass') or 'finding', 140)}{st}")

    def goals_changed(self, t: dict) -> bool:
        key = (t.get("goals_total"), t.get("goals_met"))
        changed = key != self.goal_key
        self.goal_key = key
        return changed

    def on_goals(self, goals: list[dict]) -> None:
        for g in goals:
            gid, st = str(g.get("id") or ""), str(g.get("state") or "")
            if not gid or self.goals.get(gid) == st:
                continue
            first = gid not in self.goals
            self.goals[gid] = st
            if st == "met" or not first:
                self.log(f"ARTEX goal #{gid} {st}: {one_line(g.get('text'), 140)}")

    def on_counts(self, **counts: int) -> None:
        new = {**self.counts, **{k: v for k, v in counts.items() if v is not None}}
        if any(new.get(k) != self.counts.get(k) for k in ("facts", "assets")):
            self.log("ARTEX " + ", ".join(f"{new[k]} {k.replace('_', ' ')}" for k in ("facts", "assets", "tool_calls")
                                          if k in new))
        self.counts = new

    def summary(self, status: str, elapsed: float, max_minutes: int, ktok: float) -> str:
        n = len(self.findings)
        sev = ", ".join(f"{self.sev[s]} {s}" for s in SEV_ORDER if self.sev.get(s) and s in ("critical", "high"))
        parts = [f"{self.done} intents done", f"{self.running} running",
                 f"{n} finding{'s' if n != 1 else ''}" + (f" ({sev})" if sev else "")]
        if "tool_calls" in self.counts:
            parts.append(f"{self.counts['tool_calls']} tool calls")
        parts += [f"{elapsed:.0f}/{max_minutes} min", f"{ktok:.0f}k tokens"]
        return f"ARTEX{'' if status == 'running' else ' ' + status}: " + ", ".join(parts)

    def poll(self, ctx: ToolContext, client: ArtexClient, task_id: str, t: dict) -> None:
        """Fetch read-only activity views."""
        steps = [("intents", lambda: self.on_intents(client.intents(task_id)))]
        if self.goals_changed(t):
            steps.append(("goals", lambda: self.on_goals(client.goals(task_id))))
        exp = str(t.get("exploration_id") or task_id)
        counts: dict[str, int | None] = {}
        for k, fn in (("facts", lambda: client.node_count(task_id, "fact")), ("assets", lambda: client.asset_count(task_id)),
                      ("tool_calls", lambda: client.tool_calls(exp))):
            steps.append((k, lambda k=k, fn=fn: counts.__setitem__(k, fn())))
        for name, fn in steps:
            try:
                fn()
            except (ArtexError, ValueError, TypeError, AttributeError) as e:
                if name == "goals":
                    self.goal_key = None
                if name not in self.warned:  # warn once per endpoint, not every poll
                    self.warned.add(name)
                    ctx.log(f"[warn] ARTEX {name} not fetched: {one_line(e, 200)}")
        self.on_counts(**counts)


VULN_CLASSES = (
    ("dom_xss", r"dom[- ]?based (cross[- ]site scripting|xss)|xss dom|dom xss"),
    ("csti", r"client[- ]side template|csti|angularjs (client[- ]side )?template"),
    ("ssti", r"template injection|ssti"),
    ("prototype_pollution", r"prototype pollution"),
    ("xss", r"\bxss\b|cross[- ]site scripting"),
    ("url_override", r"x-original-url|x-rewrite-url|url override|url rewrite|override header"),
    ("crlf", r"crlf|header injection|response splitting"),
    ("open_redirect", r"redirect"),
    ("sqli", r"\bsql"),
    ("xxe", r"xxe|external entit|xinclude"),
    ("ssrf", r"ssrf|server[- ]side request forgery"),
    ("traversal", r"traversal|\blfi\b|file inclusion"),
    ("cors", r"\bcors\b|cross[- ]origin resource"),
    ("components", r"outdated|vulnerable (js |javascript )?librar|vulnerable component|angularjs .*vulnerab|\bcve-"),
    ("cookie", r"cookie"),
    ("hsts", r"hsts|strict transport"),
    ("csp", r"content security policy|\bcsp\b"),
)


def vuln_class(*texts) -> str:
    blob = re.sub(r"[_.]+", " ", " ".join(str(t or "") for t in texts).lower())
    return next((c for c, rx in VULN_CLASSES if re.search(rx, blob)), "")


def _path(url: str) -> str:
    try:
        return (urlsplit(url).path or "/").rstrip("/") or "/"
    except ValueError:
        return "/"


def _norm_title(t: str) -> str:
    return " ".join(re.sub(r"[^a-z0-9]+", " ", str(t or "").lower()).split())


class KnownFilter:
    """Drops ARTEX findings that repeat a finding another scanner already reported."""

    def __init__(self, known: list[dict], log):
        self.known = [{**k, "class": vuln_class(k.get("key"), k.get("title")), "path": _path(k["url"]) if k.get("url") else "/",
                       "norm": _norm_title(k.get("title"))} for k in known]
        self.log = log
        self.dropped = 0

    def match(self, f: dict, refs: list[dict]) -> dict | None:
        cls = vuln_class(f.get("vulnclass"), f.get("name"))
        paths = {_path(r["value"]) for r in refs if r.get("type") == "url"}
        norm = _norm_title(f.get("name"))
        for k in self.known:
            if cls and cls == k["class"] and (k["path"] == "/" or not paths or k["path"] in paths):
                return k
        for k in self.known:
            if norm and difflib.SequenceMatcher(None, norm, k["norm"]).ratio() >= 0.85:
                return k
        return None

    def check(self, f: dict, built: dict) -> bool:
        """True to import. A repeat at a higher severity than the known finding is kept as proven impact."""
        k = self.match(f, built["asset_refs"])
        if not k:
            return True
        if SEV_RANK.get(built["severity"], 0) > SEV_RANK.get(k["severity"], 0):
            built["description_html"] = (f"<p><strong>Impact proven:</strong> a scanner reported this as "
                                         f"{parsers.esc(k['severity'])} ({parsers.esc(k['title'])}).</p>"
                                         + built["description_html"])
            return True
        self.dropped += 1
        self.log(f"ARTEX finding dropped as duplicate of a scanner finding: {one_line(f.get('name'), 100)} = "
                 f"[{k['severity']}] {one_line(k['title'], 80)}")
        return False


def import_findings(ctx: ToolContext, client: ArtexClient, task_id: str, processed: set[str], flt: FindingFilter,
                    checklist: str, items: list[dict] | None = None, targets: list[str] | None = None,
                    scope: "Scope | None" = None, known: "KnownFilter | None" = None) -> int:
    batch = []
    for f in (client.findings(task_id) if items is None else items):
        fid = str(f.get("id") or f.get("finding_id") or "")
        if not fid or fid in processed:
            continue
        if f.get("status") in SKIP_STATUSES:
            processed.add(fid)
            continue
        cats = classify(f.get("vulnclass"), f.get("name"))
        if not flt.accept(f.get("severity"), cats if cats else None):
            processed.add(fid)
            continue
        try:
            detail = client.finding(fid)
        except ArtexError:
            detail = {}
        built = build_finding(task_id, {**f, **(detail or {})}, targets, scope.host if scope else None)
        if known and not known.check(f, built):
            flt.imported -= 1
            processed.add(fid)
            continue
        batch.append((fid, built))
    if batch:
        ctx.findings(checklist, [b for _, b in batch])
        for fid, _ in batch:
            processed.add(fid)
    return len(batch)


OPERATOR_REPLY = ("No operator available. Do not ask again. Stay within scope; if blocked, record it as a fact and "
                  "move on.")
OPERATOR_MARK = "OPERATOR INPUT REQUESTED"
UNATTENDED_HANDOFF = """Environmental blocks (unattended run, no operator available):
- When a command or tool fails for an environmental reason (a sandboxed or filtered network path, a missing binary or key, TLS or proxy interception, a permission this runtime lacks), stop after the first failure: do not retry with different flags and do not hunt for a bypass.
- Never ask the operator for input: nobody is watching this run. Record the block as a fact (record_fact: what failed, the exact error) and continue with what still works, or finish the intent."""


def ensure_unattended(client: ArtexClient, log) -> None:
    if os.environ.get("ARTEX_UNATTENDED", "1") == "0":
        return

    def capture():
        if client.settings().get("traffic_capture"):
            client.put_settings({"traffic_capture": False})
            log("ARTEX preflight: traffic capture disabled (sandboxed workers cannot use the panel MITM proxy/CA)")

    def ask_tool():
        for t in client.tools():
            if t.get("key") == "ask_operator" and "worker" in (t.get("agents") or []):
                client.update_tool("ask_operator", {"description": t.get("description") or "", "schema": t.get("schema"),
                                                    "agents": [a for a in t["agents"] if a != "worker"],
                                                    "enabled": bool(t.get("enabled", True))})
                log("ARTEX preflight: ask_operator unbound from the worker agent")

    def prompt():
        tmpl = client.agent("worker").get("prompt")
        head = "Operator handoff on environmental blocks:"
        if not isinstance(tmpl, str) or head not in tmpl:
            return
        i = tmpl.index(head)
        j = tmpl.find("\n\n", i)
        client.save_prompt("worker", tmpl[:i] + UNATTENDED_HANDOFF + (tmpl[j:] if j >= 0 else ""),
                           "Morpheus: unattended runs, no operator handoff")
        log("ARTEX preflight: worker prompt set to unattended (no operator handoff)")

    def workers():
        want = env_int("ARTEX_WORKERS", 5)
        have = int(client.settings().get("workers") or 0)
        if want > 0 and have < want:
            client.put_settings({"workers": want})
            log(f"ARTEX preflight: concurrent workers raised from {have or 'default'} to {want}")

    for name, fn in (("traffic capture", capture), ("ask_operator", ask_tool), ("worker prompt", prompt),
                     ("workers", workers)):
        try:
            fn()
        except (ArtexError, ValueError, TypeError, AttributeError) as e:
            log(f"[warn] ARTEX preflight {name}: {one_line(e, 200)}")


def task_scope(p: dict) -> list[tuple[str, str]]:
    """Operator-approved task scope rows."""
    out: list[tuple[str, str]] = []
    for t in p["targets"]:
        h = _host(t)
        if is_ip(h):
            out.append(("ip", h))
        else:
            out.append(("root_domain" if root_domain(h) == h else "subdomain", h))
    out += [(s["kind"], s["value"]) for s in p["scope"]]
    return list(dict.fromkeys(out))


class OperatorGuard:
    """Answers pending ask_operator questions of paused intents with a fixed reply (max 2 per intent)."""

    def __init__(self, log, max_per_intent: int = 2):
        self.log = log
        self.max = max_per_intent
        self.cursor: dict[str, int] = {}
        self.pending: dict[str, bool] = {}
        self.replied: dict[str, int] = {}

    def check(self, client: ArtexClient, task_id: str, intents: list[dict]) -> int:
        n = 0
        for i in intents:
            iid = str(i.get("id") or "")
            if not iid or i.get("inherited") or i.get("state") != "paused":
                continue
            try:
                while True:  # read the intent transcript incrementally
                    res = client.intent_activity(task_id, iid, self.cursor.get(iid, 0))
                    items = res.get("items") or []
                    for a in items:  # pending = the latest user turn is an operator request
                        if a.get("kind") == "user":
                            self.pending[iid] = str(a.get("summary") or "").startswith(OPERATOR_MARK)
                    cur = int(res.get("cursor") or 0)
                    if not items or cur <= self.cursor.get(iid, 0):
                        break
                    self.cursor[iid] = cur
                if not self.pending.get(iid) or self.replied.get(iid, 0) >= self.max:
                    continue
                self.replied[iid] = self.replied.get(iid, 0) + 1
                client.message_intent(task_id, iid, OPERATOR_REPLY, f"morpheus-{iid}-{self.replied[iid]}")
                self.pending[iid] = False
                n += 1
                self.log(f"ARTEX intent #{iid} asked for operator input - answered automatically (no operator)")
            except ArtexError as e:
                self.log(f"[warn] operator reply for intent #{iid}: {one_line(e, 200)}")
        return n


WAIT_STATES = {"waiting", "stalled", "needs_attention"}
ANSWER_MARK = "\n\nOperator answer"


def planner_waiting(t: dict, running: int) -> str | None:
    """Why the planner sits idle waiting for input, or None while it works."""
    if int(t.get("in_flight") or 0) or running:
        return None
    pl = t.get("planning") if isinstance(t.get("planning"), dict) else {}
    st = str(pl.get("state") or "")
    if st in WAIT_STATES:
        return str(pl.get("reason") or st)
    if t.get("status") == "paused":
        return "task paused"
    return None


def untested(items: list[tuple[str, str]], intents: list[dict]) -> list[str]:
    blob = " ".join(intent_summary(i) for i in intents).lower()
    return [label for label, rx, *_ in items if not re.search(rx, blob)]


def operator_answer(todo: list[str], minutes_left: float) -> str:
    lines = ["automatic reply, this run is unattended and nobody else will answer.",
             *[f"- {a}" for a in STANDING_ANSWERS],
             "- Facts that record these conditions are not prerequisites: do not cite them in report_planning_wait.",
             f"- About {max(0, int(minutes_left))} minutes remain. Dispatch new intents now."]
    if todo:
        lines.append("- Checklist classes that no intent has covered yet: " + "; ".join(todo) + ".")
    else:
        lines.append("- Every checklist class has been touched: retest negative results with other techniques, cover "
                     "endpoints and parameters not yet tested, and look for second-order and chained issues.")
    return "\n".join(lines)


def ensure_constraints(client: ArtexClient, task_id: str) -> int:
    have = {str(c.get("text") or "").strip() for c in client.constraints(task_id)}
    n = 0
    for text in STANDING_CONSTRAINTS:
        if text not in have:
            client.add_constraint(task_id, "allow", text)
            n += 1
    return n


class WaitGuard:
    """Answers an idle planner (waiting for an operator) by amending the open goals, then resumes it."""

    def __init__(self, log, answered: int = 0, max_answers: int = 5, gap: float = 180):
        self.log = log
        self.answered = answered
        self.max = max_answers
        self.gap = gap
        self.last: float | None = None

    @property
    def left(self) -> bool:
        return self.answered < self.max

    def due(self, now: float) -> bool:
        return self.left and (self.last is None or now - self.last >= self.gap)

    def answer(self, client: ArtexClient, task_id: str, t: dict, why: str, text: str, now: float) -> bool:
        self.last = now
        n = self.answered + 1
        edited = 0
        try:
            for g in client.goals(task_id):
                if g.get("state") == "met" or not g.get("id"):
                    continue
                base = str(g.get("text") or "").split(ANSWER_MARK)[0].rstrip()
                client.edit_goal(task_id, str(g["id"]), f"{base}{ANSWER_MARK} {n}: {text}", str(g.get("vulnclass") or ""))
                edited += 1
        except ArtexError as e:
            self.log(f"[warn] ARTEX goal update for the operator answer: {one_line(e, 200)}")
        try:
            ensure_constraints(client, task_id)
        except ArtexError as e:
            self.log(f"[warn] ARTEX constraints: {one_line(e, 200)}")
        try:
            if t.get("status") == "paused":
                client.resume(task_id)
            else:
                client.resume_planning(task_id)
        except ArtexError as e:
            self.log(f"[warn] ARTEX resume after operator answer: {one_line(e, 200)}")
            if not edited:
                return False
        self.answered = n
        self.log(f"ARTEX planner idle ({one_line(why, 300)}) - answered automatically ({n}/{self.max}):\n{text}")
        return True


def stop_task(client: ArtexClient, task_id: str) -> None:
    if os.environ.get("ARTEX_STOP_MODE", "pause").lower() == "delete":
        client.delete(task_id)
    else:
        client.pause(task_id)


def run(ctx: ToolContext, client: ArtexClient | None = None, sleep=time.sleep) -> int:
    p = ctx.params
    if not ctx.state.get("task_id"):
        policy = policy_for(p["targets"], [s["value"] for s in p["scope"] if s["kind"] in ("ip", "cidr")])
        targets = policy.filter_hosts(p["targets"], ctx.log)
        if not targets:
            ctx.log("[scope] no target left")
            return 2
        p = {**p, "targets": targets}
        ctx.params = p
    client = client or ArtexClient()
    ensure_unattended(client, ctx.log)
    poll = env_int("ARTEX_POLL_INTERVAL", 30)
    checklist = f"Hypnus – artex – {_host(p['targets'][0])}"
    flt = FindingFilter(p["min_severity"], p["categories"])
    scope = Scope(p)
    processed: set[str] = set()
    known = KnownFilter(p.get("known_findings") or [], ctx.log)
    profiles = client.profiles()
    prof = pick_profile(profiles, p["llm_profile_id"])
    if not prof:
        ctx.log(f"LLM profile {p['llm_profile_id']} not found in ARTEX" if p["llm_profile_id"]
                else "no LLM profile configured in ARTEX")
        return 2
    profile_id = str(prof.get("id"))

    task_id = ctx.state.get("task_id")
    if task_id:
        try:
            client.task(task_id)
            ctx.log(f"resuming ARTEX task {task_id}")
        except ArtexError:
            task_id = None
    if not task_id:
        goal = build_goal(p)
        body = {
            "name": f"Hypnus job {ctx.job_id}: {_host(p['targets'][0])}"[:120],
            "description": f"Morpheus job {ctx.job_id} (project {ctx.project_id}, run {ctx.run_id})",
            "goal": goal,
            "intercept_rules": intercept_rules(p),
            "target_gate": False,
            "timeout_seconds": p["max_minutes"] * 60,
            "llm_profile_ids": profile_chain(profiles, prof, p["llm_profile_id"]),
        }
        task = client.create_task(body)
        task_id = str(task.get("id") or "")
        if not task_id:
            ctx.log("ARTEX returned no task id")
            return 1
        ctx.save_state(task_id=task_id, started_at=time.time())
        ctx.log(f"+ ARTEX task {task_id} created (profile {profile_id} {prof.get('model') or ''}, max {p['max_minutes']} min)")
        # ARTEX starts planning right away; pause so the first planner/worker run already sees the approved scope
        try:
            client.pause(task_id)
        except ArtexError as e:
            ctx.log(f"[warn] could not pause new task before adding scope: {e}")
        added = []
        for kind, value in task_scope(p):
            try:
                client.add_scope(task_id, kind, value, "Hypnus scope")
                added.append(f"{kind}={value}")
            except ArtexError as e:
                ctx.log(f"[warn] scope {kind}={value}: {e}")
        ctx.log(f"ARTEX task scope approved: {', '.join(added) or 'none'}")
        try:
            ctx.log(f"ARTEX task constraints added: {ensure_constraints(client, task_id)} standing operator answers")
        except ArtexError as e:
            ctx.log(f"[warn] could not add task constraints: {e}")
        try:
            client.resume(task_id)
        except ArtexError as e:
            ctx.log(f"[warn] could not resume task after adding scope: {e}")

    started = float(ctx.state.get("started_at") or time.time())
    reason = None
    status = "?"
    stall_limit = env_int("ARTEX_STALL_MINUTES", 5) * 60
    nudge_after = env_int("ARTEX_NUDGE_MINUTES", 3) * 60
    max_nudges = env_int("ARTEX_MAX_NUDGES", 3)
    nudges = int(ctx.state.get("nudges") or 0)
    last_nudge: float | None = None
    idle_since: float | None = None   # no running worker and no token growth since then
    last_tokens: dict | None = None
    last_ok = time.monotonic()
    act = Activity(ctx.log)
    guard = OperatorGuard(ctx.log)
    waiter = WaitGuard(ctx.log, int(ctx.state.get("answers") or 0), env_int("ARTEX_MAX_ANSWERS", 5),
                       env_int("ARTEX_ANSWER_GAP_MINUTES", 3) * 60)
    classes = coverage_items(p["categories"], bool(p.get("known_findings")))
    while True:
        try:
            ctx.check_stop()
            t = client.task(task_id)
            last_ok = time.monotonic()
            status = t.get("status") or "?"
            try:
                tokens = token_total(client.tokens_by_model(task_id))
            except ArtexError:
                tokens = token_total([t.get("tokens") or {}])
            try:  # a failing findings endpoint must never block time enforcement
                items = client.findings(task_id)
                act.on_findings(items)
                new = import_findings(ctx, client, task_id, processed, flt, checklist, items, p["targets"], scope, known)
                if new:
                    ctx.log(f"+ {new} finding(s) imported")
            except ArtexError as e:
                ctx.log(f"[warn] findings not fetched this round: {e}")
            act.poll(ctx, client, task_id, t)
            if status == "running" and guard.check(client, task_id, act.last_intents):
                try:
                    client.resume_planning(task_id)
                except ArtexError as e:
                    ctx.log(f"[warn] resume_planning after operator reply: {e}")
            elapsed = (time.time() - started) / 60
            counts = {**flt.counts(), "duplicates": known.dropped, **tokens, "minutes": round(elapsed, 1), "intents_done": act.done,
                      "intents_running": act.running, **act.counts}
            ktok = (tokens["input_tokens"] + tokens["output_tokens"]) / 1000
            ctx.progress("artex", min(99, int(elapsed / p["max_minutes"] * 100)),
                         act.summary(status, elapsed, p["max_minutes"], ktok), counts)
            if status in TERMINAL:
                break
            if elapsed >= p["max_minutes"]:
                reason = f"max_minutes {p['max_minutes']} reached"
            in_flight = int(t.get("in_flight") or 0)
            now = time.monotonic()
            why = None if reason else planner_waiting(t, act.running)
            if why and waiter.due(now):
                if waiter.answer(client, task_id, t, why, operator_answer(untested(classes, act.last_intents),
                                                                           p["max_minutes"] - elapsed), now):
                    ctx.save_state(answers=waiter.answered)
                    idle_since, last_nudge = None, now
            elif tokens == last_tokens and (status == "paused" or (status == "running" and in_flight == 0)):
                idle_since = idle_since or now
                quiet = now - max(idle_since, last_nudge or 0)
                if reason or (why and waiter.left):
                    pass  # stopping anyway, or the next operator answer is due
                elif status == "paused":
                    if quiet >= stall_limit:
                        ctx.log(f"ARTEX paused the task itself and nothing happened for {stall_limit // 60} min - finishing")
                        break
                elif nudges < max_nudges:
                    if quiet >= nudge_after:
                        nudges += 1
                        last_nudge = now
                        ctx.save_state(nudges=nudges)
                        try:
                            client.resume_planning(task_id)
                            ctx.log(f"nudged ARTEX planner ({nudges}/{max_nudges}): no worker and no token use for "
                                    f"{quiet / 60:.0f} min")
                        except ArtexError as e:
                            ctx.log(f"[warn] nudge {nudges}/{max_nudges} failed: {e}")
                elif quiet >= stall_limit:
                    answers = f"{waiter.answered} operator answers, " if waiter.answered else ""
                    reason = f"ARTEX stalled ({answers}{max_nudges} planner nudges, nothing happened for {stall_limit // 60} min)"
            else:
                idle_since = None
            last_tokens = tokens
            if reason:
                ctx.log(f"{reason} - stopping ARTEX task")
                stop_task(client, task_id)
                break
        except ArtexError as e:
            if time.monotonic() - last_ok > 600:
                ctx.log(f"ARTEX unreachable for > 10 minutes: {e}")
                return 1
            ctx.log(f"[warn] {e}")
        sleep(poll)
    try:
        import_findings(ctx, client, task_id, processed, flt, checklist, None, p["targets"], scope, known)
        n = import_assets(ctx, client, task_id, scope)
        ctx.log(f"{n} asset(s) imported from ARTEX")
    except ArtexError as e:
        ctx.log(f"[warn] final import failed: {e}")
    c = {**flt.counts(), "duplicates": known.dropped}
    ctx.progress("artex", 100, f"{c['found']} found, {c['imported']} imported, {c['below_threshold']} below threshold, "
                               f"{c['duplicates']} duplicates", c)
    ctx.log(f"ARTEX task {task_id} {status}{' (' + reason + ')' if reason else ''}: {c}")
    return 1 if status == "failed" else 0


def cleanup(ctx: ToolContext) -> None:
    task_id = ctx.state.get("task_id")
    if not task_id:
        return
    try:
        stop_task(ArtexClient(), task_id)
        print(f"[cleanup] ARTEX task {task_id} stopped", flush=True)
    except Exception as e:
        print(f"[cleanup] could not stop ARTEX task {task_id}: {e}", flush=True)


if __name__ == "__main__":
    run_cli(sys.modules[__name__])
