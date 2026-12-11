"""content.discovery - ffuf with a small bundled wordlist on web roots -> endpoint assets + verified exposures."""
from __future__ import annotations

import base64
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

from .. import bins
from ..config import env_int
from ..targets import policy_for
from ..validate import Exclusions, ValidationError, as_int, as_list, explicit_scope, target_url_or_host
from . import parsers
from .base import ToolContext, run_cli
from .common import checklist_name, emit_findings, host_type, make_finding, tempdir, write_list
from .findings_policy import FindingFilter, validate_common

SLUG = "content.discovery"
DESCRIPTION = "ffuf with a bundled wordlist (~2.7k paths) on web roots -> endpoint assets + verified exposures"
PARAMS = {"targets": "list of web roots (URLs or hosts, max 50)", "max_minutes": "time cap 1-60 (default 10)",
          "rate": "requests per second 1-200 (default 30)", "min_severity": "info|low|medium|high|critical (default low)",
          "categories": "finding categories", "exclude": "optional hosts", "scope": "optional explicit IPs/CIDRs"}
RESUMABLE = False
SCANNER = "ffuf"
WORDLIST = Path(__file__).parent / "data" / "content.txt"
MATCH_CODES = "200-299,301,302,307,308,401,403,405,500"
MAX_HITS_PER_ROOT = 300
VERIFY_BYTES = 65536

HTML = re.compile(rb"<(?:!doctype|html|head|body)\b", re.I)
ENV_LINE = re.compile(rb"^\s*[A-Z][A-Z0-9_]{1,60}\s*=", re.M)
SECRET_KEY = re.compile(rb"(?i)(pass(?:word|wd)?|secret|api[_-]?key|access[_-]?key|token|private[_-]?key|db_|database_url"
                        rb"|connectionstring|jdbc:|mongodb(?:\+srv)?://|redis://|smtp)")
PRIVATE_KEY = re.compile(rb"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")
LOG_LINE = re.compile(rb"(?m)^\[?\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}|^\S+ \S+ \S+ \[\d{2}/\w{3}/\d{4}")
CONFIG_EXT = re.compile(r"(?i)\.(?:ya?ml|json|ini|conf|cfg|xml|properties|toml|inc|php\.(?:bak|old|save|orig|txt|swp)|bak|old|"
                        r"save|orig|txt|config|env|py|js|php~|rb)$|(?:^|/)(?:\.npmrc|\.netrc|\.pypirc|\.s3cfg|\.boto|"
                        r"credentials|\.htpasswd|\.dockercfg|kubeconfig|terraform\.tfstate(?:\.backup)?|terraform\.tfvars)$")

# id -> (title, severity, summary, recommendation)
RULES = {
    "vcs-git": ("Exposed Git repository", "high", "The .git directory is served: the source code and history can be downloaded.",
                "Block access to .git (and other VCS directories) on the web server and remove them from the web root."),
    "vcs-svn": ("Exposed Subversion metadata", "high", "The .svn directory is served: source code can be reconstructed.",
                "Block access to .svn and remove it from the web root."),
    "vcs-hg": ("Exposed Mercurial repository", "high", "The .hg directory is served: source code can be downloaded.",
               "Block access to .hg and remove it from the web root."),
    "env-file": ("Exposed environment file", "high", "An environment file with configuration variables is publicly readable.",
                 "Remove the file from the web root, rotate every secret it contains."),
    "config-file": ("Exposed configuration file with secrets", "high",
                    "A configuration file containing credential-like settings is publicly readable.",
                    "Remove the file from the web root, rotate the secrets it contains."),
    "private-key": ("Exposed private key", "critical", "A private key is publicly readable.",
                    "Remove the file, revoke and replace the key."),
    "backup-file": ("Exposed backup or dump file", "high", "A backup, archive or database dump is publicly downloadable.",
                    "Remove backups from the web root and store them outside the document root."),
    "phpinfo": ("phpinfo() page exposed", "medium", "A phpinfo() page discloses PHP configuration, paths and environment.",
                "Remove the page."),
    "debug-endpoint": ("Debug functionality exposed", "medium", "A debug or profiling interface is reachable without authentication.",
                       "Disable debug mode and remove debug tools in production."),
    "management-endpoint": ("Management or monitoring endpoint exposed", "medium",
                            "A framework management/monitoring endpoint is reachable without authentication.",
                            "Restrict management endpoints to internal networks or require authentication."),
    "server-status": ("Server status page exposed", "low", "The web server status page discloses requests, clients and internals.",
                      "Restrict the status page to localhost or internal addresses."),
    "api-docs": ("API documentation exposed", "low", "API documentation or a machine-readable specification is public.",
                 "Publish API documentation only where intended; require authentication for internal APIs."),
    "graphql-ide": ("GraphQL IDE exposed", "low", "An interactive GraphQL IDE is reachable.", "Disable the IDE in production."),
    "directory-listing": ("Directory listing enabled", "low", "The web server lists directory contents.",
                          "Disable directory listing (autoindex / Options -Indexes)."),
    "ds-store": ("Exposed .DS_Store file", "low", "A macOS .DS_Store file discloses file and directory names.",
                 "Remove .DS_Store files from the web root."),
    "log-file": ("Exposed log file", "medium", "A log file is publicly readable and may contain internal data or personal data.",
                 "Move logs outside the web root."),
    "admin-panel": ("Administrative login exposed", "low", "An administrative login page is reachable from the internet.",
                    "Restrict administrative interfaces to trusted networks or a VPN, enforce MFA."),
}

ADMIN_PATH = re.compile(r"(?i)(?:^|/)(?:admin|administrator|wp-admin|wp-login\.php|backend|cpanel|manager|phpmyadmin|pma|"
                        r"adminer|webmin|plesk|panel|dashboard|console|login)\b")


def validate(params: dict) -> dict:
    roots = []
    for i, t in enumerate(as_list(params.get("targets"), "targets", 50)):
        v = target_url_or_host(t, f"targets[{i}]")
        if not re.match(r"^https?://", v):
            v = f"https://{v}"
        parts = urlsplit(v)
        roots.append(f"{parts.scheme}://{parts.netloc}{parts.path.rstrip('/')}")
    if not roots:
        raise ValidationError("targets: at least one URL or host required")
    excl = [str(x) for x in as_list(params.get("exclude"), "exclude", 1000)]
    Exclusions(excl)
    return {"targets": list(dict.fromkeys(roots)), "max_minutes": as_int(params.get("max_minutes"), "max_minutes", 1, 60, 10),
            "rate": as_int(params.get("rate"), "rate", 1, 200, 30), "exclude": excl,
            "scope": explicit_scope(params.get("scope")), **validate_common(params)}


def default_timeout(params: dict) -> int:
    try:
        return int(params.get("max_minutes") or 10) * 60 + 600
    except (TypeError, ValueError):
        return 1200


def classify_hit(path: str, status: int, body: bytes, ctype: str = "") -> str | None:
    """Rule id when the response content confirms an exposure."""
    p = path.lower().lstrip("/")
    if status != 200 or not body:
        return None
    head = body[:4096]
    is_html = bool(HTML.search(head))
    if p.endswith(".git/head") and re.match(rb"^(ref: refs/|[0-9a-f]{40}\s*$)", body):
        return "vcs-git"
    if p.endswith(".git/config") and b"[core]" in body:
        return "vcs-git"
    if ".svn/" in p and (body.startswith(b"SQLite format 3") or re.match(rb"^\d+\s*\n", body)):
        return "vcs-svn"
    if p.endswith(".hg/hgrc") and b"[" in head and not is_html:
        return "vcs-hg"
    if PRIVATE_KEY.search(head):
        return "private-key"
    if b"Bud1" in body[:16] and body[:4] == b"\x00\x00\x00\x01":
        return "ds-store"
    if body[:4] == b"PK\x03\x04" or body[:2] == b"\x1f\x8b" or body[:6] == b"7z\xbc\xaf\x27\x1c" or body[:4] == b"Rar!" \
            or body[257:262] == b"ustar" or body.startswith(b"SQLite format 3"):
        return "backup-file"
    if not is_html and re.search(rb"(?i)^-- (?:mysql|mariadb|postgresql) (?:dump|database dump)|CREATE TABLE|INSERT INTO", head):
        return "backup-file"
    if re.search(r"(?i)\.(?:bak|old|orig|save|swp|copy|back|tmp|1|dist)$|~$", p) and b"<?php" in head:
        return "backup-file"
    if b"phpinfo()" in body and b"PHP Version" in body:
        return "phpinfo"
    if re.search(rb"Apache Server Status for|Active connections: \d+|^pool:\s+\S+", head, re.M):
        return "server-status"
    if p.split("/")[-1].startswith((".env", "env")) and not is_html and len(ENV_LINE.findall(head)) >= 2:
        return "env-file"
    if not is_html and CONFIG_EXT.search(p) and SECRET_KEY.search(head) and not ctype.startswith("text/html"):
        if "json" in ctype and (b'"swagger"' in head or b'"openapi"' in head):
            return "api-docs"
        return "config-file"
    if re.search(r"(?:^|/)(?:actuator|jolokia|heapdump|debug/pprof|metrics/prometheus|druid)", p):
        if b'"propertySources"' in head or b'"_links"' in head or b"JAVA PROFILE" in head[:32] or \
                b"Types of profiles available" in head or b'"value":' in head or b"# HELP " in head:
            return "management-endpoint"
    if re.search(rb"(?i)Laravel Telescope|<title>Symfony Profiler|phpdebugbar|Clockwork|Error Log for|Application Trace|"
                 rb"\"can_execute_commands\"|Django Debug Toolbar|Whoops! There was an error", head):
        return "debug-endpoint"
    if re.search(rb'(?i)"swagger"\s*:\s*"|"openapi"\s*:\s*"|swagger-ui|<redoc|rapi-doc|api-reference', head):
        return "api-docs"
    if re.search(rb"(?i)graphiql|graphql playground|graphql-voyager|altair graphql", head):
        return "graphql-ide"
    if re.search(rb"(?i)<title>\s*(?:Index of /|Directory listing for)", head):
        return "directory-listing"
    if p.endswith((".log", "_log")) and not is_html and len(LOG_LINE.findall(head)) >= 2:
        return "log-file"
    if ADMIN_PATH.search(p) and is_html and re.search(rb'(?i)<input[^>]+type=["\']?password', body):
        return "admin-panel"
    return None


def fetch(url: str, timeout: float = 10.0) -> tuple[int, bytes, str]:
    import requests
    import urllib3

    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    with requests.get(url, timeout=(5, timeout), verify=False, allow_redirects=False, stream=True,
                      headers={"User-Agent": "Mozilla/5.0 (compatible; Morpheus)"}) as r:
        body = b""
        for chunk in r.iter_content(8192):
            body += chunk
            if len(body) >= VERIFY_BYTES:
                break
        return r.status_code, body[:VERIFY_BYTES], r.headers.get("Content-Type", "")


def parse_ffuf(item: dict) -> dict | None:
    url = item.get("url")
    if not url:
        return None
    inp = item.get("input") or {}
    try:
        root = base64.b64decode(inp.get("ROOT", "")).decode("utf-8", "replace")
        word = base64.b64decode(inp.get("FUZZ", "")).decode("utf-8", "replace")
    except (ValueError, TypeError):
        root, word = "", ""
    return {"url": url, "root": root, "path": word, "status": int(item.get("status") or 0),
            "length": item.get("length"), "words": item.get("words"), "content_type": item.get("content-type") or "",
            "redirect": item.get("redirectlocation") or None}


def run(ctx: ToolContext) -> int:
    p = ctx.params
    excl = Exclusions(p["exclude"])
    roots = [r for r in p["targets"] if not excl.url(r)]
    roots = policy_for(roots, p.get("scope")).filter_hosts(roots, ctx.log)
    if not roots:
        ctx.log("[scope] no target left")
        return 2
    words = [w for w in WORDLIST.read_text().splitlines() if w.strip()]
    budget = p["max_minutes"] * 60
    ctx.log(f"content.discovery: {len(roots)} root(s) x {len(words)} paths, {p['rate']} req/s, max {p['max_minutes']} min")
    ctx.progress("ffuf", 0, f"{len(roots)} roots")
    hits: dict[str, list[dict]] = {r: [] for r in roots}
    flooded: set[str] = set()

    def on_item(item: dict):
        h = parse_ffuf(item)
        if not h:
            return
        root = h["root"] if h["root"] in hits else next((r for r in roots if h["url"].startswith(r + "/")), None)
        if not root or root in flooded:
            return
        hits[root].append(h)
        if len(hits[root]) > MAX_HITS_PER_ROOT:
            flooded.add(root)
            ctx.log(f"[warn] {root}: more than {MAX_HITS_PER_ROOT} hits - the site answers everything; results dropped")
        elif len(hits[root]) % 25 == 0:
            ctx.progress("ffuf", None, f"{sum(len(v) for v in hits.values())} hits")

    with tempdir() as wd:
        rl = write_list(wd, "roots.txt", roots)
        wl = write_list(wd, "words.txt", words)
        argv = [bins.require("ffuf"), "-w", f"{rl}:ROOT", "-w", f"{wl}:FUZZ", "-u", "ROOT/FUZZ", "-ac", "-ach", "-json",
                "-s", "-noninteractive", "-rate", str(p["rate"]), "-t", str(env_int("MORPHEUS_FFUF_THREADS", 10)),
                "-maxtime", str(budget), "-timeout", "10", "-mc", MATCH_CODES, "-H",
                "User-Agent: Mozilla/5.0 (compatible; Morpheus)"]
        rc = ctx.run_jsonl(argv, timeout=budget + 120, on_item=on_item, label="ffuf")
    ctx.progress("verify", 80, "verifying hits")
    findings = []
    verified = 0
    for root, lst in hits.items():
        if root in flooded:
            continue
        rhost = urlsplit(root).hostname or ""
        ht = host_type(rhost)
        root_url = root
        ctx.asset("url", root_url, status="verified", source=SCANNER)
        ctx.asset(ht, rhost, status="verified", source=SCANNER)
        ctx.edge((ht, rhost), ("url", root_url), "serves")
        for h in lst:
            ctx.asset("endpoint", h["url"], status="verified", source=SCANNER,
                      metadata={"status_code": h["status"], "length": h["length"], "content_type": h["content_type"][:100],
                                "location": h["redirect"]})
            ctx.edge(("endpoint", h["url"]), ("url", root_url), "found_on")
            if h["status"] != 200:
                continue
            try:
                status, body, ctype = fetch(h["url"])
            except Exception as e:
                ctx.log(f"  verify {h['url']}: {type(e).__name__}")
                continue
            rid = classify_hit(h["path"], status, body, ctype)
            if not rid:
                continue
            verified += 1
            title, sev, summary, rec = RULES[rid]
            snippet = parsers.redact_http(body[:600].decode("utf-8", "replace")) if rid not in ("backup-file", "ds-store") \
                else f"{len(body)}+ bytes, starts with {body[:16]!r}"
            findings.append(make_finding(SCANNER, rid, h["url"], f"{title}: /{h['path']}", sev, summary=summary,
                                         rows=[("URL", h["url"]), ("Status", status), ("Content-Type", ctype)],
                                         recommendation=rec, evidence=snippet, refs=parsers.url_refs(h["url"])))
    flt = FindingFilter(p["min_severity"], p["categories"])
    emit_findings(ctx, checklist_name("content", [urlsplit(r).hostname or r for r in roots]), findings, flt)
    c = flt.counts()
    n = sum(len(v) for r, v in hits.items() if r not in flooded)
    ctx.progress("verify", 100, f"{n} paths, {c['imported']} findings", {**ctx.counts, **c})
    ctx.log(f"done: {n} path(s) found, {verified} verified exposure(s), {c['imported']} imported")
    return 0 if rc in (0, -9) or n else rc


if __name__ == "__main__":
    run_cli(sys.modules[__name__])
