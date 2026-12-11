"""Exposed files, directory listings, robots and sitemap, security.txt and client-side code."""
from __future__ import annotations

import re
from datetime import datetime, timezone
from urllib.parse import urljoin, urlsplit

from ... import parsers
from ...content_discovery import classify_hit
from ..client import BODY_CAP, Resp
from ..crawl import same_origin
from ..scan import CHECKS, Scan, check
from .components import js_libraries

SCRIPT_CAP = 3145728
SECRET_FORMATS = {
    "private key": re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"),
    "AWS access key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "Slack token": re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}"),
    "GitHub token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36}\b"),
    "Stripe secret key": re.compile(r"\bsk_live_[0-9A-Za-z]{24,}"),
    "SendGrid key": re.compile(r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b"),
}
SENSITIVE_PATH = re.compile(r"(?i)(?:^|/)(?:admin\w*|administrator|backups?|bak|private|internal|secrets?|config\w*|\.git|\.svn|\.env|"
                            r"tests?|testing|dev|develop|staging|stage|debug|sql|dumps?|old|tmp|temp|logs?|phpmyadmin|cpanel|"
                            r"console|manager)(?:/|$|\.|\?)")

# path -> check; content verified with content_discovery.classify_hit
PROBES: dict[str, list[str]] = {
    "vcs_exposure": [".git/HEAD", ".git/config", ".svn/entries", ".svn/wc.db", ".hg/hgrc"],
    "config_exposure": [".env", ".env.local", ".env.production", ".env.prod", ".env.dev", ".env.development", ".env.backup",
                        ".env.bak", ".npmrc"],
    "backup_files": ["backup.zip", "backup.tar.gz", "backup.sql", "dump.sql", "db.sql", "database.sql", "site.zip", "www.zip",
                     "{host}.zip", "{host}.tar.gz", "index.php.bak", "index.php~", "wp-config.php.bak", "config.php.bak"],
    "debug_functionality": ["phpinfo.php", "info.php", "php_info.php", "_profiler/phpinfo", "telescope"],
    "management_endpoints": ["server-status", "nginx_status", "actuator", "actuator/env", "jolokia", "metrics"],
    "extraneous_files": [".DS_Store"],
    "log_exposure": ["error.log", "error_log", "debug.log", "access.log", "logs/error.log", "storage/logs/laravel.log",
                     "wp-content/debug.log"],
}
RULE_CHECK = {"vcs-git": "vcs_exposure", "vcs-svn": "vcs_exposure", "vcs-hg": "vcs_exposure", "env-file": "config_exposure",
              "config-file": "config_exposure", "private-key": "config_exposure", "backup-file": "backup_files",
              "phpinfo": "debug_functionality", "debug-endpoint": "debug_functionality",
              "management-endpoint": "management_endpoints", "server-status": "management_endpoints",
              "ds-store": "extraneous_files", "log-file": "log_exposure", "directory-listing": "directory_listing"}
LISTING = re.compile(rb"(?i)<title>\s*(?:index of /|directory listing for|listing directory /|directory: /)")
# Same-origin script modules a loader (RequireJS, webpack) names by path inside another script; fetched so the
# libraries they pull in (whose own filename carries no version) reach the Retire.js content fingerprinter.
REF_JS = re.compile(r"""['"]((?:\.{0,2}/)?[\w./-]*?(?:vendor|vendors|libs?|dist|bundles?|assets|node_modules|"""
                    r"""third[-_]?party|modules|scripts)/[\w./-]+?)(?:\.js)?['"]""", re.I)
COMMON_DIRS = ["images/", "img/", "css/", "js/", "static/", "assets/", "uploads/", "files/", "media/", "backup/", "icons/",
               "ftp/", "pub/", "download/", "downloads/", "docs/", "data/", "logs/", "tmp/"]


def security_txt_problems(text: str, now: datetime | None = None) -> list[str]:
    now = now or datetime.now(timezone.utc)
    out = []
    if not re.search(r"(?im)^contact:\s*\S+", text):
        out.append("no Contact field")
    m = re.search(r"(?im)^expires:\s*(\S+)", text)
    if not m:
        out.append("no Expires field")
    else:
        try:
            exp = datetime.fromisoformat(m.group(1).replace("Z", "+00:00"))
            if exp.tzinfo is None:
                exp = exp.replace(tzinfo=timezone.utc)
            if exp < now:
                out.append(f"expired on {m.group(1)}")
        except ValueError:
            out.append(f"invalid Expires {m.group(1)!r}")
    return out


def robots_paths(text: str) -> list[str]:
    return [m.group(1).strip() for m in re.finditer(r"(?im)^\s*(?:dis)?allow\s*:\s*(\S+)", text)]


def mask(s: str) -> str:
    return s[:6] + "..." + s[-4:] if len(s) > 14 else s[:3] + "..."


@check("vcs_exposure", "config_exposure", "backup_files", "debug_functionality", "management_endpoints", "extraneous_files",
       "log_exposure")
def files(s: Scan) -> None:
    o = s.origin
    hits: dict[str, list[tuple[str, Resp]]] = {}
    done: dict[str, bool] = {}
    for chk, paths in PROBES.items():
        complete = True
        for path in paths:
            path = path.replace("{host}", s.host)
            r = s.c.get(f"{o}/{path}", cap=65536)
            if r.status == 0:
                complete = False
                continue
            rule = classify_hit(path, r.status, r.body, r.ctype)
            if not rule and r.status == 200 and path.endswith("metrics") and b"# HELP " in r.body and b"# TYPE " in r.body:
                rule = "management-endpoint"
            if rule in RULE_CHECK:
                hits.setdefault(RULE_CHECK[rule], []).append((path, r))
        done[chk] = complete
    for chk in PROBES:
        if hits.get(chk):
            path, r = hits[chk][0]
            binary = chk in ("backup_files", "extraneous_files")
            ev = r.evidence(0) + (f"\n\n{len(r.body)}+ bytes, starts with {r.body[:16]!r}" if binary else
                                  "\n\n" + parsers.redact_http(r.text[:600]))
            s.put(chk, "fail", r.url, f"{CHECKS[chk]['title']}: {', '.join('/' + p for p, _ in hits[chk][:5])}.",
                  [("URLs", [x.url for _, x in hits[chk]][:10]), ("Status", r.status), ("Content-Type", r.ctype)], ev)
        elif done[chk]:
            s.put(chk, "pass", o, f"None of {len(PROBES[chk])} common paths serves this content.",
                  [("Paths", ["/" + p.replace("{host}", s.host) for p in PROBES[chk]])])
        else:
            s.put(chk, "na", o, "not every path answered")
    for chk, lst in hits.items():
        if chk not in PROBES:
            s.extra_hits += lst


@check("directory_listing")
def directories(s: Scan) -> None:
    o = s.origin
    dirs: list[str] = []
    for r, pg in s.html_pages():
        for _, src in pg.resources:
            u = urljoin(r.url, src)
            if same_origin(u, o):
                path = urlsplit(u).path
                d = path.rsplit("/", 1)[0].lstrip("/")
                if d and d + "/" not in dirs:
                    dirs.append(d + "/")
    dirs = dirs[:8] + [d for d in COMMON_DIRS if d not in dirs]
    dirs = dirs[:25]
    listed, answered = list(s.extra_hits), 0
    for d in dirs:
        r = s.c.get(f"{o}/{d}", cap=65536)
        if r.status:
            answered += 1
        if classify_hit(d, r.status, r.body, r.ctype) == "directory-listing" or (r.status == 200 and LISTING.search(r.body[:4096])):
            listed.append((d, r))
    if listed:
        d, r = listed[0]
        s.put("directory_listing", "fail", r.url, f"Directory listing is enabled: {', '.join('/' + x for x, _ in listed[:5])}.",
              [("URLs", [x.url for _, x in listed][:10])], r.evidence(500))
    elif answered:
        s.put("directory_listing", "pass", o, f"{answered} directories checked; none lists its contents.",
              [("Directories", ["/" + d for d in dirs])])
    else:
        s.put("directory_listing", "na", o, "no directory answered")


@check("robots_sitemap")
def robots(s: Scan) -> None:
    o = s.origin
    r = s.c.get(f"{o}/robots.txt", cap=65536)
    hits, src, ev = [], [], ""
    sm = None
    if r.status == 200 and not r.is_html:
        src.append(r.url)
        hits += [p for p in robots_paths(r.text) if SENSITIVE_PATH.search(p) and "wp-admin" not in p]
        ev = r.evidence(800)
        sm = re.search(r"(?im)^\s*sitemap:\s*(\S+)", r.text)
    sm_url = urljoin(o + "/", sm.group(1)) if sm else f"{o}/sitemap.xml"
    if not s.c.in_scope(sm_url):
        sm_url = f"{o}/sitemap.xml"
    sitemap = s.c.get(sm_url, cap=BODY_CAP)
    head = sitemap.text[:2000] if sitemap.status == 200 else ""
    if "<urlset" in head or "<sitemapindex" in head:
        src.append(sitemap.url)
        locs = re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", sitemap.text)
        hits += [u for u in locs if SENSITIVE_PATH.search(urlsplit(u).path)][:10]
    if r.status == 0 and sitemap.status == 0:
        s.put("robots_sitemap", "na", o, "robots.txt and sitemap did not answer")
    elif hits:
        s.put("robots_sitemap", "fail", src[0], "robots.txt or the sitemap names sensitive-looking locations.",
              [("Files", src), ("Paths", sorted(set(hits))[:20])], ev)
    else:
        s.put("robots_sitemap", "pass", src[0] if src else o, "robots.txt and sitemap list no sensitive-looking paths"
              + ("." if src else " (neither is published)."), [("Files", src or ["(none)"])], ev)


@check("security_txt")
def security_txt(s: Scan) -> None:
    host = urlsplit(s.origin).netloc
    url = f"https://{host}/.well-known/security.txt"
    r = s.c.get(url, follow=True, cap=65536)
    if r.status == 0:
        s.put("security_txt", "na", url, f"no answer ({r.error})")
        return
    if r.status != 200 or r.is_html:
        s.put("security_txt", "fail", url, "No security.txt is published.", [("URL", url), ("Status", r.status)],
              r.evidence(0))
        return
    probs = security_txt_problems(r.text)
    rows = [("URL", r.url)]
    if probs:
        s.put("security_txt", "fail", r.url, "security.txt is invalid: " + "; ".join(probs) + ".", rows, r.evidence(600))
    else:
        s.put("security_txt", "pass", r.url, "security.txt has Contact and a valid Expires.", rows, r.evidence(600))


@check("source_maps", "client_side_secrets")
def scripts(s: Scan) -> None:
    o = s.origin
    srcs: list[str] = []
    for r, pg in s.html_pages():
        for src, _ in pg.scripts:
            u = urljoin(r.url, src)
            if same_origin(u, o) and u not in srcs and s.c.in_scope(u):
                srcs.append(u)
    bodies = [(r.url, r.text) for r, _ in s.html_pages()]
    maps, checked = [], 0
    # Fetch vendored/library scripts first so Retire.js can hash libraries whose filename carries no version.
    vendor = re.compile(r"(?i)(?:/|^)(?:vendor|vendors|libs?|assets|dist|bundles?|node_modules|third[-_]?party|js/lib)/|"
                        r"(?:jquery|bootstrap|angular|handlebars|lodash|moment|underscore|dompurify|react|vue|ember)")
    srcs.sort(key=lambda u: 0 if (vendor.search(u) or js_libraries(u)) else 1)
    for u in srcs[:24]:
        js = s.c.get(u, cap=SCRIPT_CAP)
        if js.status != 200:
            continue
        checked += 1
        text = js.text
        bodies.append((u, text))
        s.script_texts.append((u, text))
        if checked > 5:
            continue
        m = re.search(r"[#@]\s*sourceMappingURL=(\S+)\s*(?:\*/)?\s*$", text[-4096:])
        ref = js.h("sourcemap") or js.h("x-sourcemap") or (m.group(1) if m else "")
        if ref.startswith("data:"):
            continue
        mu = urljoin(u, ref) if ref else u.split("?")[0] + ".map"
        if not s.c.in_scope(mu):
            continue
        mr = s.c.get(mu, cap=4096)
        if mr.status == 200 and mr.body.lstrip()[:1] == b"{" and (b'"mappings"' in mr.body or b'"sources"' in mr.body):
            maps.append(mr)
    fetched = {u for u, _ in s.script_texts}
    refs: list[str] = []
    for u, text in list(s.script_texts):
        for m in REF_JS.finditer(text):
            p = m.group(1)
            ru = urljoin(u, p if p.endswith(".js") else p + ".js")
            if same_origin(ru, o) and s.c.in_scope(ru) and ru not in fetched and ru not in refs:
                refs.append(ru)
    for u in refs[:16]:
        js = s.c.get(u, cap=SCRIPT_CAP)
        if js.status == 200:
            s.script_texts.append((u, js.text))
            bodies.append((u, js.text))
    if maps:
        s.put("source_maps", "fail", maps[0].url, "JavaScript source maps are publicly served.",
              [("URLs", [m.url for m in maps])], maps[0].evidence(200))
    elif checked:
        s.put("source_maps", "pass", o, f"{checked} scripts checked; no source map is served.", [("Scripts", srcs[:5])])
    else:
        s.put("source_maps", "na", o, "no same-origin script")
    found = []
    for u, text in bodies:
        for name, rx in SECRET_FORMATS.items():
            m = rx.search(text)
            if m:
                found.append((u, name, mask(m.group(0))))
    if found:
        s.put("client_side_secrets", "fail", found[0][0], "Client-side code contains secret-like values.",
              [("Matches", [f"{n} {v} in {u}" for u, n, v in found][:10])])
    else:
        s.put("client_side_secrets", "pass", o, "No known secret formats in the inspected HTML and scripts.",
              [("Inspected", [u for u, _ in bodies][:10])])
