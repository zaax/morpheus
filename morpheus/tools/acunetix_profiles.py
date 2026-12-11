"""Custom Acunetix scanning profiles per (min_severity, categories)."""
from __future__ import annotations

import hashlib
import json
import os
import re
import time
from pathlib import Path
from typing import Any, Callable

from .findings_policy import ACUNETIX_PROFILES, CATEGORIES, SEV_RANK, norm_severity

PROFILE_PREFIX = "morpheus:"
BUILTIN_MEDIUM = "11111111-1111-1111-1111-111111111119"   # Critical / High / Medium Risk
CHECKS_CACHE_SECONDS = 24 * 3600
MAX_CHECKS = 800   # Acunetix API: body.checks maxItems

# Discovery helpers that feed the other checks - always enabled in a custom profile.
SUPPORT_RX = re.compile(
    r"fingerprint|via signatures|abstract syntax tree|hashbang|restful web service discovery|opensearch|hateoas"
    r"|wsdl|common api endpoints|well-known|acumonitor|missing parameters|analyze http request parameter"
    r"|reverse proxy detection|waf detection|search for paths in headers|graphql audit|hidden (?:get )?parameters"
    r"|swagger files|405 method|invalid page text|http redirections|dynamic rendering|content negotiation file"
    r"|wadl files|technologydetector|technologysignatures", re.I)
# Never part of a category profile (only enabled by "all categories" = built-in profiles).
NEVER_RX = re.compile(r"^wvs/(?:llm|custom-scripts|MalwareScanner)\b|malicious links", re.I)
# Product audits without a clearer category look for known vulnerabilities.
PRODUCT_AUDIT_RX = re.compile(r"audit|detection|security issues|fuzzing|exploit|seam framework|supply chain"
                              r"|loader wizard|web interface|balancer-manager|webpagetest|manifest file", re.I)

# Category rules, matched against "<key path> <title>". A check may belong to several categories.
CHECK_RULES: dict[str, re.Pattern] = {
    "xss": re.compile(r"xss|cross[- ]site scripting|cross[- ]frame scripting|same-site scripting|dom_xss"
                      r"|user control\w* tag|client side template injection", re.I),
    "injection": re.compile(
        r"sql|injection|inj\b|nosqli|code execution|command execution|\brce\b|_rce|remote command|deserializ"
        r"|\bxxe\b|xml external|ssti|template ?parser|ognl|spel|\bel injection|log4j|log4shell|shellshock|bash_rce"
        r"|preg_replace|crlf|response splitting|ldap|xpath|pickle|reflection|prototype pollution|\besi\b"
        r"|cmd hijack|parameter pollution|smtp|file upload|arbitrary file creation|httpoxy|jndi|padding oracle"
        r"|user controlled php|superglobals overwrite|url rewrite", re.I),
    "auth": re.compile(r"authenticat|auth bypass|password|credential|session|\bjwt\b|login|saml|brute ?force"
                       r"|weak secret|secret key|secret token|registration|oauth", re.I),
    "access_control": re.compile(
        r"access control|authori[sz]|unauthori[sz]ed|unauthenticated|privilege|bypass|publicly (?:accessible|exposed"
        r"|writable)|accessible (?:without|anonymously)|anonymously|unprotected|unrestricted access|permissions"
        r"|mass[- ]assignment|verb tampering|idor|x-forwarded-for|without authentication|missing authentication", re.I),
    "misconfig": re.compile(
        r"misconfig|header|cors|content security policy|\bcsp\b|hsts|cookie|debug|development mode|dev tool"
        r"|directory listing|track and trace|trace method|connect method|method put|webdav|crossdomain"
        r"|silverlight|iframe|referrer policy|permissions-policy|x-content-type|subresource integrity|\bsri\b"
        r"|cache poisoning|cache deception|host header|welcome page|mixed content|running as a proxy|smuggling"
        r"|virtual ?host|status page|console|default token|enabled\b|examples|test cgi|insecure", re.I),
    "exposure": re.compile(
        r"expos|backup|repository|\.idea|dotenv|phpinfo|sensitive (?:files|directories|data|info|page)"
        r"|config(?:uration)? file|database|core dump|log file|logs\b|logview|source map|source code|readme"
        r"|deadjoe|ws_ftp|htaccess|web\.xml|databases\.yml|development files|publicly accessible|actuator|opcache"
        r"|dreamweaver|web statistics|webadmin|web-shell|sftp|s3 bucket|azure blob|firebase|global\.asa"
        r"|status servlet|snoop servlet|monitoring|prometheus|metadata", re.I),
    "takeover": re.compile(r"takeover|broken link hijacking|s3 bucket|azure blob|dangling", re.I),
    "cve": re.compile(r"cve-\d{4}|known (?:web server )?vulnerab|vulnerable package|library audit|end of life"
                      r"|older versions|\bs2-\d{3}|ms15-|bleed|/scripts/webapps/|0day|backdoor", re.I),
    "default_login": re.compile(r"default (?:administrative )?credential|default token|weak (?:http basic "
                                r"authentication )?password|weak credentials|weak/predictable user credentials"
                                r"|hardcoded credential|backdoor account|password audit|weak_password", re.I),
    "ssrf": re.compile(r"ssrf|server[- ]side request forgery|request forgery|misrouting|reverse proxy bypass"
                       r"|cloud metadata|unintended proxy|running as a proxy|open redirect|url redirection", re.I),
    "file_inclusion": re.compile(
        r"file inclusion|\blfi\b|\brfi\b|local file|remote file|traversal|file read|file download|file disclosure"
        r"|arbitrary file|file tampering|path confusion|path normalization|\blfd\b|file content disclosure"
        r"|alias", re.I),
    "tls": re.compile(r"\btls\b|\bssl\b|https|certificate|cipher|renegotiation|key length|hsts|mixed content"
                      r"|insecure transition|secured connection|over http\b|plain text|no_https", re.I),
    "info_disclosure": re.compile(
        r"disclosure|information|info leak|leak|error message|error page|error handler|stack|debug|path disclosure"
        r"|internal ip|version|enumeration|user list|sql statement in comment|phpinfo|sensitive|trace\b|diagnostic"
        r"|source map|readme", re.I),
}
# Checks that can only report low/info issues; disabled when min_severity >= medium (approximation).
LOW_ONLY_RX = re.compile(
    r"not implemented|cookie without|without httponly|without secure|cookie scoped|misconfigured cookies"
    r"|content-type not specified|referrer policy|permissions-policy|x-content-type|subresource integrity"
    r"|readme|welcome page|cacheable sensitive|insecure transition|mixed content|html form in redirect"
    r"|password sent via get|session token in url|sql statement in comment|internal ip|track and trace"
    r"|options method|web statistics|dreamweaver|deadjoe|registration page|open silverlight|crossdomain"
    r"|best supported tls version|hsts|ssl secure renegotiation|iframe|multiple web servers|path disclosure"
    r"|error page path|user enumeration|ajax hashbang", re.I)


class ProfileError(Exception):
    pass


def flatten(tree: dict) -> list[dict]:
    """[{path:'wvs/Scripts/PerFile/X.script', title, parents:[...group paths]}] for every leaf check."""
    out: list[dict] = []

    def walk(nodes, path: str, parents: list[str]):
        for n in nodes or []:
            if not isinstance(n, dict) or not n.get("key"):
                continue
            p = f"{path}/{n['key']}"
            kids = n.get("checks") or []
            if kids:
                walk(kids, p, parents + [p])
            else:
                out.append({"path": p, "title": str(n.get("title") or ""), "parents": parents})

    walk(tree.get("checks"), "wvs", [])
    return out


def classify_check(path: str, title: str) -> set[str]:
    blob = f"{path} {title}"
    if NEVER_RX.search(blob):
        return set()
    cats = {c for c, rx in CHECK_RULES.items() if rx.search(blob)}
    if not cats and not is_support(path, title):
        cats = {"cve"} if PRODUCT_AUDIT_RX.search(blob) else {"misconfig"}
    return cats


def is_support(path: str, title: str) -> bool:
    return bool(SUPPORT_RX.search(f"{path} {title}"))


def enabled_checks(leaves: list[dict], categories: list[str], min_severity: str) -> set[str]:
    cats = set(categories)
    strict = SEV_RANK[norm_severity(min_severity)] >= SEV_RANK["medium"]
    on = set()
    for leaf in leaves:
        path, title = leaf["path"], leaf["title"]
        if is_support(path, title) and not NEVER_RX.search(path):
            on.add(path)
            continue
        if not cats or classify_check(path, title) & cats:
            if strict and LOW_ONLY_RX.search(title):
                continue
            on.add(path)
    return on


def exclusions(leaves: list[dict], enabled: set[str]) -> list[str]:
    groups: dict[str, list[str]] = {}
    for leaf in leaves:
        for g in leaf["parents"]:
            groups.setdefault(g, []).append(leaf["path"])
    off_groups = {g for g, members in groups.items() if not any(m in enabled for m in members)}
    out: list[str] = []
    for g in sorted(off_groups):
        if not any(g.startswith(o + "/") for o in off_groups):  # top-most disabled group only
            out.append(g)
    for leaf in leaves:
        if leaf["path"] not in enabled and not any(g in off_groups for g in leaf["parents"]):
            out.append(leaf["path"])
    return sorted(out)


def fit_exclusions(leaves: list[dict], enabled: set[str], max_items: int = MAX_CHECKS) -> tuple[list[str], set[str]]:
    """Acunetix accepts at most 800 entries in ``checks``."""
    excl = exclusions(leaves, enabled)
    if len(excl) <= max_items:
        return excl, set(enabled)
    core = {p for p in enabled if not any(lf["path"] == p and is_support(p, lf["title"]) for lf in leaves)}
    if core:
        e2 = exclusions(leaves, core)
        if len(e2) < len(excl):
            enabled, excl = core, e2
    if len(excl) <= max_items:
        return excl, set(enabled)
    titles = {lf["path"]: lf["title"] for lf in leaves}
    singles = [x for x in excl if x in titles]
    singles.sort(key=lambda x: ("cve" not in classify_check(x, titles[x]), x))
    reenable = set(singles[:len(excl) - max_items])
    return [x for x in excl if x not in reenable], set(enabled) | reenable


def category_coverage(leaves: list[dict]) -> dict[str, int]:
    cov = {c: 0 for c in CATEGORIES}
    for leaf in leaves:
        for c in classify_check(leaf["path"], leaf["title"]):
            cov[c] += 1
    return cov


def profile_name(min_severity: str, categories: list[str]) -> str:
    key = ",".join(sorted(set(categories))) or "all"
    return f"{PROFILE_PREFIX}{norm_severity(min_severity)}:{hashlib.sha256(key.encode()).hexdigest()[:10]}"


def builtin_for(min_severity: str, categories: list[str]) -> tuple[str, str] | None:
    """(profile_id, label) when a built-in profile expresses the request exactly enough, else None."""
    if categories:
        return None
    r = SEV_RANK[norm_severity(min_severity)]
    if r >= SEV_RANK["high"]:
        return ACUNETIX_PROFILES["high_risk"], "built-in Critical / High Risk"
    if r >= SEV_RANK["medium"]:
        return BUILTIN_MEDIUM, "built-in Critical / High / Medium Risk"
    return ACUNETIX_PROFILES["full"], "built-in Full Scan"


def fallback_builtin(min_severity: str, categories: list[str]) -> tuple[str, str]:
    cats = set(categories)
    if cats == {"xss"}:
        return ACUNETIX_PROFILES["xss"], "built-in Cross-site Scripting (fallback)"
    if cats == {"injection"}:
        return ACUNETIX_PROFILES["sqli"], "built-in SQL Injection (fallback)"
    if cats == {"default_login"}:
        return ACUNETIX_PROFILES["weak_passwords"], "built-in Weak Passwords (fallback)"
    pid, label = builtin_for(min_severity, [])  # type: ignore[misc]
    return pid, label + " (fallback)"


def _same(a: list[str], b: list[str]) -> bool:
    return sorted(x for x in a if x != "ovas/") == sorted(x for x in b if x != "ovas/")


class ProfileResolver:
    """Finds or creates the custom profile."""

    def __init__(self, acx: Any, state_dir: str | os.PathLike | None = None, log: Callable[[str], None] = print):
        self.acx = acx
        self.log = log
        sd = state_dir or os.environ.get("MORPHEUS_STATE_DIR")
        self.cache_dir = Path(sd) / "acunetix" if sd else None

    def _read(self, name: str) -> Any:
        if not self.cache_dir:
            return None
        try:
            return json.loads((self.cache_dir / name).read_text())
        except (OSError, ValueError):
            return None

    def _write(self, name: str, data: Any) -> None:
        if not self.cache_dir:
            return
        try:
            self.cache_dir.mkdir(parents=True, exist_ok=True)
            tmp = self.cache_dir / (name + ".tmp")
            tmp.write_text(json.dumps(data))
            os.replace(tmp, self.cache_dir / name)
        except OSError:
            pass

    def checks_tree(self) -> dict:
        cached = self._read("checks.json")
        if isinstance(cached, dict) and time.time() - float(cached.get("_fetched", 0)) < CHECKS_CACHE_SECONDS:
            return cached
        try:
            tree = self.acx.checks_json()
        except Exception as e:
            if isinstance(cached, dict):
                self.log(f"[warn] checks.json unavailable ({e}); using cached copy")
                return cached
            raise ProfileError(f"checks.json unavailable: {e}") from None
        if not isinstance(tree, dict) or not tree.get("checks"):
            raise ProfileError("checks.json has no checks")
        tree["_fetched"] = time.time()
        self._write("checks.json", tree)
        return tree

    def resolve(self, min_severity: str, categories: list[str], explicit: str | None = None) -> dict:
        """Returns {"profile_id","label","name"?, "enabled"?, "excluded"?}."""
        if explicit:
            return {"profile_id": ACUNETIX_PROFILES.get(explicit, ACUNETIX_PROFILES["full"]),
                    "label": f"built-in {explicit} (explicit profile param)"}
        b = builtin_for(min_severity, categories)
        if b:
            return {"profile_id": b[0], "label": b[1]}
        try:
            return self._custom(min_severity, categories)
        except Exception as e:
            pid, label = fallback_builtin(min_severity, categories)
            self.log(f"[warn] custom scanning profile failed ({type(e).__name__}: {e}); using {label}")
            return {"profile_id": pid, "label": label}

    def _custom(self, min_severity: str, categories: list[str]) -> dict:
        leaves = flatten(self.checks_tree())
        on = enabled_checks(leaves, categories, min_severity)
        if not on:
            raise ProfileError("no checks match these categories")
        excl, on = fit_exclusions(leaves, on)
        name = profile_name(min_severity, categories)
        info = {"name": name, "enabled": len(on), "excluded": len(leaves) - len(on), "total": len(leaves)}
        cache = self._read("profiles.json") or {}
        pid = (cache.get(name) or {}).get("id")
        prof = None
        if pid:
            try:
                prof = self.acx.req("GET", f"scanning_profiles/{pid}")
                if prof.get("name") != name:
                    prof = None
            except Exception:
                prof = None
        if prof is None:
            for p in (self.acx.req("GET", "scanning_profiles").get("scanning_profiles") or []):
                if p.get("name") == name and p.get("custom"):
                    prof = p
                    break
        if prof is not None:
            pid = prof["profile_id"]
            if not _same(prof.get("checks") or [], excl):
                self.acx.req("PATCH", f"scanning_profiles/{pid}", {"name": name, "custom": True, "checks": excl})
                action = "updated"
            else:
                action = "reused"
        else:
            res = self.acx.req("POST", "scanning_profiles", {"name": name, "custom": True, "checks": excl})
            pid = res.get("profile_id")
            if not pid:
                raise ProfileError("profile creation returned no profile_id")
            action = "created"
        cache[name] = {"id": pid, "categories": sorted(categories), "min_severity": min_severity,
                       "updated": time.time()}
        self._write("profiles.json", cache)
        return {"profile_id": pid, "label": f"custom {name} ({action}; {info['enabled']}/{info['total']} checks)",
                **info, "action": action}
