"""Severity threshold and scan categories."""
from __future__ import annotations

import re
from typing import Any, Iterable

from ..validate import as_list, choice

SEVERITY_ORDER = ("info", "low", "medium", "high", "critical")
SEV_RANK = {s: i for i, s in enumerate(SEVERITY_ORDER)}
DEFAULT_MIN_SEVERITY = "low"

CATEGORIES = ("injection", "xss", "auth", "access_control", "misconfig", "exposure", "takeover", "cve",
              "default_login", "ssrf", "file_inclusion", "tls", "info_disclosure")

# every tag verified against ~/nuclei-templates/TEMPLATES-STATS.json (tests/test_findings_policy.py)
NUCLEI_TAGS: dict[str, list[str]] = {
    "injection": ["sqli", "rce", "ssti", "xxe", "lfi", "injection", "cmdi", "command-injection", "code-injection", "crlf",
                  "nosqli", "ldap", "deserialization", "ognl"],
    "xss": ["xss"],
    "auth": ["auth-bypass", "login", "jwt", "oauth"],
    "access_control": ["idor", "unauth", "auth-bypass"],
    "misconfig": ["misconfig", "cors", "listing"],
    "exposure": ["exposure", "config", "backup"],
    "takeover": ["takeover"],
    "cve": ["cve"],
    "default_login": ["default-login"],
    "ssrf": ["ssrf", "redirect"],
    "file_inclusion": ["lfi", "rfi", "lfr", "traversal"],
    "tls": ["ssl", "tls"],
    "info_disclosure": ["disclosure", "exposure", "debug", "logs", "leak"],
}
NUCLEI_DEFAULT_TAGS = ["exposure", "misconfig", "takeover", "cve"]
NUCLEI_DANGEROUS_TAGS = ["dos", "fuzz", "intrusive", "bruteforce"]

ACUNETIX_PROFILES = {
    "full": "11111111-1111-1111-1111-111111111111",
    "high_risk": "11111111-1111-1111-1111-111111111112",
    "sqli": "11111111-1111-1111-1111-111111111113",
    "weak_passwords": "11111111-1111-1111-1111-111111111115",
    "xss": "11111111-1111-1111-1111-111111111116",
    "crawl": "11111111-1111-1111-1111-111111111117",
}

_CLASSIFY: dict[str, re.Pattern] = {
    "injection": re.compile(r"sql|injection|\brce\b|remote code|command exec|os command|ssti|template inj|xxe|xml external"
                            r"|ldap|xpath|crlf|nosql|deserializ|code exec|cwe-(?:89|77|78|94|611|917)\b", re.I),
    "xss": re.compile(r"xss|cross[- ]site scripting|cwe-79\b", re.I),
    "auth": re.compile(r"auth(?:entication)?\b|login|password|session|jwt|oauth|credential|brute|cwe-(?:287|306|307|384|521|798)\b", re.I),
    "access_control": re.compile(r"idor|access control|authori[sz]|privilege|insecure direct|forced browsing|bola|bfla"
                                 r"|cwe-(?:284|285|639|862|863)\b", re.I),
    "misconfig": re.compile(r"misconfig|header|cors|clickjack|x-frame|hsts|content[- ]security|directory listing"
                            r"|cookie|options method|trace method|cwe-(?:16|1021|614|1004)\b", re.I),
    "exposure": re.compile(r"exposure|exposed|backup|\.git|\.env|config(?:uration)? file|phpinfo|sensitive file|cwe-(?:530|538)\b", re.I),
    "takeover": re.compile(r"takeover|dangling", re.I),
    "cve": re.compile(r"\bcve-\d{4}-\d+|outdated|vulnerable version|known vulnerab", re.I),
    "default_login": re.compile(r"default (?:login|credential|password)|default-login", re.I),
    "ssrf": re.compile(r"ssrf|server[- ]side request|cwe-918\b", re.I),
    "file_inclusion": re.compile(r"file inclusion|\blfi\b|\brfi\b|path traversal|directory traversal|cwe-(?:22|98)\b", re.I),
    "tls": re.compile(r"\btls\b|\bssl\b|certificate|cipher|cwe-(?:295|326|327)\b", re.I),
    "info_disclosure": re.compile(r"disclosure|information leak|stack trace|error message|debug|version|internal ip"
                                  r"|cwe-(?:200|209|497)\b", re.I),
}


def norm_severity(s: Any) -> str:
    s = str(s or "").strip().lower()
    if s in ("informational", "information", "none", "unknown", ""):
        return "info"
    return s if s in SEV_RANK else "info"


def validate_common(params: dict) -> dict:
    """Validate min_severity + categories."""
    ms = choice(params.get("min_severity"), "min_severity", SEVERITY_ORDER, DEFAULT_MIN_SEVERITY)
    cats = []
    for c in as_list(params.get("categories"), "categories", len(CATEGORIES)):
        cats.append(choice(c, "categories", CATEGORIES))
    return {"min_severity": ms, "categories": list(dict.fromkeys(cats))}


def severities_at_or_above(min_severity: str) -> list[str]:
    r = SEV_RANK[norm_severity(min_severity)]
    return [s for s in SEVERITY_ORDER if SEV_RANK[s] >= r]


def nuclei_tags(categories: list[str], explicit_tags: Iterable[str] = ()) -> tuple[list[str], list[str]]:
    """Return (tags, exclude_tags)."""
    explicit = [t for t in explicit_tags if t]
    tags: list[str] = list(explicit)
    for c in categories:
        tags.extend(NUCLEI_TAGS.get(c, []))
    if not tags:
        tags = list(NUCLEI_DEFAULT_TAGS)
    tags = list(dict.fromkeys(tags))
    exclude = [t for t in NUCLEI_DANGEROUS_TAGS if t not in explicit]
    tags = [t for t in tags if t not in exclude]
    return tags, exclude


def classify(*texts: Any) -> set[str]:
    blob = " ".join(" ".join(map(str, t)) if isinstance(t, (list, tuple, set)) else str(t or "") for t in texts)
    return {c for c, rx in _CLASSIFY.items() if rx.search(blob)}


CATEGORY_LABELS = {
    "injection": "injection (SQL/NoSQL, OS command, code, template/SSTI, XXE, LDAP, deserialization)",
    "xss": "cross-site scripting (reflected, stored, DOM-based)",
    "auth": "authentication and session weaknesses (login bypass, weak sessions, JWT/OAuth flaws)",
    "access_control": "broken access control (IDOR, privilege escalation, unauthenticated access to protected functions)",
    "misconfig": "security misconfiguration (CORS, headers, debug modes, dangerous HTTP methods)",
    "exposure": "exposed sensitive files and services (backups, .git, .env, config files, admin panels)",
    "takeover": "subdomain takeover / dangling DNS",
    "cve": "known CVEs in the identified software versions",
    "default_login": "default or weak credentials on login pages and admin panels",
    "ssrf": "server-side request forgery and open redirects",
    "file_inclusion": "file inclusion and path traversal (LFI/RFI, arbitrary file read)",
    "tls": "TLS/SSL weaknesses",
    "info_disclosure": "information disclosure (stack traces, version leaks, internal data)",
}


def artex_focus_text(categories: list[str], min_severity: str) -> str:
    """Scan-time instruction for ARTEX (§9)."""
    ms = norm_severity(min_severity)
    if categories:
        what = "Test only for: " + "; ".join(CATEGORY_LABELS.get(c, c.replace("_", " ")) for c in categories) + "."
        what += " Do not spend effort on other vulnerability classes."
    else:
        what = "Test for all vulnerability classes."
    if ms == "info":
        sev = "Report issues of any severity, including informational."
    else:
        sev = (f"Only pursue and report issues of severity {ms} or higher "
               f"({', '.join(severities_at_or_above(ms))}); ignore lower findings.")
    return f"{what} {sev}"


class FindingFilter:
    """Drops findings below the threshold / outside the categories."""

    def __init__(self, min_severity: str = DEFAULT_MIN_SEVERITY, categories: list[str] | None = None):
        self.min_rank = SEV_RANK[norm_severity(min_severity)]
        self.categories = set(categories or [])
        self.found = 0
        self.imported = 0
        self.below_threshold = 0
        self.other_category = 0

    def accept(self, severity: Any, finding_categories: set[str] | None = None) -> bool:
        """finding_categories None = category not checked (scanner already selected by category)."""
        self.found += 1
        if SEV_RANK[norm_severity(severity)] < self.min_rank:
            self.below_threshold += 1
            return False
        if self.categories and finding_categories is not None and not (finding_categories & self.categories):
            self.other_category += 1
            return False
        self.imported += 1
        return True

    def counts(self) -> dict:
        c = {"found": self.found, "imported": self.imported, "below_threshold": self.below_threshold}
        if self.other_category:
            c["other_category"] = self.other_category
        return c

