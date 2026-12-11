"""Vulnerable JavaScript library detection from the bundled Retire.js repository.

The repository (data/jsrepository.json) is the offline Retire.js vulnerability database. Each component
carries extractors that recognise its name and version in a script URL or body, and vulnerability ranges
with their identifiers. Version detection follows Retire.js: the token in an extractor marks where the
version sits, and a match yields the version string. See data/REFRESH.md to update the database.
"""
from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path

VERSION_TOKEN = "§§version§§"
VERSION_RX = r"[0-9][0-9.a-z_\-]+"
BUILD_SUFFIX = re.compile(r"(?:[.\-](?:min|slim|pack|packed|debug|dev|all|node|esm|cjs|umd|module|js|src))+$", re.I)
DB_PATH = Path(__file__).parent / "data" / "jsrepository.json"
# A script body is matched against content extractors up to this many characters. Large concatenated bundles
# (webpack, Swagger UI) carry their libraries' version banners well past the start, so scan the whole fetched body.
CONTENT_CAP = 3145728


def _version_regex(pattern: str) -> str:
    return pattern.replace(VERSION_TOKEN, VERSION_RX)


def _dollar_to_backref(repl: str) -> str:
    return re.sub(r"\$(\d+)", r"\\\1", repl.replace("$$", "$"))


@lru_cache(maxsize=1)
def _load() -> list[dict]:
    """Compiled components: each has name, vulnerabilities and compiled extractors."""
    try:
        raw = json.loads(DB_PATH.read_text())
    except (OSError, ValueError):
        return []
    out = []
    for name, entry in raw.items():
        if name == "retire-example" or not isinstance(entry, dict):
            continue
        ex = entry.get("extractors") or {}
        comp = {"name": name, "vulnerabilities": entry.get("vulnerabilities") or [],
                "uri": [], "filename": [], "filecontent": [], "filecontentreplace": []}
        for kind in ("uri", "filename"):
            for p in ex.get(kind, []):
                try:
                    comp[kind].append(re.compile(_version_regex(p), re.I))
                except re.error:
                    pass
        for p in ex.get("filecontent", []):
            try:
                comp["filecontent"].append(re.compile(_version_regex(p), re.I))
            except re.error:
                pass
        for p in ex.get("filecontentreplace", []):
            m = re.match(r"^/(.*[^\\])/([^/]*)/$", p, re.S)
            if not m:
                continue
            try:
                comp["filecontentreplace"].append((re.compile(_version_regex(m.group(1)), re.I),
                                                   _dollar_to_backref(m.group(2))))
            except re.error:
                pass
        if any(comp[k] for k in ("uri", "filename", "filecontent", "filecontentreplace")):
            out.append(comp)
    return out


def _match_uri(comp: dict, url: str) -> re.Match | None:
    for rx in comp["uri"] + comp["filename"]:
        m = rx.search(url)
        if m and m.groups():
            return m
    return None


def _match_content(comp: dict, text: str) -> tuple[str, re.Match] | None:
    for rx in comp["filecontent"]:
        m = rx.search(text)
        if m and m.groups():
            return m.group(1), m
    for rx, repl in comp["filecontentreplace"]:
        m = rx.search(text)
        if m:
            try:
                return m.expand(repl), m
            except re.error:
                continue
    return None


def _clean(version: str) -> str:
    return BUILD_SUFFIX.sub("", version.strip())


def detect(url: str = "", text: str = "") -> list[tuple[str, str, str, str]]:
    """Return (component, version, how, evidence) for every library identified in a script URL or body."""
    out = []
    body = text[:CONTENT_CAP] if text else ""
    for comp in _load():
        version = how = evidence = ""
        if url:
            m = _match_uri(comp, url)
            if m:
                version, how = _clean(m.group(1)), "url"
                evidence = url
        if not version and body:
            hit = _match_content(comp, body)
            if hit:
                version, how = _clean(hit[0]), "content"
                snip = hit[1].group(0)
                evidence = (snip[:120] + ("..." if len(snip) > 120 else "")).replace("\n", " ")
        if version:
            out.append((comp["name"], version, how, evidence))
    return out


def _split(v: str) -> list[tuple[int, int, str]]:
    parts = re.split(r"[.\-]", v.strip().lower())
    comps = []
    for p in parts:
        if p.isdigit():
            comps.append((1, int(p), ""))
        elif p:
            comps.append((0, 0, p))
    return comps


def vcmp(a: str, b: str) -> int:
    """Compare two version strings; a numeric component ranks above a pre-release string at the same position."""
    ca, cb = _split(a), _split(b)
    for i in range(max(len(ca), len(cb))):
        x = ca[i] if i < len(ca) else (1, 0, "")
        y = cb[i] if i < len(cb) else (1, 0, "")
        if x[0] != y[0]:
            return 1 if x[0] > y[0] else -1
        if x[0] == 1:
            if x[1] != y[1]:
                return 1 if x[1] > y[1] else -1
        elif x[2] != y[2]:
            return 1 if x[2] > y[2] else -1
    return 0


def _in_range(version: str, vuln: dict) -> bool:
    bounded = False
    if "atOrAbove" in vuln:
        bounded = True
        if vcmp(version, vuln["atOrAbove"]) < 0:
            return False
    if "below" in vuln:
        bounded = True
        if vcmp(version, vuln["below"]) >= 0:
            return False
    if "belowOrEqual" in vuln:
        bounded = True
        if vcmp(version, vuln["belowOrEqual"]) > 0:
            return False
    if "atOrBelow" in vuln:
        bounded = True
        if vcmp(version, vuln["atOrBelow"]) > 0:
            return False
    return bounded


def _identifiers(vuln: dict) -> str:
    ids = vuln.get("identifiers") or {}
    out = []
    for cve in (ids.get("CVE") or [])[:3]:
        out.append(cve)
    if ids.get("githubID"):
        out.append(ids["githubID"])
    for key in ("bug", "issue", "osvdb", "retid"):
        if ids.get(key):
            out.append(f"{key} {ids[key]}")
    if not out and ids.get("summary"):
        out.append(ids["summary"][:80])
    return ", ".join(out)


def vulnerabilities(name: str, version: str) -> list[dict]:
    """Known vulnerabilities whose range contains this version, worst severity first."""
    rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "none": 4}
    out = []
    for comp in _load():
        if comp["name"] != name:
            continue
        for vuln in comp["vulnerabilities"]:
            if _in_range(version, vuln):
                out.append({"severity": (vuln.get("severity") or "medium").lower(),
                            "ids": _identifiers(vuln) or "no identifier",
                            "summary": (vuln.get("identifiers") or {}).get("summary", "")})
    out.sort(key=lambda v: rank.get(v["severity"], 5))
    return out


def database_size() -> int:
    return len(_load())
