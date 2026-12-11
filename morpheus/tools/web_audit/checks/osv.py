"""Online CVE lookup for confidently-detected components via the OSV.dev batch API (api.osv.dev, no key).

On by default. Only libraries the Retire.js matcher identified with an exact version and a known npm package name
are queried, as one batched request. Advisories already reported by the vulnerable_js check (the offline Retire.js
database) are removed, so OSV only adds advisories the offline database lacks. Distro rebuild advisories are
filtered out. Server and X-Powered-By banner versions are deliberately not queried: they are unreliable and map to
OS or distro packages, the main false-positive source. If OSV is unreachable the check degrades to not-applicable.
"""
from __future__ import annotations

import json
import re

from .. import retirejs
from ..scan import Scan, check
from .components import _sources

MAX_QUERIES = 20
OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
EXACT_VERSION = re.compile(r"^\d+\.\d+(?:\.\d+)*$")
ADVISORY_ID = re.compile(r"CVE-\d+-\d+|GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}", re.I)
SKIP_PREFIX = ("CLSA-", "DLA-", "DSA-", "USN-", "RLSA-", "ALSA-", "ALAS")  # distro rebuild advisories, too noisy


def _npm_names() -> dict[str, str]:
    try:
        raw = json.loads(retirejs.DB_PATH.read_text())
    except (OSError, ValueError):
        return {}
    return {k: v["npmname"] for k, v in raw.items() if isinstance(v, dict) and v.get("npmname")}


def exact_libraries(s: Scan) -> list[tuple[str, str]]:
    """(npm package, version) for libraries Retire.js identified with a confident exact version."""
    npm = _npm_names()
    out: dict[tuple[str, str], None] = {}
    for url, body in _sources(s):
        for name, version, _, _ in retirejs.detect(url, body):
            pkg = npm.get(name)
            if pkg and EXACT_VERSION.match(version):
                out.setdefault((pkg, version), None)
    return list(out)


def known_advisories(libs: list[tuple[str, str]]) -> set[str]:
    """Advisory ids the offline Retire.js database already reports for these libraries (reported by vulnerable_js)."""
    ids: set[str] = set()
    npm = _npm_names()
    reverse = {v: k for k, v in npm.items()}
    for pkg, version in libs:
        name = reverse.get(pkg, pkg)
        for vuln in retirejs.vulnerabilities(name, version):
            ids.update(m.group(0).upper() for m in ADVISORY_ID.finditer(vuln["ids"]))
    return ids


def query_batch(session, libs: list[tuple[str, str]]) -> list[list[str]] | None:
    """One batched OSV query; aligned list of advisory ids per library, or None if OSV is unreachable."""
    body = {"queries": [{"version": v, "package": {"name": n, "ecosystem": "npm"}} for n, v in libs]}
    try:
        resp = session.post(OSV_BATCH_URL, data=json.dumps(body), timeout=20, headers={"Content-Type": "application/json"})
        if resp.status_code != 200:
            return None
        results = resp.json().get("results") or []
    except Exception:
        return None
    out = []
    for res in results:
        ids = [v.get("id", "") for v in (res.get("vulns") or []) if v.get("id")]
        out.append([i for i in ids if i and not i.startswith(SKIP_PREFIX)])
    return out + [[]] * (len(libs) - len(out))


@check("osv_cve")
def osv(s: Scan) -> None:
    if not s.p.get("osv", True):
        s.put("osv_cve", "na", s.root, "OSV lookup disabled")
        return
    import requests

    libs = exact_libraries(s)[:MAX_QUERIES]
    if not libs:
        s.put("osv_cve", "na", s.root, "no exact-version components to query")
        return
    session = requests.Session()
    session.trust_env = False
    s.ctx.check_stop()
    batch = query_batch(session, libs)
    if batch is None:
        s.put("osv_cve", "na", s.root, "OSV API unreachable")
        return
    known = known_advisories(libs)
    findings = []
    for (pkg, version), ids in zip(libs, batch):
        extra = [i for i in dict.fromkeys(ids) if i.upper() not in known]
        if extra:
            findings.append((pkg, version, extra))
    if findings:
        rows = [f"{n} {v}: {', '.join(ids[:8])}" for n, v, ids in findings]
        s.put("osv_cve", "fail", s.origin, "OSV.dev reports advisories for detected components beyond the offline "
              "database; confirm the component versions before reporting.", [("Components", rows[:15])])
    else:
        s.put("osv_cve", "na", s.root, f"{len(libs)} exact-version components queried; OSV adds no new advisory")
