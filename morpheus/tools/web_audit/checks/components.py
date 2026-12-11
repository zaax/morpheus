"""Client-side JavaScript libraries with known vulnerabilities."""
from __future__ import annotations

import re
from urllib.parse import urljoin, urlsplit

from .. import retirejs
from ..scan import Scan, check

SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _norm(name: str) -> str:
    return re.sub(r"js$", "", re.sub(r"[^a-z0-9]", "", name.lower()))

# name -> (filename regex, banner regex, first fixed version or None = every version end of life)
LIBRARIES: dict[str, tuple[str, str, tuple[int, ...] | None]] = {
    "AngularJS": (r"angular(?:js)?(?:\.min)?[._-]v?(\d+)[._-](\d+)[._-](\d+)|angular(?:js)?/(\d+)\.(\d+)\.(\d+)/",
                  r"AngularJS v(\d+)\.(\d+)\.(\d+)", None),
    "jQuery": (r"jquery[._-]v?(\d+)\.(\d+)\.(\d+)(?:\.min)?\.js|jquery/(\d+)\.(\d+)\.(\d+)/",
               r"jQuery (?:JavaScript Library )?v(\d+)\.(\d+)\.(\d+)", (3, 5, 0)),
    "jQuery UI": (r"jquery-ui[._-]v?(\d+)\.(\d+)\.(\d+)|jqueryui/(\d+)\.(\d+)\.(\d+)/",
                  r"jQuery UI - v(\d+)\.(\d+)\.(\d+)", (1, 13, 2)),
    "Bootstrap": (r"bootstrap[._-]v?(\d+)\.(\d+)\.(\d+)|bootstrap/(\d+)\.(\d+)\.(\d+)/",
                  r"Bootstrap v(\d+)\.(\d+)\.(\d+)", (3, 4, 1)),
    "Lodash": (r"lodash[._-]v?(\d+)\.(\d+)\.(\d+)|lodash(?:\.js)?/(\d+)\.(\d+)\.(\d+)/",
               r"(?:lodash|Lo-Dash) (\d+)\.(\d+)\.(\d+)|VERSION\s*=\s*['\"](\d+)\.(\d+)\.(\d+)['\"].{0,200}lodash", (4, 17, 21)),
    "Moment.js": (r"moment[._-]v?(\d+)\.(\d+)\.(\d+)|moment(?:\.js)?/(\d+)\.(\d+)\.(\d+)/",
                  r"//! moment\.js\s*\n//! version : (\d+)\.(\d+)\.(\d+)", (2, 29, 4)),
    "Handlebars": (r"handlebars[._-]v?(\d+)\.(\d+)\.(\d+)|handlebars(?:\.js)?/(\d+)\.(\d+)\.(\d+)/",
                   r"Handlebars(?:\.js)? v(\d+)\.(\d+)\.(\d+)", (4, 7, 7)),
    "Underscore.js": (r"underscore[._-]v?(\d+)\.(\d+)\.(\d+)|underscore(?:\.js)?/(\d+)\.(\d+)\.(\d+)/",
                      r"Underscore\.js (\d+)\.(\d+)\.(\d+)", (1, 12, 1)),
    "DOMPurify": (r"dompurify[._-]v?(\d+)\.(\d+)\.(\d+)|dompurify/(\d+)\.(\d+)\.(\d+)/",
                  r"DOMPurify (\d+)\.(\d+)\.(\d+)", (2, 4, 2)),
}
BOOTSTRAP4_FIXED = (4, 3, 1)


def _version(m: re.Match) -> tuple[int, ...] | None:
    nums = [g for g in m.groups() if g is not None]
    return tuple(int(x) for x in nums[:3]) if len(nums) >= 3 else None


def js_libraries(url: str, text: str = "") -> list[tuple[str, tuple[int, ...]]]:
    path = urlsplit(url).path.lower() + "/" if url else ""
    out = []
    for name, (fn_rx, banner_rx, _) in LIBRARIES.items():
        v = None
        m = re.search(fn_rx, path, re.I) if path else None
        if m:
            v = _version(m)
        if v is None and text:
            m = re.search(banner_rx, text[:3000], re.I | re.S)
            if m:
                v = _version(m)
        if v:
            out.append((name, v))
    return out


def vulnerable_library(name: str, version: tuple[int, ...]) -> str | None:
    fixed = LIBRARIES[name][2]
    vs = ".".join(map(str, version))
    if fixed is None:
        return f"{name} {vs} is end of life and has known vulnerabilities"
    if name == "Bootstrap" and version[0] == 4:
        fixed = BOOTSTRAP4_FIXED
    if name == "Bootstrap" and version[0] >= 5:
        return None
    if version < fixed:
        return f"{name} {vs} is older than {'.'.join(map(str, fixed))}, which fixes known vulnerabilities"
    return None


VENDOR_PATH = re.compile(r"(?i)(?:/|^)(?:vendor|vendors|libs?|dist|bundles?|node_modules|third[-_]?party|cdn)/|"
                         r"(?:jquery|bootstrap|angular|handlebars|lodash|moment|underscore|dompurify|react|vue|ember|"
                         r"backbone|prototype|mootools|require|swagger)[\w.-]*\.js")


def is_vendored(url: str, text: str = "") -> bool:
    """A same-origin script that is a third-party library or bundle, by name, path or Retire.js content match."""
    if js_libraries(url, text):
        return True
    if url and VENDOR_PATH.search(url):
        return True
    return bool(text and retirejs.detect(url, text))


def _sources(s: Scan) -> list[tuple[str, str]]:
    """(url, body) for every script seen: script URLs (no body) and fetched same-origin script texts."""
    srcs: dict[str, str] = {}
    for r, pg in s.html_pages():
        for src, _ in pg.scripts:
            srcs.setdefault(urljoin(r.url, src), "")
    for u, t in s.script_texts:
        srcs[u] = t
    return list(srcs.items())


@check("vulnerable_js")
def libraries(s: Scan) -> None:
    # Retire.js database match is authoritative; the built-in heuristic is a fallback for libraries it misses.
    db_hits: dict[tuple[str, str], str] = {}
    heur: dict[tuple[str, tuple[int, ...]], str] = {}
    for url, body in _sources(s):
        for name, version, _, ev in retirejs.detect(url, body):
            db_hits.setdefault((name, version), ev or url)
        for name, v in js_libraries(url, body):
            heur.setdefault((name, v), url)
    seen_names = {_norm(n) for n, _ in db_hits}
    bad: list[tuple[str, str, str]] = []  # (severity, message, evidence)
    for (name, version), ev in db_hits.items():
        vulns = retirejs.vulnerabilities(name, version)
        if vulns:
            top = vulns[0]["severity"]
            ids = "; ".join(dict.fromkeys(v["ids"] for v in vulns))
            bad.append((top, f"{name} {version}: {ids}", ev))
    for (name, v), url in heur.items():
        if _norm(name) in seen_names:
            continue
        why = vulnerable_library(name, v)
        if why:
            bad.append(("low", why, url))
    identified = sorted({f"{n} {v}" for n, v in db_hits}
                        | {f"{n} {'.'.join(map(str, v))}" for n, v in heur if _norm(n) not in seen_names})
    if bad:
        bad.sort(key=lambda b: SEVERITY_RANK.get(b[0], 5))
        worst = bad[0][0]
        s.put("vulnerable_js", "fail", s.origin, "Outdated client-side libraries with known vulnerabilities are loaded.",
              [("Libraries", [f"{m} [{sev}]" for sev, m, _ in bad][:15]), ("Evidence", [ev for _, _, ev in bad][:5])],
              severity=worst if worst in SEVERITY_RANK else "low")
    elif identified:
        s.put("vulnerable_js", "pass", s.origin, "Identified libraries are current.", [("Libraries", identified[:30])])
