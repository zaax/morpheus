"""URL-controlled values reaching HTML or navigation sinks, and prototype pollution, in page and script code."""
from __future__ import annotations

import re

from ..html import parse_page
from ..scan import Scan, check
from .components import is_vendored

SOURCE = re.compile(r"location\s*\.\s*(?:search|hash)\b|document\s*\.\s*(?:URL|documentURI|referrer|baseURI)\b|window\s*\.\s*name\b"
                    r"|URLSearchParams\s*\(\s*(?:window\s*\.\s*|document\s*\.\s*)?location"
                    r"|new\s+URL\s*\(\s*(?:window\s*\.\s*|document\s*\.\s*)?location")
HTML_SINK = re.compile(r"document\s*\.\s*write(?:ln)?\s*\(|\.\s*(?:innerHTML|outerHTML)\s*\+?=(?!=)|insertAdjacentHTML\s*\("
                       r"|\beval\s*\(|new\s+Function\s*\(|\$\([^)]*\)\s*\.\s*(?:html|append|prepend|after|before|replaceWith)\s*\("
                       r"|\bsetTimeout\s*\(\s*[\"']|\bsetInterval\s*\(\s*[\"']")
NAV_SINK = re.compile(r"(?<![\w.])(?:(?:window|document|top|self)\s*\.\s*)?location(?:\s*\.\s*href)?\s*=(?!=)"
                      r"|location\s*\.\s*(?:assign|replace)\s*\(|window\s*\.\s*open\s*\(")
ASSIGN = re.compile(r"(?:\b(?:var|let|const)\s+)?([A-Za-z_$][\w$]*)\s*=(?!=)([^;\n]*)")


def _statements(code: str) -> list[str]:
    return [s for s in re.split(r"[;\n]", code) if s.strip()]


def js_flows(code: str) -> list[dict]:
    """URL-controlled values reaching an HTML/JS sink (xss) or a navigation sink (redirect): [{kind, snippet}]."""
    stmts = _statements(code)
    tainted: set[str] = set()
    for _ in range(3):
        before = len(tainted)
        for s in stmts:
            for m in ASSIGN.finditer(s):
                rhs = m.group(2)
                if SOURCE.search(rhs) or any(re.search(rf"(?<![\w$.]){re.escape(t)}(?![\w$])", rhs) for t in tainted):
                    tainted.add(m.group(1))
        for t in list(tainted):
            for call in re.finditer(rf"([A-Za-z_$][\w$]*)\s*\(\s*{re.escape(t)}\s*[,)]", code):
                fn = re.search(rf"function\s+{re.escape(call.group(1))}\s*\(\s*([A-Za-z_$][\w$]*)", code)
                if fn:
                    tainted.add(fn.group(1))
        if len(tainted) == before:
            break
    out, seen = [], set()
    for s in stmts:
        for kind, rx in (("redirect", NAV_SINK), ("xss", HTML_SINK)):
            m = rx.search(s)
            if not m:
                continue
            arg = s[m.end():]
            hit = SOURCE.search(arg) or any(re.search(rf"(?<![\w$.]){re.escape(t)}(?![\w$])", arg) for t in tainted)
            if hit and (kind, s.strip()) not in seen:
                seen.add((kind, s.strip()))
                out.append({"kind": kind, "snippet": s.strip()[:200]})
            break
    return out


NESTED_PARSER = re.compile(r"split\s*\(\s*['\"]\]\[['\"]\s*\)|split\s*\(\s*/\\\]\\\[/\s*\)")


def pollution_parsers(code: str) -> list[str]:
    """Names of nested query-string parsers (a[b][c]=v) without __proto__/constructor filtering."""
    if not NESTED_PARSER.search(code) or re.search(r"__proto__|['\"]constructor['\"]|hasOwnProperty\s*\(\s*\w+\s*\)\s*\)\s*continue",
                                                   code):
        return []
    names = re.findall(r"(?:var|let|const)\s+([A-Za-z_$][\w$]*)\s*=\s*function|function\s+([A-Za-z_$][\w$]*)\s*\(", code)
    return [a or b for a, b in names][:5]


def parser_fed_from_url(code: str, names: list[str]) -> str | None:
    for n in names:
        for m in re.finditer(rf"(?<![\w$.]){re.escape(n)}\s*\(([^;\n]*)", code):
            if SOURCE.search(m.group(1)):
                return m.group(0)[:200]
    return None


@check("xss_dom", "open_redirect", "prototype_pollution")
def dom(s: Scan) -> None:
    # First-party page code: inline scripts and event handlers. A reflected DOM-XSS sink here is high-signal.
    inline: list[tuple[str, str]] = [(r.url, c) for r, pg in s.html_pages() for c in pg.inline]
    known = {c for _, c in inline}
    inline += [(r.url, c) for r in s.probe_pages for c in parse_page(r.text).inline if c not in known]
    # External same-origin scripts, third-party bundles excluded: used for redirect and prototype-pollution flows.
    # DOM-XSS sinks inside external scripts (framework/bundle internals, e.g. a jQuery .append) are too false-positive
    # prone to report from static analysis, so the headless check confirms those by real execution instead.
    ext = [(u, t) for u, t in s.script_texts if not is_vendored(u, t) and len(t) < 200000]
    codes = inline + ext
    flows = {"xss": [], "redirect": []}
    for u, code in inline:
        for fl in js_flows(code):
            if fl["kind"] == "xss" and fl["snippet"] not in {x for _, x in flows["xss"]}:
                flows["xss"].append((u, fl["snippet"]))
    for u, code in codes:
        for fl in js_flows(code):
            if fl["kind"] == "redirect" and fl["snippet"] not in {x for _, x in flows["redirect"]}:
                flows["redirect"].append((u, fl["snippet"]))
    if flows["xss"]:
        u = flows["xss"][0][0]
        s.put("xss_dom", "fail", u, "Script writes a URL-controlled value into the page.",
              [("Page or script", u), ("Flow", [x for _, x in flows["xss"][:5]])])
    elif codes:
        s.put("xss_dom", "pass", s.origin, "No URL source reaches an HTML sink in the inspected scripts.")
    if flows["redirect"] and (s.results.get("open_redirect") is None or s.results["open_redirect"].verdict != "fail"):
        s.results.pop("open_redirect", None)
        u = flows["redirect"][0][0]
        s.put("open_redirect", "fail", u, "Script navigates to a URL-controlled value (DOM-based open redirect).",
              [("Page or script", u), ("Flow", [x for _, x in flows["redirect"][:5]])])
    allcode = "\n".join(c for _, c in codes)
    parsers_found = []
    for u, code in codes:
        for n in pollution_parsers(code):
            parsers_found.append((u, n))
    fed = parser_fed_from_url(allcode, [n for _, n in parsers_found]) if parsers_found else None
    if fed:
        s.put("prototype_pollution", "fail", parsers_found[0][0],
              "A query-string parser that builds nested objects without blocking __proto__ is fed from the URL.",
              [("Parser", parsers_found[0][0]), ("Call", fed)])
    elif codes:
        s.put("prototype_pollution", "pass", s.origin, "No URL-fed nested query parser found.")
