"""Reflected input and the HTML or JavaScript context it lands in."""
from __future__ import annotations

import html
import re
from urllib.parse import quote, urljoin

from ..scan import Scan, check

REFLECT_PARAMS = ("q", "s", "search", "query", "keyword", "term")
SCRIPT_OPEN = re.compile(r"<script\b[^>]*>", re.I)
SCRIPT_CLOSE = re.compile(r"</script\s*>", re.I)
RCDATA_OPEN = re.compile(r"<(textarea|title|noscript|xmp)\b[^>]*>", re.I)


def _in_block(text: str, i: int, open_rx: re.Pattern, close_rx: re.Pattern) -> int | None:
    """Start offset of the content of an open block (script, ...) that contains offset i, else None."""
    last = None
    for m in open_rx.finditer(text, 0, i):
        last = m
    if last is None:
        return None
    if close_rx.search(text, last.end(), i):
        return None
    return last.end()


def js_state(code: str) -> tuple[str, str]:
    """State at the end of a JavaScript fragment: ("string", quote) | ("comment", "") | ("code", "")."""
    i, n = 0, len(code)
    while i < n:
        c = code[i]
        if c in "'\"`":
            j = i + 1
            while j < n:
                if code[j] == "\\":
                    j += 2
                    continue
                if code[j] == c:
                    break
                j += 1
            if j >= n:
                return "string", c
            i = j + 1
            continue
        if code.startswith("//", i):
            j = code.find("\n", i)
            if j < 0:
                return "comment", ""
            i = j + 1
            continue
        if code.startswith("/*", i):
            j = code.find("*/", i + 2)
            if j < 0:
                return "comment", ""
            i = j + 2
            continue
        i += 1
    return "code", ""


def _tag_state(tag: str) -> tuple[str, str, str, int]:
    """Inside an open tag fragment ('<a href="x'): ("attr", quote, name, value start) | ("tag", "", "", -1)."""
    i, n, name = 0, len(tag), ""
    m = re.match(r"<[A-Za-z][\w:-]*", tag)
    i = m.end() if m else 1
    while i < n:
        m = re.compile(r"\s*([^\s=>/\"']+)\s*(=)?\s*").match(tag, i)
        if not m or m.end() == i:
            i += 1
            continue
        name = m.group(1).lower()
        i = m.end()
        if not m.group(2):
            continue
        if i >= n:
            return "attr", "", name, i
        q = tag[i] if tag[i] in "\"'" else ""
        if q:
            j = tag.find(q, i + 1)
            if j < 0:
                return "attr", q, name, i + 1
            i = j + 1
        else:
            j = re.compile(r"[\s>]").search(tag, i)
            if j is None:
                return "attr", "", name, i
            i = j.start()
    return "tag", "", "", -1


def context_at(text: str, i: int) -> tuple[str, str, str]:
    """(context, quote, attribute) of offset i in an HTML document (attr_value_start() gives an attribute's start).

    context: script_string | script_code | script_comment | attr | tag | comment | rcdata | html
    """
    start = _in_block(text, i, SCRIPT_OPEN, SCRIPT_CLOSE)
    if start is not None:
        state, q = js_state(text[start:i])
        return {"string": "script_string", "comment": "script_comment"}.get(state, "script_code"), q, ""
    co = text.rfind("<!--", 0, i)
    if co >= 0 and text.find("-->", co, i) < 0:
        return "comment", "", ""
    lt, gt = text.rfind("<", 0, i), text.rfind(">", 0, i)
    if lt > gt and re.match(r"<[A-Za-z]", text[lt:lt + 2]):
        kind, q, name, _ = _tag_state(text[lt:i])
        return kind, q, name
    m = None
    for m2 in RCDATA_OPEN.finditer(text, 0, i):
        m = m2
    if m and not re.search(rf"</{m.group(1)}\s*>", text[m.end():i], re.I):
        return "rcdata", "", m.group(1).lower()
    return "html", "", ""


def attr_value_start(text: str, i: int) -> int:
    lt = text.rfind("<", 0, i)
    _, _, _, start = _tag_state(text[lt:i])
    return lt + start if start >= 0 else i


URL_ATTRS = {"href", "src", "action", "formaction", "data", "srcdoc", "xlink:href"}


def _unescaped(seg: str, ch: str) -> bool:
    for k, c in enumerate(seg):
        if c == ch:
            n = 0
            j = k - 1
            while j >= 0 and seg[j] == "\\":
                n += 1
                j -= 1
            if n % 2 == 0:
                return True
    return False


def probe_value(marker: str, tag: str, end: str) -> str:
    return f"{marker}'\"\\'\\\"<{tag}>{{{{{tag}}}}} {end}"


def breakout(text: str, marker: str, tag: str, end: str) -> list[dict]:
    """Reflections of probe_value() in text whose context can be left with the probe's characters.

    Only the text between marker and end is judged; each hit: {context, quote, attr, reason, snippet}.
    """
    out = []
    for m in re.finditer(re.escape(marker), text):
        stop = text.find(end, m.end(), m.end() + 120)
        if stop < 0:
            continue
        ctx, q, attr = context_at(text, m.start())
        seg = text[m.end():stop]
        reason = None
        if ctx == "script_string":
            if _unescaped(seg, q):
                reason = f"{q} closes the JavaScript string"
            elif f"<{tag}" in seg:
                reason = "< is not encoded inside a script block"
        elif ctx == "script_code":
            reason = "input is reflected as JavaScript code"
        elif ctx == "attr":
            start = attr_value_start(text, m.start())
            if q and q in seg:
                reason = f"{q} closes the {attr} attribute"
            elif not q and (f"<{tag}>" in seg or " " in seg):
                reason = f"the unquoted {attr} attribute can be closed"
            elif attr.startswith("on"):
                state, jq = js_state(html.unescape(text[start:m.start()]))
                if state == "string" and _unescaped(html.unescape(seg), jq):
                    reason = f"{jq} closes the JavaScript string in the {attr} handler"
                elif state == "code":
                    reason = f"input is reflected as JavaScript code in the {attr} handler"
            elif attr in URL_ATTRS and start == m.start():
                reason = f"input controls the start of the {attr} URL"
        elif ctx == "tag":
            reason = "input is reflected inside a tag"
        elif ctx == "html" and f"<{tag}>" in seg:
            reason = "a new HTML tag can be injected"
        elif ctx == "rcdata" and f"<{tag}" in seg:
            reason = f"< is not encoded inside {attr}, so the element can be closed"
        if reason:
            out.append({"context": ctx, "quote": q, "attr": attr, "reason": reason,
                        "snippet": text[max(0, m.start() - 60):m.end() + 40]})
    return out


def template_reflection(text: str, needle: str) -> bool:
    """needle ({{...}}) reflected raw outside scripts and comments of an AngularJS application."""
    if not re.search(r"\b(?:data-|x-)?ng-app\b", text, re.I):
        return False
    for m in re.finditer(re.escape(needle), text):
        ctx, _, _ = context_at(text, m.start())
        if ctx in ("html", "attr", "rcdata"):
            return True
    return False


def reflected_raw(text: str, marker: str) -> int | None:
    """Offset of a reflection of marker"'<> where < > survive unencoded."""
    for m in re.finditer(re.escape(marker), text):
        if "<>" in text[m.end():m.end() + 16]:
            return m.start()
    return None


@check("reflected_input", active=True)
def reflection(s: Scan) -> None:
    payload = s.marker + "\"'<>"
    targets: dict[str, list[str]] = {}
    for r, pg in s.html_pages():
        for f in pg.forms:
            if f["method"] == "get" and not f["password"] and f["inputs"]:
                act = urljoin(r.url, f["action"] or r.url).split("#")[0].split("?")[0]
                if s.c.in_scope(act):
                    targets.setdefault(act, [])
                    targets[act] += [i for i in f["inputs"] if i not in targets[act]]
    base = s.base.final_url.split("?")[0].split("#")[0]
    targets.setdefault(base, [])
    targets[base] += [p for p in REFLECT_PARAMS if p not in targets[base]]
    tested = []
    for u, params in list(targets.items())[:3]:
        q = "&".join(f"{quote(p, safe='')}={quote(payload, safe='')}" for p in params[:12])
        r = s.c.get(f"{u}?{q}")
        if not r.status:
            continue
        tested.append(u)
        raw = reflected_raw(r.text, s.marker) if r.is_html else None
        if raw is not None:
            i = raw
            s.put("reflected_input", "fail", r.url, "Input with < > \" ' is reflected without encoding in an HTML response.",
                  [("URL", r.url), ("Parameters", params[:12]), ("Context", r.text[max(0, i - 80):i + 40])], r.evidence(0))
            return
    if tested:
        s.put("reflected_input", "pass", tested[0], "The marker is not reflected unencoded.", [("URLs", tested)])
    else:
        s.put("reflected_input", "na", base, "no answer")
