"""Per-parameter probes (reflection, templates, CR LF, redirects, SQL errors), XML entities and CR LF in the path."""
from __future__ import annotations

import json
import re
import secrets
from urllib.parse import quote, unquote, urljoin, urlsplit

from ..client import REDIRECT_CODES, Resp
from ..crawl import CSRF_NAME
from ..scan import Scan, check, interleave
from .redirects import REDIRECT_PARAMS
from .xss import breakout, probe_value, template_reflection

SQL_ERRORS = re.compile(
    r"SQL syntax.{0,80}MySQL|Warning.{0,40}\bmysqli?_|MySQLSyntaxErrorException|valid MySQL result|check the manual that corresponds to your (?:MySQL|MariaDB)"
    r"|PostgreSQL.{0,40}ERROR|PG::SyntaxError|PSQLException|unterminated quoted string at or near|syntax error at or near"
    r"|Microsoft OLE DB Provider for (?:SQL Server|ODBC)|ODBC (?:SQL Server )?Driver|SQLServer JDBC Driver|Unclosed quotation mark after the character string"
    r"|Incorrect syntax near|Microsoft SQL Native Client|\bORA-\d{5}\b|quoted string not properly terminated|Oracle.{0,20}Driver"
    r"|SQLite(?:3)?::|SQLITE_ERROR|sqlite3\.OperationalError|near \"[^\"]*\": syntax error|unrecognized token:"
    r"|SQLSTATE\[|System\.Data\.SqlClient|Syntax error in string in query expression|JET Database Engine|Dynamic SQL Error",
    re.I | re.S)


def sql_error(text: str) -> str | None:
    m = SQL_ERRORS.search(text or "")
    return m.group(0)[:160] if m else None


# Error strings specific to XPath and LDAP query engines; checked on the single-quote probe response.
XPATH_ERRORS = re.compile(
    r"XPathException|MS\.Internal\.Xml|Expression must evaluate to a node-set|"
    r"xmlXPathEval|SimpleXMLElement::xpath|A closing bracket expected in|"
    r"org\.apache\.xpath|javax\.xml\.xpath|XPath error|Error parsing XPath|"
    r"unclosed token.{0,30}xpath|System\.Xml\.XPath|Error in XPath expression|"
    r"XPath parse error|using XPATH|Failed to load XML using|XPathEvaluator|"
    r"Invalid XPath expression|xpath syntax error", re.I)
LDAP_ERRORS = re.compile(
    r"javax\.naming\.directory|javax\.naming\.NamingException|LDAPException|com\.sun\.jndi\.ldap|"
    r"Invalid DN syntax|ldap_search|Protocol error.{0,20}LDAP|LDAP: error code \d|"
    r"supplied argument is not a valid ldap|AcceptSecurityContext error|"
    r"IPWorksASP\.LDAP|Bad search filter", re.I)


def query_error(rx: re.Pattern, text: str, baseline: str) -> str | None:
    m = rx.search(text or "")
    if m and not rx.search(baseline or ""):
        return m.group(0)[:120]
    return None


# Server-side template injection: wrappers for common engines, all over one arithmetic expression.
# The product never appears in the payload, so its presence in the response means the server evaluated it.
def ssti_wrappers(e: str) -> list[str]:
    """One arithmetic expression wrapped for each common template engine (doT's {{= }} and Thymeleaf's *{ } included)."""
    return ["{{" + e + "}}", "{{=" + e + "}}", "${" + e + "}", "#{" + e + "}", "<%=" + e + "%>", "@(" + e + ")",
            "*{" + e + "}", "{" + e + "}"]


def ssti_payload(a: int, b: int, marker: str, end: str) -> str:
    return marker + "".join(ssti_wrappers(f"{a}*{b}")) + end


def ssti_hit(text: str, a: int, b: int, marker: str, end: str) -> bool:
    if not text:
        return False
    product = str(a * b)
    i, j = text.find(marker), text.find(end)
    region = text[i:j + len(end)] if 0 <= i < j else text
    # Evaluated only if the product shows up where we never sent it; the raw expression must not explain it.
    return product in region and f"{a}*{b}" != product


FILE_PARAM = re.compile(r"(?i)(?:^|[_-])(?:file|path|page|doc|document|template|tpl|include|inc|load|read|download|dir|folder|"
                        r"img|image|url|src|view|lang|locale|style|theme|pdf|report|attachment|name|item|content|resource)s?$")
# Parameter names that commonly flow into a query (SQL/XPath/LDAP/template): probed with budget priority so injectable
# endpoints are reached before generic parameters.
INJECTABLE_NAME = re.compile(r"(?i)^(?:q|query|search|keyword|term|filter|name|id|uid|user|username|email|xpath|xml|xquery|"
                             r"sort|order|category|cat|type|view|key|field|column|where|select|dn|cn|group|role|lang|locale|"
                             r"command|cmd|exec|run|spawn|ping|shell|process|host|ip|domain|action|func)s?$")
# OS command execution, output-based: run id(1); its banner proves execution and cannot come from reflecting input.
CMD_ID_PAYLOADS = ("id", ";id", "|id", "$(id)", "`id`", "&&id")
ID_RX = re.compile(r"uid=\d+(?:\([^)\n]{1,32}\))?\s+gid=\d+")
TRAVERSAL_PAYLOADS = (
    "../../../../../../../../etc/passwd",
    "..%2f..%2f..%2f..%2f..%2f..%2f..%2f..%2fetc%2fpasswd",
    "....//....//....//....//....//....//etc/passwd",
    # Absolute and protocol forms: many readers resolve these directly, and the canonical /etc/passwd is often
    # missing on minimal container images while /etc/shadow, /etc/hosts and win.ini are present.
    "/etc/passwd",
    "/etc/shadow",
    "/etc/hosts",
    "file:///etc/passwd",
    "../../../../../../../../windows/win.ini",
    "..%5c..%5c..%5c..%5c..%5c..%5cwindows%5cwin.ini",
    "C:\\windows\\win.ini",
)
PASSWD_RX = re.compile(r"root:.*?:0:0:", re.I)              # /etc/passwd root line
SHADOW_RX = re.compile(r"(?m)^root:(?:[*!]|\$\d\$)")         # /etc/shadow root line (locked or hashed password)
HOSTS_RX = re.compile(r"(?m)^127\.0\.0\.1[ \t]+localhost\b")  # /etc/hosts loopback line
WININI_RX = re.compile(r"(?im)^\s*\[(?:extensions|fonts|mci extensions|files)\]|for 16-bit app support")


def traversal_hit(text: str) -> str | None:
    for rx in (PASSWD_RX, SHADOW_RX, HOSTS_RX, WININI_RX):
        m = rx.search(text or "")
        if m:
            return m.group(0)[:80]
    return None


def path_like(name: str, value: str) -> bool:
    if FILE_PARAM.search(name):
        return True
    v = str(value)
    return "/" in v or bool(re.search(r"(?i)\.(?:php|jsp|aspx?|html?|xml|txt|ini|conf|log|pdf|png|jpe?g|gif|js|css)$", v))


def similar(a_status: int, a_len: int, b_status: int, b_len: int, tolerance: float = 0.15) -> bool:
    if a_status != b_status:
        return False
    return abs(a_len - b_len) <= max(200, tolerance * max(a_len, b_len))


def xml_root(code: str) -> str | None:
    """Root element of an XML document a script builds by string concatenation."""
    if "<?xml" not in code:
        return None
    i = code.find("<?xml")
    m = re.search(r"<([A-Za-z_][\w.-]*)>", code[i + 5:i + 600])
    return m.group(1) if m else None


def xml_body(root: str, fields: dict[str, str], entity: str | None = None, value_of: str | None = None) -> str:
    """XML body; with entity, a DOCTYPE declares it and field value_of carries &entity; instead of its value."""
    dtd = ""
    if entity is not None:
        dtd = f'<!DOCTYPE {root} [<!ENTITY {entity} "{fields.get(value_of, "")}">]>'
    inner = "".join(f"<{k}>{('&' + entity + ';') if (entity and k == value_of) else v}</{k}>" for k, v in fields.items())
    return f'<?xml version="1.0" encoding="UTF-8"?>{dtd}<{root}>{inner}</{root}>'


def send(s: Scan, pt: dict, values: dict) -> Resp:
    fields = {**pt["fields"], **values}
    if pt.get("graphql"):
        args = {k: unquote(str(fields[k])) for k in fields}
        arglist = ", ".join(f"{k}: {json.dumps(v)}" for k, v in args.items())
        query = f"query{{ {pt['graphql']}({arglist}) }}"
        return s.c.request("POST", pt["url"], headers={"Content-Type": "application/json", "Accept": "application/json"},
                           data=json.dumps({"query": query}))
    if pt.get("json"):
        body = {k: unquote(str(fields[k])) for k in fields}
        return s.c.request("POST", pt["url"], headers={"Content-Type": "application/json", "Accept": "application/json"},
                           data=json.dumps(body))
    if pt.get("raw"):
        name = pt["names"][0] if pt["names"] else next(iter(fields), "body")
        val = values[name] if name in values else fields.get(name, "")
        return s.c.request(pt["method"], pt["url"], headers={"Content-Type": pt.get("ctype", "text/plain"),
                           "Accept": "*/*"}, data=unquote(str(val)))
    q = "&".join(f"{quote(k, safe='')}={values[k] if k in values else quote(str(fields[k]), safe='')}" for k in fields)
    if pt["method"] == "GET":
        return s.c.get(f"{pt['url']}?{q}")
    return s.c.request("POST", pt["url"], headers={"Content-Type": "application/x-www-form-urlencoded"}, data=q)


HIDDEN_PARAMS = ("redirect", "redirect_uri", "return", "returnUrl", "next", "url", "goto", "continue", "q", "search", "query",
                 "keyword", "term", "s", "callback", "jsonp", "lang", "page", "id", "ref", "view", "type", "name", "email",
                 "message", "msg", "error", "title")


@check(active=True)
def hidden_parameters(s: Scan) -> None:
    """Common parameter names that pages reflect without linking them become parameters to probe."""
    from ..crawl import UNSAFE_LINK

    seen: set[str] = set()
    for r, _ in s.html_pages()[:8]:
        url = r.final_url.split("#")[0].split("?")[0]
        if url in seen or UNSAFE_LINK.search(url) or not s.c.in_scope(url):
            continue
        seen.add(url)
        known = {n for pt in s.points if pt["url"] == url for n in pt["names"]}
        names = [n for n in HIDDEN_PARAMS if n not in known]
        markers = {n: f"{s.marker}p{i}x" for i, n in enumerate(names)}
        h = s.c.get(url + "?" + "&".join(f"{n}={m}" for n, m in markers.items()))
        if not h.status:
            continue
        blob = h.text + "\n" + "\n".join(h.headers.values())
        hits = [n for n, m in markers.items() if m in blob]
        for n in hits[:6]:
            s.points.append({"method": "GET", "url": url, "fields": {n: "1"}, "names": [n], "baseline": None})


@check("reflected_input", "csti", "header_injection", "open_redirect", "sql_injection", "ssti", "path_traversal",
       "file_inclusion", "xpath_injection", "ldap_injection", "os_command", active=True)
def parameters(s: Scan) -> None:
    """Per-parameter probes on crawled links and forms: context-aware reflection, template markers, SQL/XPath/LDAP errors,
    server-side template evaluation, path traversal, OS command execution, CRLF into reflected headers and redirects."""
    tag = "mzt" + secrets.token_hex(2)
    evil_host = f"{s.marker}.example"
    evil = quote(f"https://{evil_host}/", safe="")
    budget = s.p["max_params"]
    ssti_tries = 24  # shared cap on per-wrapper SSTI retries across all probed points
    cmd_budget = 30  # shared cap on OS-command id(1) probes across all points
    tested = {"reflection": [], "sql": []}
    found: dict[str, list] = {"reflected_input": [], "csti": [], "header_injection": [], "open_redirect": [],
                              "sql_injection": [], "ssti": [], "path_traversal": [], "file_inclusion": [],
                              "xpath_injection": [], "ldap_injection": [], "os_command": []}
    done: set[tuple] = set()

    def prio(p: dict) -> int:
        # The parameter budget is smaller than the point count on API-heavy targets, so interleave classes rather
        # than draining one: GraphQL fields, raw API bodies (SSTI sinks), file/path params (traversal), JSON bodies,
        # then generic query parameters (reflection/SQL). Round-robin keeps every class within budget.
        if p.get("graphql"):
            return 0
        if p.get("raw"):
            return 1
        if any(path_like(n, p["fields"].get(n, "")) for n in p["names"]):
            return 2
        if any(INJECTABLE_NAME.search(n) for n in p["names"]):
            return 2
        if p.get("json"):
            return 4
        return 3

    for pt in interleave(s.points, prio):
        for name in pt["names"]:
            if budget <= 0 or (pt["method"], pt["url"], name) in done:
                continue
            done.add((pt["method"], pt["url"], name))
            budget -= 1
            label = f"{pt['method']} {pt['url']} [{name}]"
            marker = "mz" + secrets.token_hex(4)
            end = "zm" + secrets.token_hex(2)
            r = send(s, pt, {name: quote(probe_value(marker, tag, end), safe="")})
            if r.status >= 500:
                r = send(s, pt, {name: quote(f"{marker}<{tag}>{{{{{tag}}}}}{end}", safe="")})
            if not r.status:
                continue
            tested["reflection"].append(label)
            text = r.text
            if r.is_html:
                s.probe_pages.append(r)
                hits = breakout(text, marker, tag, end)
                if hits:
                    h = hits[0]
                    found["reflected_input"].append((label, r, f"The {name} parameter is reflected unencoded: {h['reason']}.",
                                                     [("Context", h["context"] + (f" ({h['attr']})" if h["attr"] else "")),
                                                      ("Reflection", h["snippet"])]))
                if template_reflection(text, "{{" + tag + "}}"):
                    i = text.find("{{" + tag + "}}")
                    found["csti"].append((label, r, f"The {name} parameter reflects template expressions into an AngularJS page.",
                                          [("Reflection", text[max(0, i - 80):i + 40])]))
            # Clean template probe: a {{...}} marker with no breakout characters, since strict endpoints reject the
            # combined reflection payload (e.g. a 400 on < or quotes) and would otherwise hide a reflected expression.
            if not any(h[0] == label for h in found["csti"]):
                cr = send(s, pt, {name: quote(f"{marker}{{{{{tag}}}}}{end}", safe="")})
                if cr.status and cr.is_html and template_reflection(cr.text, "{{" + tag + "}}"):
                    i = cr.text.find("{{" + tag + "}}")
                    found["csti"].append((label, cr, f"The {name} parameter reflects template expressions into an AngularJS page.",
                                          [("Reflection", cr.text[max(0, i - 80):i + 40])]))
            a, b = 1000 + secrets.randbelow(900), 1000 + secrets.randbelow(900)
            sm, se = "mzs" + secrets.token_hex(3), "zms" + secrets.token_hex(2)
            tr = send(s, pt, {name: quote(ssti_payload(a, b, sm, se), safe="")})
            hit = tr.status and ssti_hit(tr.text, a, b, sm, se)
            # The combined payload is one request; when an engine rejects it (5xx) or only reflects the markers,
            # retry each wrapper alone so engines that parse strictly (doT, Thymeleaf) are still confirmed.
            if not hit and ssti_tries > 0 and (not tr.status or tr.status >= 500 or sm in tr.text):
                for w in ssti_wrappers(f"{a}*{b}"):
                    if ssti_tries <= 0:
                        break
                    ssti_tries -= 1
                    wr = send(s, pt, {name: quote(sm + w + se, safe="")})
                    if wr.status and ssti_hit(wr.text, a, b, sm, se):
                        tr, hit = wr, True
                        break
            if hit:
                i = tr.text.find(str(a * b))
                found["ssti"].append((label, tr, f"The {name} parameter is evaluated as a server-side template "
                                      f"({a}*{b} returned {a * b}).", [("Payload", f"{a}*{b} in template wrappers"),
                                       ("Reflection", tr.text[max(0, i - 60):i + 20])]))
            if path_like(name, pt["fields"].get(name, "")):
                # A ../ or ..%2f payload that returns file content proves directory traversal; an absolute path or
                # file:// URL that returns the same proves file inclusion. Report each class once, from its own payload.
                need = {"path_traversal", "file_inclusion"}
                for payload in TRAVERSAL_PAYLOADS:
                    if budget < 0 or not need:
                        break
                    cls = "path_traversal" if ".." in payload else "file_inclusion"
                    if cls not in need:
                        continue
                    pr = send(s, pt, {name: payload})
                    hit = traversal_hit(pr.text) if pr.status else None
                    if hit:
                        need.discard(cls)
                        how = "directory traversal" if cls == "path_traversal" else "an absolute path or file:// URL"
                        found[cls].append((label, pr, f"The {name} parameter reads local files through {how}.",
                                           [("Payload", payload), ("Evidence", hit)]))
            if cmd_budget > 0 and not found["os_command"]:
                # Output-based OS command execution: run id(1); its uid=/gid= banner cannot come from reflecting input,
                # so a match (absent from the plain probe response) is a zero-false-positive proof of execution. Covers
                # shell-chained sinks and exec-style sinks that run the whole value as a program.
                base_text = text if not ID_RX.search(text) else ""
                for cp in CMD_ID_PAYLOADS:
                    if cmd_budget <= 0:
                        break
                    cmd_budget -= 1
                    cmr = send(s, pt, {name: quote(cp, safe="")})
                    m = ID_RX.search(cmr.text) if cmr.status else None
                    if m and not ID_RX.search(base_text):
                        found["os_command"].append((label, cmr, f"The {name} parameter executes OS commands "
                                                    f"(the id command returned its uid/gid).",
                                                    [("Payload", cp), ("Evidence", m.group(0)[:80])]))
                        break
            if any(marker in v for v in r.headers.values()) or any(marker in c for c in r.cookies):
                cr = send(s, pt, {name: f"{marker}%0d%0a{s.probe_header}:%20{marker}"})
                if cr.status and cr.h(s.probe_header.lower()):
                    found["header_injection"].append((label, cr, f"CR LF in the {name} parameter sets a response header.",
                                                      [("Injected", f"{s.probe_header}: {cr.h(s.probe_header.lower())}")]))
            value = str(pt["fields"].get(name, ""))
            if value.startswith(("/", "http:", "https:", "//")) or name.lower() in {p.lower() for p in REDIRECT_PARAMS}:
                rr = send(s, pt, {name: evil})
                loc = rr.h("location")
                if rr.status in REDIRECT_CODES and (urlsplit(urljoin(rr.url, loc)).hostname or "").lower() == evil_host:
                    found["open_redirect"].append((label, rr, f"The {name} parameter redirects to a foreign host.",
                                                   [("Location", loc)]))
            base = value or "1"
            b = pt.get("baseline") if pt["method"] == "GET" and value else None
            if b is None or not b.status:
                b = send(s, pt, {name: quote(base, safe="")})
            one = send(s, pt, {name: quote(base + "'", safe="")})
            if not b.status or not one.status:
                continue
            tested["sql"].append(label)
            for chk, rx in (("xpath_injection", XPATH_ERRORS), ("ldap_injection", LDAP_ERRORS)):
                qe = query_error(rx, one.text, b.text)
                if qe:
                    found[chk].append((label, one, f"A single quote in the {name} parameter triggers a "
                                       f"{'XPath' if chk == 'xpath_injection' else 'LDAP'} query error.", [("Error", qe)]))
            be = sql_error(b.text)
            err = sql_error(one.text) if not be else None
            raw = None
            if be and not err:
                # Baseline already errors: the value is concatenated raw into SQL. Confirm with a distinctive token
                # that must then appear inside a database error (so input provably reaches the query).
                tok = "mz" + secrets.token_hex(3)
                rr = send(s, pt, {name: quote(tok, safe="")})
                if rr.status and sql_error(rr.text) and tok in rr.text:
                    raw, one = f"a value is concatenated into SQL (a database error echoes the token {tok})", rr
            if err or raw or (one.status >= 500 and b.status < 500):
                two = send(s, pt, {name: quote(base + "''", safe="")})
                healed = two.status and similar(two.status, len(two.body), b.status, len(b.body)) \
                    and not sql_error(two.text)
                if err or raw or healed:
                    why = raw or (f"database error \"{err}\"" if err else f"status {one.status} with one quote, {two.status} with two")
                    found["sql_injection"].append((label, one, f"The {name} parameter reaches the SQL query ({why}).",
                                                   [("Baseline", f"{b.status}, {len(b.body)} bytes"),
                                                    ("One quote", f"{one.status}, {len(one.body)} bytes"),
                                                    ("Two quotes", f"{two.status}, {len(two.body)} bytes" if two.status else "-")]))
    s.found.update({chk: [h[0] for h in hits] for chk, hits in found.items()})
    for chk, hits in found.items():
        if hits:
            label, r, summary, rows = hits[0]
            body = 600 if chk == "sql_injection" else 0
            s.put(chk, "fail", r.url, summary, [("Request", label)] + rows + [("Instances", [h[0] for h in hits][:20])],
                  r.evidence(body))
    for chk, key in (("reflected_input", "reflection"), ("csti", "reflection"), ("sql_injection", "sql")):
        if chk not in s.results and tested[key]:
            s.put(chk, "pass", s.root, f"{len(tested[key])} parameters probed without a finding.",
                  [("Parameters", tested[key][:20])])


@check("xxe", active=True)
def xxe(s: Scan) -> None:
    tested = []
    texts = dict(s.script_texts)
    for f in s.xml_forms:
        f["root"] = next((r for r in (xml_root(c) for c in f["inline"] + [texts.get(u, "") for u in f["scripts"]]) if r),
                         None)
    for f in [f for f in s.xml_forms if f["root"]][:3]:
        fields = {k: v for k, v in f["fields"].items() if not CSRF_NAME.search(k)} or f["fields"]
        target = next((k for k, v in fields.items() if str(v)), next(iter(fields)))
        hdr = {"Content-Type": "application/xml"}
        b = s.c.request("POST", f["url"], headers=hdr, data=xml_body(f["root"], fields))
        p = s.c.request("POST", f["url"], headers=hdr, data=xml_body(f["root"], fields, s.marker, target))
        undefined = xml_body(f["root"], fields).replace(f"<{target}>{fields[target]}</{target}>",
                                                        f"<{target}>&{s.marker}x;</{target}>")
        c = s.c.request("POST", f["url"], headers=hdr, data=undefined)
        if not (b.status and p.status and c.status):
            continue
        tested.append(f["url"])
        if b.status < 400 and similar(p.status, len(p.body), b.status, len(b.body), 0.02) and p.text == b.text \
                and not (c.status == b.status and c.text == b.text):
            s.put("xxe", "fail", f["url"], "The XML endpoint expands entities declared in an inline DTD, so external "
                  "entities are likely processed too.",
                  [("Endpoint", f["url"]), ("Form page", f["page"]), ("Entity", f"&{s.marker}; = {fields[target]!r}"),
                      ("Undefined entity", f"{c.status}, {len(c.body)} bytes")], p.evidence(300))
            return
    if tested:
        s.put("xxe", "pass", tested[0], "No inline DTD entity expansion.", [("Endpoints", tested)])
    else:
        s.put("xxe", "na", s.root, "no XML endpoint found")


@check("header_injection", active=True)
def crlf(s: Scan) -> None:
    o = s.origin
    inj = f"%0d%0a{s.probe_header}:%20{s.marker}"
    urls = [f"{o}/{inj}", f"{o}/?{s.marker}={inj}"]
    answered = []
    for u in urls:
        r = s.c.get(u)
        if not r.status:
            continue
        answered.append(u)
        if r.h(s.probe_header.lower()):
            s.put("header_injection", "fail", u, "Encoded CR LF in the request sets a response header.",
                  [("URL", u), ("Injected", f"{s.probe_header}: {r.h(s.probe_header.lower())}")], r.evidence(0))
            return
    if answered:
        s.put("header_injection", "pass", o, "No header injection through CR LF.", [("URLs", answered)])
    else:
        s.put("header_injection", "na", o, "no answer")
