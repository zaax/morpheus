"""Landing page, bounded same-host crawl and discovery of parameters to probe."""
from __future__ import annotations

import re
from urllib.parse import parse_qsl, urljoin, urlsplit

from .client import Resp
from .html import SCRIPT_LINK, PageParser, parse_page, script_links
from .scan import CHECKS, Scan

STATIC_EXT = re.compile(r"(?i)\.(?:png|jpe?g|gif|svg|ico|webp|avif|css|js|mjs|map|woff2?|ttf|eot|otf|pdf|zip|gz|mp4|webm|mp3|"
                        r"xml|txt|json)$")
UNSAFE_LINK = re.compile(r"(?i)log-?out|sign-?out|delete|remove|destroy|unsubscribe|cancel|(?:^|[/_.?&=-])(?:change|update|reset|"
                         r"password|passwd|transfer|pay|payment|order|buy|checkout|create|add|set|submit|edit|save|vote)(?:[/_.?&=-]|$)")
LOGIN_LINK = re.compile(r"(?i)log-?in|sign-?in|account|auth|register|sign-?up|session")
INDEX_LIKE = re.compile(r"(?i)(?:^|/)(?:index|default|home)\.\w+$|/$|^/?$")
CSRF_NAME = re.compile(r"(?i)csrf|xsrf|token|nonce|__requestverification|authenticity|captcha")
SAFE_POST = re.compile(r"(?i)log-?in|sign-?in|search|query|lookup|find|filter")
JS_ENDPOINT = re.compile(r"(?<=[\"'`}])(/[A-Za-z][\w\-./]*)\?((?:[A-Za-z_][\w\-]*=(?:\$\{[^}]{0,80}\}|[^&\"'`\s]{0,80})&?){1,8})")
# fetch(url, {... JSON.stringify({...})}) and axios/jQuery .post/.put/.patch(url, {...}): a JSON API call with a body
JSON_FETCH = re.compile(r"""fetch\s*\(\s*['"`](?P<url>[^'"`]+)['"`][\s\S]{0,300}?JSON\.stringify\s*\(\s*\{(?P<obj>[^{}]{0,400})\}""", re.X)
JSON_POST = re.compile(r"""(?:axios|\$http|\$|http|client|api)\s*\.\s*(?:post|put|patch)\s*\(\s*['"`](?P<url>[^'"`]+)['"`]\s*,\s*\{(?P<obj>[^{}]{0,400})\}""", re.X)
OBJ_KEY = re.compile(r"""['"]?([A-Za-z_]\w*)['"]?\s*:""")


def same_origin(a: str, b: str) -> bool:
    pa, pb = urlsplit(a), urlsplit(b)
    return (pa.scheme, pa.hostname, pa.port) == (pb.scheme, pb.hostname, pb.port)


def same_site_host(a: str, b: str) -> bool:
    return (urlsplit(a).hostname or "") == (urlsplit(b).hostname or "")


def fetch_base(s: Scan) -> None:
    r = s.c.get(s.root, follow=True)
    s.base = r
    if r.status == 0:
        s.na(CHECKS, f"no response ({r.error})")
        return
    if s.auth and s.auth.maintain(s.c, s.ctx, r.text):
        r = s.c.get(s.root, follow=True)
        s.base = r
        if r.status == 0:
            s.na(CHECKS, f"no response ({r.error})")
            return
    s.base_page = parse_page(r.text) if r.is_html else PageParser()
    s.pages.append((r, s.base_page))


def crawl(s: Scan) -> None:
    """Bounded same-host crawl: pages, query parameters and forms to test."""
    if not s.base_page:
        return
    start = s.base.final_url.split("#")[0]
    seen = {start}
    shapes: dict[tuple, int] = {}
    queue = [(start, s.base, s.base_page, 0)]
    fetched = 0
    while queue:
        url, r, pg, depth = queue.pop(0)
        collect_points(s, url, pg)
        if depth >= 3:
            continue
        cands = []
        for href in pg.links + script_links(pg):
            u = urljoin(r.final_url or url, href).split("#")[0]
            parts = urlsplit(u)
            shape = (parts.path, tuple(sorted(k for k, _ in parse_qsl(parts.query, keep_blank_values=True))))
            if u in seen or not same_site_host(u, start) or not s.c.in_scope(u) or STATIC_EXT.search(parts.path) \
                    or UNSAFE_LINK.search(u) or shapes.get(shape, 0) >= 2:
                continue
            seen.add(u)
            shapes[shape] = shapes.get(shape, 0) + 1
            cands.append(u)
            if parts.query:
                collect_query_point(s, u, None)
        # Prefer login pages, then content leaves over index/hub pages (leaves carry unique scripts, so vulnerable
        # libraries on a wide shallow site are reached before the page budget drains on category indexes), then query
        # links over plain ones.
        cands.sort(key=lambda u: (0 if LOGIN_LINK.search(urlsplit(u).path) else 1,
                                  1 if INDEX_LIKE.search(urlsplit(u).path) else 0, 0 if "?" in u else 1))
        for u in cands:
            if fetched >= s.p["pages"]:
                break
            fetched += 1
            nr = s.c.get(u, follow=True)
            if nr.status and nr.is_html:
                npg = parse_page(nr.text)
                s.pages.append((nr, npg))
                queue.append((u, nr, npg, depth + 1))
            collect_query_point(s, u, nr)


def collect_query_point(s: Scan, url: str, r: Resp | None) -> None:
    parts = urlsplit(url)
    params = dict(parse_qsl(parts.query, keep_blank_values=True))
    if not params or (r is not None and not r.status):
        return
    base = url.split("?")[0]
    for pt in s.points:
        if pt["method"] == "GET" and pt["url"] == base and set(pt["fields"]) == set(params):
            if r is not None and pt["baseline"] is None and pt["fields"] == params:
                pt["baseline"] = r
            return
    s.points.append({"method": "GET", "url": base, "fields": params, "names": list(params), "baseline": r})


def collect_points(s: Scan, url: str, pg: PageParser) -> None:
    for f in pg.forms:
        action = urljoin(url, f["action"] or url).split("#")[0]
        if not s.c.in_scope(action) or not same_site_host(action, url) or f["file"]:
            continue
        fields = dict(f["fields"])
        names = [n for n in fields if not CSRF_NAME.search(n)]
        if not names:
            continue
        key = (f["method"], action.split("?")[0], tuple(sorted(fields)))
        if any((pt["method"].lower(), pt["url"], tuple(sorted(pt["fields"]))) == key for pt in s.points + s.xml_forms):
            continue
        if f["method"] == "post" and not f["password"]:
            s.xml_forms.append({"method": "POST", "url": action.split("?")[0], "fields": fields, "page": url,
                                "scripts": [urljoin(url, src) for src, _ in pg.scripts], "inline": pg.inline})
        if f["method"] == "post" and (f["password"] or not SAFE_POST.search(action + " " + " ".join(names))):
            continue
        s.points.append({"method": f["method"].upper(), "url": action.split("?")[0], "fields": fields, "names": names,
                         "baseline": None, "page": url})


def json_endpoints(text: str) -> list[tuple[str, list[str]]]:
    """(url, body field names) for JSON API calls a script makes with a request body."""
    out = []
    for rx in (JSON_FETCH, JSON_POST):
        for m in rx.finditer(text):
            keys = [k for k in dict.fromkeys(OBJ_KEY.findall(m.group("obj")))
                    if k not in ("method", "headers", "body", "credentials", "mode", "cache", "signal")]
            if keys:
                out.append((m.group("url"), keys[:12]))
    return out


def script_points(s: Scan) -> set[str]:
    """Query endpoints named in same-origin scripts (single-page apps) become parameters to probe; returns their API
    path prefixes. JSON API calls with a body become JSON probe points."""
    links = []
    json_pts = []
    scripts = list(s.script_texts) + [(r.final_url or r.url, code) for r, pg in s.html_pages() for code in pg.inline]
    for u, t in scripts:
        found = [m.group(1) for m in SCRIPT_LINK.finditer(t)]
        found += [m.group(1) + "?" + re.sub(r"\$\{[^}]*\}", "1", m.group(2)) for m in JS_ENDPOINT.finditer(t)]
        links += [urljoin(u, x) for x in found][:30]
        json_pts += [(urljoin(u, url), keys) for url, keys in json_endpoints(t)][:20]
    prefixes = set()
    for link in dict.fromkeys(links):
        if not s.c.in_scope(link) or not same_site_host(link, s.origin) or UNSAFE_LINK.search(link):
            continue
        parts = urlsplit(link)
        segs = [x for x in parts.path.split("/") if x]
        if len(segs) > 1:
            prefixes.add(segs[0])
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        base = link.split("?")[0]
        if params and not any(pt["url"] == base and set(pt["fields"]) == set(params) for pt in s.points):
            s.points.append({"method": "GET", "url": base, "fields": {k: v or "1" for k, v in params.items()},
                             "names": list(params), "baseline": None})
    for url, keys in json_pts:
        base = url.split("?")[0].split("#")[0]
        if not s.c.in_scope(base) or not same_site_host(base, s.origin) or UNSAFE_LINK.search(base):
            continue
        if any(pt["url"] == base and pt.get("json") and set(pt["names"]) == set(keys) for pt in s.points):
            continue
        s.points.append({"method": "POST", "url": base, "fields": {k: "1" for k in keys}, "names": keys,
                         "baseline": None, "json": True})
    return prefixes
