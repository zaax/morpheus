"""API endpoint discovery from OpenAPI/Swagger specs, so injection probes reach documented endpoints.

Fetches common spec paths and specs linked in crawled HTML/JS, parses paths, methods, query parameters and
request-body schemas, and registers probe points: GET query points, JSON-body points and raw text-body points.
The existing per-parameter and out-of-band steps then feed their payloads into these points. Swagger UI pages are
fetched too so their bundled scripts reach the vulnerable-library fingerprinter. Discovery only; emits no findings.
"""
from __future__ import annotations

import json
import re
from urllib.parse import urljoin, urlsplit

from ..crawl import UNSAFE_LINK, same_site_host
from ..html import parse_page
from ..scan import Scan, check

SPEC_PATHS = ("/swagger.json", "/openapi.json", "/v2/api-docs", "/v3/api-docs", "/api-docs", "/api-json",
              "/swagger-json", "/openapi-json", "/swagger/v1/swagger.json")
UI_PATHS = ("/swagger-ui/index.html", "/swagger-ui/", "/swagger-ui.html", "/swagger", "/api/docs", "/docs", "/redoc")
SPEC_REF = re.compile(r"""['"(]([^'"()\s]*(?:swagger[^'"()\s]*\.json|openapi[^'"()\s]*\.json|"""
                      r"""v[23]/api-docs|/api-docs|/api-json|/swagger-json|/openapi-json|"""
                      r"""swagger\.json|openapi\.json))['")]""", re.I)
BODY_METHODS = ("POST", "PUT", "PATCH")
RAW_TYPES = re.compile(r"(?i)text/|/xml|application/octet-stream|application/x-yaml")
MAX_POINTS = 80


def _resolve(spec: dict, node, depth: int = 0):
    """Follow a local $ref (#/.../...) to the node it points at."""
    if not isinstance(node, dict) or depth > 6:
        return node if isinstance(node, dict) else {}
    ref = node.get("$ref")
    if isinstance(ref, str) and ref.startswith("#/"):
        target = spec
        for part in ref[2:].split("/"):
            if not isinstance(target, dict):
                return {}
            target = target.get(part, {})
        return _resolve(spec, target, depth + 1)
    return node


def _body_fields(spec: dict, schema) -> list[str]:
    schema = _resolve(spec, schema)
    props = (schema or {}).get("properties")
    if isinstance(props, dict):
        return [k for k in props if isinstance(k, str)][:20]
    return []


def _is_raw(spec: dict, schema) -> bool:
    schema = _resolve(spec, schema)
    return (schema or {}).get("type") == "string" and not (schema or {}).get("properties")


def _base_path(spec: dict) -> str:
    servers = spec.get("servers")
    if isinstance(servers, list) and servers and isinstance(servers[0], dict):
        return urlsplit(str(servers[0].get("url") or "")).path.rstrip("/")
    bp = spec.get("basePath")
    return str(bp).rstrip("/") if isinstance(bp, str) else ""


def _fill(path: str) -> str:
    return re.sub(r"\{[^{}]+\}", "1", path)


def parse_spec(spec: dict, origin: str) -> list[dict]:
    """Probe points for every documented operation: GET query points, JSON-body and raw-body points."""
    if not isinstance(spec, dict) or not isinstance(spec.get("paths"), dict):
        return []
    base = _base_path(spec)
    points: list[dict] = []
    for path, item in spec["paths"].items():
        if not isinstance(path, str) or not isinstance(item, dict):
            continue
        shared = item.get("parameters") if isinstance(item.get("parameters"), list) else []
        url = origin.rstrip("/") + "/" + (base + _fill(path)).lstrip("/")
        for method, op in item.items():
            m = method.upper()
            if m == "DELETE" or m not in ("GET",) + BODY_METHODS or not isinstance(op, dict):
                continue
            params = [p for p in (shared + (op.get("parameters") or [])) if isinstance(p, dict)]
            query = [p["name"] for p in params if p.get("in") == "query" and isinstance(p.get("name"), str)]
            form = [p["name"] for p in params if p.get("in") == "formData" and isinstance(p.get("name"), str)]
            body_params = [p for p in params if p.get("in") == "body"]
            if query:
                points.append({"method": "GET", "url": url, "fields": {k: "1" for k in query[:12]},
                               "names": query[:12], "baseline": None})
            if m not in BODY_METHODS:
                continue
            json_fields: list[str] = []
            raw = False
            rb = _resolve(spec, op.get("requestBody")) if op.get("requestBody") else {}
            content = rb.get("content") if isinstance(rb, dict) else None
            if isinstance(content, dict):
                for ctype, media in content.items():
                    schema = (media or {}).get("schema") if isinstance(media, dict) else None
                    if "json" in ctype.lower():
                        json_fields += _body_fields(spec, schema)
                    elif RAW_TYPES.search(ctype) or _is_raw(spec, schema):
                        raw = True
            for bp in body_params:
                json_fields += _body_fields(spec, bp.get("schema"))
            json_fields = list(dict.fromkeys(json_fields))
            if form:
                points.append({"method": m, "url": url, "fields": {k: "1" for k in form[:12]}, "names": form[:12],
                               "baseline": None})
            if json_fields:
                points.append({"method": m, "url": url, "fields": {k: "1" for k in json_fields}, "names": json_fields,
                               "baseline": None, "json": True})
            elif raw or not (form or json_fields):
                points.append({"method": m, "url": url, "fields": {"body": "1"}, "names": ["body"], "baseline": None,
                               "raw": True, "ctype": "text/plain"})
    return points


def _spec_urls(s: Scan) -> list[str]:
    """Spec URLs: common paths plus any spec referenced in crawled pages and scripts."""
    urls = [s.origin + p for p in SPEC_PATHS]
    texts = [code for r, pg in s.html_pages() for code in [r.text] + pg.inline] + [t for _, t in s.script_texts]
    base = s.base.final_url if s.base else s.origin
    for t in texts:
        for m in SPEC_REF.finditer(t or ""):
            urls.append(urljoin(base, m.group(1)))
    out = []
    for u in dict.fromkeys(urls):
        if s.c.in_scope(u) and same_site_host(u, s.origin) and u not in out:
            out.append(u)
    return out[:16]


def _add(s: Scan, pt: dict) -> None:
    if not s.c.in_scope(pt["url"]) or not same_site_host(pt["url"], s.origin) or UNSAFE_LINK.search(pt["url"]):
        return
    key = (pt["method"], pt["url"], tuple(sorted(pt["names"])), bool(pt.get("json")), bool(pt.get("raw")))
    for ex in s.points:
        if (ex["method"], ex["url"], tuple(sorted(ex["names"])), bool(ex.get("json")), bool(ex.get("raw"))) == key:
            return
    s.points.append(pt)


@check()
def api_discovery(s: Scan) -> None:
    if not s.base:
        return
    for p in UI_PATHS:
        if len([1 for r, _ in s.pages if "swagger" in r.url or "api" in r.url]) > 4:
            break
        r = s.c.get(s.origin + p, follow=True)
        if r.status and r.status < 400 and r.is_html and s.c.in_scope(r.final_url):
            s.pages.append((r, parse_page(r.text)))
    added = 0
    for u in _spec_urls(s):
        if added >= MAX_POINTS:
            break
        r = s.c.get(u, follow=True, cap=2097152)
        if not r.status or r.status >= 400:
            continue
        try:
            spec = json.loads(r.text)
        except (ValueError, TypeError):
            continue
        if not isinstance(spec, dict) or ("paths" not in spec and "swagger" not in spec and "openapi" not in spec):
            continue
        for pt in parse_spec(spec, s.origin):
            if added >= MAX_POINTS:
                break
            before = len(s.points)
            _add(s, pt)
            added += len(s.points) - before
