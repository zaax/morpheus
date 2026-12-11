"""GraphQL endpoint discovery and safe, read-only checks: introspection, IDE exposure and queries over GET."""
from __future__ import annotations

import json
import re
from urllib.parse import urlsplit

from ..scan import Scan, check

COMMON_PATHS = ("/graphql", "/api/graphql", "/graphql/v1", "/v1/graphql", "/query", "/api/gql", "/gql",
                "/graphql/console", "/graphiql", "/playground", "/index.php?graphql")
TYPENAME = '{"query":"{__typename}"}'
INTROSPECT = '{"query":"query{__schema{queryType{name}}}"}'
FIELDS = ('{"query":"query{__schema{queryType{fields{name args{name type{kind name ofType{kind name ofType{kind name}}}}}}}}"}')
SCALAR_ARG = {"String", "ID"}
IDE_MARKERS = re.compile(r"(?i)graphiql|graphql playground|GraphQLPlayground|apollo.{0,20}sandbox|embedded[- ]?sandbox|"
                         r"<title>\s*(?:graphi?ql|playground)")


def graphql_reply(text: str) -> dict | None:
    """Parsed body if it looks like a GraphQL reply (a data or errors member), else None."""
    try:
        d = json.loads(text)
    except (ValueError, TypeError):
        return None
    if isinstance(d, dict) and ("data" in d or "errors" in d):
        return d
    return None


def candidates(s: Scan) -> list[str]:
    o = s.origin
    urls = [o + p for p in COMMON_PATHS]
    for pt in s.points:
        if "graphql" in urlsplit(pt["url"]).path.lower() and pt["url"] not in urls:
            urls.append(pt["url"])
    for r, _ in s.pages:
        u = r.final_url.split("#")[0].split("?")[0]
        if "graphql" in urlsplit(u).path.lower() and u not in urls:
            urls.append(u)
    return urls


def _named(t: dict) -> str:
    """Unwrap NON_NULL/LIST wrappers to the underlying named type."""
    while isinstance(t, dict) and t.get("name") is None and t.get("ofType"):
        t = t["ofType"]
    return (t or {}).get("name") or ""


def query_fields(schema: dict) -> list[tuple[str, dict]]:
    """(field name, {arg: scalar-ness}) for root query fields that take a String/ID argument."""
    out = []
    fields = (((schema.get("data") or {}).get("__schema") or {}).get("queryType") or {}).get("fields") or []
    for f in fields:
        args = {a["name"]: _named(a.get("type", {})) for a in (f.get("args") or [])}
        if any(t in SCALAR_ARG for t in args.values()):
            out.append((f["name"], args))
    return out


def enumerate_fields(s: Scan, url: str, hdr: dict) -> None:
    """Introspect root query fields and register each String/ID argument as a probe point (SQLi, SSTI, etc.)."""
    fr = s.c.request("POST", url, headers=hdr, data=FIELDS)
    schema = graphql_reply(fr.text)
    if not schema:
        return
    for field, args in query_fields(schema)[:8]:
        fields = {a: "1" for a in args}
        names = [a for a, t in args.items() if t in SCALAR_ARG]
        s.points.append({"method": "POST", "url": url, "fields": fields, "names": names, "baseline": None, "graphql": field})


@check("graphql_introspection", "graphql_csrf", "graphql_ide", active=True)
def graphql(s: Scan) -> None:
    hdr = {"Content-Type": "application/json", "Accept": "application/json"}
    endpoint = None
    for u in candidates(s):
        if not s.c.in_scope(u):
            continue
        r = s.c.request("POST", u, headers=hdr, data=TYPENAME)
        if not r.status or r.status >= 500:
            continue
        d = graphql_reply(r.text)
        if d and (("data" in d and isinstance(d["data"], dict) and d["data"].get("__typename"))
                  or ("errors" in d and "data" in d)):
            endpoint = (u, r)
            break
    if not endpoint:
        s.na(("graphql_introspection", "graphql_csrf", "graphql_ide"), "no GraphQL endpoint found")
        return
    u, _ = endpoint

    ir = s.c.request("POST", u, headers=hdr, data=INTROSPECT)
    schema = graphql_reply(ir.text)
    if schema and isinstance(schema.get("data"), dict) and (schema["data"].get("__schema") or {}).get("queryType"):
        s.put("graphql_introspection", "fail", u, "The GraphQL endpoint answers introspection queries, exposing its full schema.",
              [("Endpoint", u), ("Query type", schema["data"]["__schema"]["queryType"].get("name"))], ir.evidence(300))
        enumerate_fields(s, u, hdr)
    else:
        s.put("graphql_introspection", "pass", u, "The GraphQL endpoint does not answer introspection queries.", [("Endpoint", u)])

    gr = s.c.get(u + ("&" if "?" in u else "?") + "query=%7B__typename%7D")
    gd = graphql_reply(gr.text)
    if gr.status and gd and isinstance(gd.get("data"), dict) and gd["data"].get("__typename"):
        s.put("graphql_csrf", "fail", gr.url, "The GraphQL endpoint executes queries sent as a GET request, which is open to "
              "cross-site request forgery.", [("Endpoint", u), ("Request", "GET ?query={__typename}")], gr.evidence(200))
    else:
        s.put("graphql_csrf", "pass", u, "The GraphQL endpoint does not execute queries over GET.", [("Endpoint", u)])

    hr = s.c.get(u, headers={"Accept": "text/html"})
    if hr.status == 200 and hr.is_html and IDE_MARKERS.search(hr.text):
        s.put("graphql_ide", "fail", hr.url, "A GraphQL web IDE (GraphiQL or Playground) is served in production.",
              [("Endpoint", u)], hr.evidence(0))
    else:
        s.put("graphql_ide", "pass", u, "No GraphQL web IDE is served at the endpoint.", [("Endpoint", u)])
