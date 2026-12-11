"""Check registry and runner."""
from __future__ import annotations

from .. import crawl
from ..client import BudgetExceeded
from ..scan import CHECKS, Result, Scan
from . import (access, api, blindxss, components, cookies, cors, disclosure, dom, exposure, graphql, headers, headless,
               injection, jwt, methods, oob, osv, redirects, transport, xss)

# Run order: later steps read the pages, scripts, parameters and results of earlier ones.
STEPS = (
    api.api_discovery,
    headers.security_headers,
    cookies.cookies,
    transport.page_content,
    transport.plain_http,
    disclosure.error_pages,
    exposure.files,
    exposure.directories,
    exposure.robots,
    exposure.security_txt,
    exposure.scripts,
    components.libraries,
    jwt.tokens,
    methods.methods,
    cors.cors,
    graphql.graphql,
    headers.url_override,
    disclosure.api_errors,
    injection.hidden_parameters,
    injection.parameters,
    injection.xxe,
    redirects.open_redirect,
    headers.host_header,
    injection.crlf,
    access.broken_access,
    access.idor,
    xss.reflection,
    dom.dom,
    osv.osv,
    headless.dom_xss,
    oob.oob,
    blindxss.blind_xss,
)


def audit(s: Scan) -> dict[str, Result]:
    active = s.p["active"]
    if not active:
        s.na([k for k, v in CHECKS.items() if v["active"]], "active probes off")
    try:
        for step in (crawl.fetch_base, crawl.crawl) + tuple(st for st in STEPS if active or not st.active):
            step(s)
            if s.base is None or s.base.status == 0:
                break
    except BudgetExceeded as e:
        s.ctx.log(f"  {s.root}: {e}; remaining checks not applicable")
        s.na(CHECKS, str(e))
    s.na(CHECKS, "not reached")
    return s.results
