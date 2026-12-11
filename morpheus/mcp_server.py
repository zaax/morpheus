"""MCP server (stdio) for writing pentest reports with Claude."""
from __future__ import annotations

import os
from typing import Any

import requests

from .api import envelope

TIMEOUT = (5, 60)


class HackerApi:
    def __init__(self, base_url: str, api_key: str, user_key: str):
        if not base_url or not api_key or not user_key:
            missing = [n for n, v in (("HACKER_API_URL", base_url), ("HACKER_API_KEY", api_key),
                                      ("HACKER_USER_KEY", user_key)) if not v]
            raise RuntimeError("missing config: " + ", ".join(missing))
        self.base_url = base_url.rstrip("/")
        self.session = requests.Session()
        # No X-Server-Type: the API stores that header as the server's description
        self.session.headers.update({
            "Content-Type": "application/json",
            "Accept": "application/json",
            "X-Api-Key": api_key,
            "X-User-Key": user_key,
            "User-Agent": "morpheus-mcp",
        })

    def post(self, path: str, payload: dict | None = None) -> Any:
        r = self.session.post(f"{self.base_url}/{path.lstrip('/')}", data=envelope(payload or {}), timeout=TIMEOUT,
                              allow_redirects=False)
        try:
            data = r.json()
        except ValueError:
            raise RuntimeError(f"HTTP {r.status_code}: {r.text[:300]}")
        if r.status_code >= 400 or (isinstance(data, dict) and data.get("error")):
            msg = data.get("error") if isinstance(data, dict) else str(data)
            if r.status_code == 401:
                msg = f"{msg} (user keys expire after 3 days: copy a fresh one from the dashboard Settings page)"
            raise RuntimeError(f"HTTP {r.status_code}: {msg}")
        return data


def api_from_env() -> HackerApi:
    try:  # URL and server key can come from the Morpheus .env
        from .config import load_env
        load_env()
    except Exception:
        pass
    env = os.environ.get
    return HackerApi(
        env("HACKER_API_URL") or env("MORPHEUS_API_URL") or "",
        env("HACKER_API_KEY") or env("MORPHEUS_API_KEY") or "",
        env("HACKER_USER_KEY") or "",
    )


SECTIONS = ("summary", "scope", "approach", "conclusion", "recommendations")

INSTRUCTIONS = """Pentest report writing for the Hypnus dashboard.
Workflow: list_projects -> get_report_context(project_id) -> write -> set_report_bulk (or set_report_section /
set_report_item one by one).
Context: every checklist item has a catalog `key` (null = custom), `use_template`, status, risk, the tester's
findings_html, linked assets and any stored report_text per language. catalog[key].texts.en/nl hold the catalog
template texts (title, test, description, impact, recommendation, passed). project.report_language is the language
to write in unless the user says otherwise.
Per issue item write title, description, impact, recommendation, evidence: start from the catalog texts when
use_template is true, make them specific with the findings, never invent facts; write them yourself for custom items.
Evidence summarizes the findings HTML (keep exact technical values, redact secrets). Item fields are HTML (<p>, <ul>,
<code>, <pre>, <table>), title is plain text. Report sections (summary = management summary, scope, approach =
methodology, conclusion, recommendations) are plain text with blank lines between paragraphs; the summary is for
management, items are technical. Status: issue = vulnerable, passed = tested OK, pending/open = not tested.
Everything set_report_* and set_item_text store is a draft: the tester reviews and accepts it on the Report page."""


def build_server(api: HackerApi | None = None):
    from mcp.server.mcpserver import MCPServer
    from mcp.server.mcpserver.exceptions import ToolError

    state: dict[str, HackerApi] = {}

    def call(path: str, payload: dict | None = None) -> Any:
        # ToolError: the client (Claude) sees the API's message, not a generic failure
        try:
            if "api" not in state:
                state["api"] = api or api_from_env()
            return state["api"].post(path, payload)
        except (RuntimeError, requests.RequestException) as e:
            raise ToolError(str(e)) from e

    server = MCPServer("hacker", instructions=INSTRUCTIONS)

    @server.tool()
    def list_projects() -> list[dict]:
        """Projects you can access: id and name."""
        projects = call("hacker/projectList")
        return [{"id": int(p["id"]), "name": p.get("name"), "status": p.get("status")} for p in projects]

    @server.tool()
    def get_report_context(project_id: int) -> dict:
        """Everything needed to write the report of one project: project (incl. report_language), scope (in/out of
        scope assets, scan runs), asset summary, checklists with items (id, item_id, key, use_template, category,
        title, status, risk, findings_html, linked assets, report_text, pending draft), catalog texts per key
        (catalog[key].texts.en / .nl), the current report sections and pending section drafts."""
        return call(f"hacker/reportContext/{int(project_id)}")

    @server.tool()
    def set_report_section(project_id: int, field: str, text: str) -> dict:
        """Draft one report section of the project. field: summary (management summary), scope, approach
        (methodology), conclusion or recommendations. Plain text, paragraphs separated by blank lines.
        Returns the drafted text and the current one; the tester accepts it on the Report page."""
        return call("hacker/updateReportText",
                    {"project_id": int(project_id), "field": field, "text": text})

    @server.tool()
    def set_report_item(checklist_id: int, item: str, lang: str, title: str | None = None,
                        description: str | None = None, impact: str | None = None,
                        recommendation: str | None = None, evidence: str | None = None,
                        use_template: bool | None = None, clear: bool = False) -> dict:
        """Draft the report texts of one checklist item in language lang ("en" or "nl"). item is the item's
        numeric `id` (or `item_id`) from get_report_context. Fields left out keep what the draft has; "" empties a
        field. HTML (sanitized server-side) except title. clear=true drafts dropping this language's text.
        Once accepted these texts override the template text in the report; the tester's findings stay untouched."""
        payload: dict[str, Any] = {"checklist_id": int(checklist_id), "item": str(item)}
        for name, value in (("title", title), ("description", description), ("impact", impact),
                            ("recommendation", recommendation), ("evidence", evidence),
                            ("use_template", use_template)):
            if value is not None:
                payload[name] = value
        if clear:
            payload["clear"] = True
        return call("hacker/setReport", {"lang": lang, "items": [payload]})

    @server.tool()
    def set_report_bulk(project_id: int, lang: str, sections: dict[str, str] | None = None,
                        items: list[dict] | None = None) -> dict:
        """Store a complete report draft in one call (reviewed on the Report page). lang: "en" or "nl" (accepting
        sections makes it the project's report language). sections: {"summary", "scope", "approach", "conclusion", "recommendations"} plain text.
        items: [{"checklist_id", "item" (numeric id), "title", "description", "impact", "recommendation",
        "evidence", optional "use_template": bool, "clear": bool}]. Returns what was stored and per item errors."""
        return call("hacker/setReport", {"project_id": int(project_id), "lang": lang,
                                         "sections": sections or {}, "items": items or []})

    @server.tool()
    def set_item_text(checklist_id: int, item_id: str, html: str, lang: str | None = None) -> dict:
        """Draft the evidence text (HTML) of one checklist item, in lang ("en"/"nl", default the project's report
        language). Same draft layer as set_report_item: the tester's own findings are never overwritten, the
        tester accepts or discards the draft on the Report page. item_id is the item's numeric `id` or `item_id`."""
        payload: dict[str, Any] = {"items": [{"checklist_id": int(checklist_id), "item": str(item_id),
                                              "evidence": html}]}
        if lang:
            payload["lang"] = lang
        return call("hacker/setReport", payload)

    return server


def main() -> int:
    try:
        import mcp  # noqa: F401
    except ImportError:
        import sys
        print("morpheus mcp needs the mcp package: uv run --with mcp morpheus mcp", file=sys.stderr)
        return 1
    build_server().run("stdio")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
