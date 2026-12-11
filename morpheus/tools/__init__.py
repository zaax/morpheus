"""Native tool registry."""
from __future__ import annotations

import importlib
from types import ModuleType

TOOLS: dict[str, str] = {
    "hypnus.discover": "discover",
    "nmap.scan": "nmap_scan",
    "acunetix.scan": "acunetix",
    "nuclei.scan": "nuclei_scan",
    "http.probe": "http_probe",
    "artex.run": "artex",
    "tls.scan": "tls_scan",
    "dns.audit": "dns_audit",
    "takeover.check": "takeover_check",
    "content.discovery": "content_discovery",
    "web.screenshot": "web_screenshot",
    "waf.detect": "waf_detect",
    "scope.enrich": "scope_enrich",
    "web.audit": "web_audit",
}


def module_name(slug: str) -> str:
    return f"morpheus.tools.{TOOLS[slug]}"


def load(slug: str) -> ModuleType:
    if slug not in TOOLS:
        raise KeyError(f"unknown tool '{slug}'")
    return importlib.import_module(module_name(slug))


def slugs() -> list[str]:
    return list(TOOLS)
