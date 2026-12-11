"""Capabilities reported in the heartbeat."""
from __future__ import annotations

import logging
import platform
import threading
import time

import requests

from . import VERSION_STRING, bins, tools
from .artex_client import ArtexClient, ArtexError
from .config import Settings

log = logging.getLogger("morpheus.caps")


def acunetix_check(s: Settings) -> dict:
    if not s.acunetix_url or not s.acunetix_api_key:
        return {"available": False, "error": "not configured"}
    import urllib3
    from .pinning import PinError, pinned_session
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    try:
        sess = pinned_session(s.acunetix_url)
    except PinError as e:
        return {"available": False, "error": str(e)}
    try:
        r = sess.get(f"{s.acunetix_url}/api/v1/me", headers={"X-Auth": s.acunetix_api_key}, timeout=(4, 10),
                     allow_redirects=False)
    except requests.exceptions.SSLError:
        return {"available": False, "error": "TLS certificate does not match ACUNETIX_CERT_SHA256"}
    except requests.RequestException as e:
        return {"available": False, "error": f"unreachable ({type(e).__name__})"}
    if r.status_code == 200:
        return {"available": True}
    return {"available": False, "error": f"HTTP {r.status_code}"}


def artex_check(s: Settings) -> dict:
    if not s.artex_password:
        return {"available": False, "llm_profiles": [], "error": "not configured"}
    c = ArtexClient(s.artex_url, s.artex_password, s.artex_username)
    if not c.health():
        return {"available": False, "llm_profiles": [], "error": "unreachable"}
    try:
        profiles = c.profiles()
    except ArtexError as e:
        return {"available": False, "llm_profiles": [], "error": str(e)[:200]}
    return {"available": True, "llm_profiles": [
        {"id": str(p.get("id")), "name": p.get("name"), "model": p.get("model")} for p in profiles]}


class Capabilities:
    def __init__(self, s: Settings, artex_ttl: int = 600, acunetix_ttl: int = 300):
        self.s = s
        self._lock = threading.Lock()
        self._cache: dict[str, tuple[float, dict]] = {}
        self.ttl = {"artex": artex_ttl, "acunetix": acunetix_ttl}
        self.update_status: dict | None = None

    def _get(self, key: str, fn) -> dict:
        now = time.time()
        with self._lock:
            hit = self._cache.get(key)
            if hit and now - hit[0] < self.ttl[key]:
                return hit[1]
        try:
            val = fn(self.s)
        except Exception as e:
            log.warning("%s capability check failed: %s", key, e)
            val = {"available": False, "error": type(e).__name__}
        with self._lock:
            self._cache[key] = (now, val)
        return val

    def tools(self) -> list[str]:
        """Tool slugs whose required binaries / services exist."""
        need = {"hypnus.discover": ["subfinder", "dnsx"], "nmap.scan": ["nmap"], "nuclei.scan": ["nuclei"],
                "http.probe": ["httpx"], "acunetix.scan": [], "artex.run": [], "tls.scan": ["tlsx"],
                "dns.audit": ["dnsx"], "takeover.check": ["nuclei"], "content.discovery": ["ffuf"],
                "web.screenshot": ["httpx"], "waf.detect": ["httpx"],
                "scope.enrich": ["dnsx", "httpx"], "web.audit": []}
        out = []
        for slug in tools.slugs():
            if all(bins.find(b) for b in need.get(slug, [])):
                if slug == "acunetix.scan" and not (self.s.acunetix_url and self.s.acunetix_api_key):
                    continue
                if slug == "artex.run" and not self.s.artex_password:
                    continue
                if slug == "web.screenshot" and not bins.find_chrome():
                    continue
                out.append(slug)
        return out

    def shell(self) -> bool:
        """Shell/script jobs are only claimed when they can run (sandboxed, or explicitly allowed unsandboxed)."""
        from . import sandbox

        return bool(self.s.shell_jobs) and (sandbox.available() or sandbox.unsandboxed_allowed())

    def snapshot(self) -> dict:
        caps = {
            "tools": self.tools(),
            "shell": self.shell(),
            "version": VERSION_STRING,
            "platform": f"{platform.system()} {platform.release()} {platform.machine()}",
            "binaries": {**{b: bool(bins.find(b)) for b in bins.KNOWN}, "chrome": bool(bins.find_chrome())},
            "artex": self._get("artex", artex_check),
            "acunetix": self._get("acunetix", acunetix_check),
        }
        if self.update_status:
            caps["update_status"] = self.update_status
        return caps
