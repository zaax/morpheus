"""acunetix.scan - Acunetix scan -> findingsUpsert (key acunetix:<vt_id>:<affects_url>)."""
from __future__ import annotations

import os
import sys
import time
import warnings
from urllib.parse import urlsplit

import requests

from ..config import env_int
from ..pinning import PinError, pinned_session
from ..redact import redact_http
from ..targets import policy_for
from ..validate import ValidationError, as_int, choice, explicit_scope, target_url
from . import parsers
from .base import ToolContext, run_cli
from .acunetix_profiles import ProfileResolver
from .findings_policy import FindingFilter, classify, validate_common

SLUG = "acunetix.scan"
DESCRIPTION = "Acunetix web application scan -> findings (checklist 'Hypnus – acunetix – <host>')"
PARAMS = {"url": "https://... target",
          "profile": "deprecated: full|high_risk|xss|sqli|crawl (default: derived from min_severity + categories)",
          "credentials": "optional 'user:pass' for automatic login", "max_minutes": "optional scan time limit",
          "min_severity": "scan + import threshold (default low)", "categories": "what to test (§9), [] = all",
          "scope": "optional explicit IPs/CIDRs (private addresses are only scanned when in scope)"}
RESUMABLE = True

SEV_MAP = {4: "critical", 3: "high", 2: "medium", 1: "low", 0: "info"}
TERMINAL = {"completed", "failed", "aborted"}
UNREACHABLE_LIMIT = 600


class AcxUnreachable(Exception):
    pass


class AcxError(Exception):
    def __init__(self, msg: str, status: int | None = None):
        super().__init__(msg)
        self.status = status


class Acunetix:
    def __init__(self, base: str | None = None, key: str | None = None):
        self.base = (base or os.environ.get("ACUNETIX_URL") or "").rstrip("/")
        self.key = key or os.environ.get("ACUNETIX_API_KEY") or ""
        if not self.base or not self.key:
            raise AcxError("Acunetix not configured: set ACUNETIX_URL and ACUNETIX_API_KEY in .env")
        try:  # self-signed certificate: pinned by its SHA-256 fingerprint (ACUNETIX_CERT_SHA256)
            self.s = pinned_session(self.base)
        except PinError as e:
            raise AcxError(f"Acunetix TLS: {e}") from None
        self.s.headers.update({"X-Auth": self.key, "Content-Type": "application/json", "Accept": "application/json"})
        warnings.filterwarnings("ignore", message="Unverified HTTPS request")
        try:
            import urllib3
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        except Exception:
            pass

    def req(self, method: str, path: str, json_body: dict | None = None, raw: bool = False):
        url = f"{self.base}/api/v1/{path.lstrip('/')}"
        try:
            r = self.s.request(method, url, json=json_body, timeout=(5, 30), allow_redirects=False)
        except requests.RequestException as e:
            raise AcxUnreachable(f"{type(e).__name__}: {e}") from None
        if r.status_code >= 500:
            raise AcxUnreachable(f"HTTP {r.status_code}")
        if r.status_code >= 400:
            raise AcxError(f"{method} {path}: HTTP {r.status_code}: {r.text[:200]}", r.status_code)
        if raw:
            return r.text
        if not r.content:
            return {}
        try:
            return r.json()
        except ValueError:
            return {}

    def me(self) -> dict:
        return self.req("GET", "me")

    def checks_json(self) -> dict:
        """The check tree the Acunetix UI uses (static file next to the API)."""
        try:
            r = self.s.get(f"{self.base}/checks.json", timeout=(5, 60), allow_redirects=False)
        except requests.RequestException as e:
            raise AcxUnreachable(f"{type(e).__name__}: {e}") from None
        if r.status_code != 200:
            raise AcxError(f"GET /checks.json: HTTP {r.status_code}", r.status_code)
        return r.json()

    def create_target(self, address: str, description: str) -> str:
        res = self.req("POST", "targets", {"address": address, "description": description, "type": "default",
                                           "criticality": 10})
        tid = res.get("target_id")
        if not tid:
            raise AcxError("target creation returned no target_id")
        return tid

    def configure_login(self, target_id: str, credentials: str) -> None:
        user, pw = credentials.split(":", 1)
        self.req("PATCH", f"targets/{target_id}/configuration",
                 {"login": {"kind": "automatic", "credentials": {"enabled": True, "username": user, "password": pw}}})

    def start_scan(self, target_id: str, profile_id: str, max_minutes: int | None) -> str:
        res = self.req("POST", "scans", {
            "target_id": target_id,
            "profile_id": profile_id,
            "report_template_id": "11111111-1111-1111-1111-111111111111",
            "schedule": {"disable": False, "time_sensitive": False, "start_date": None, "triggerable": False},
            "max_scan_time": int(max_minutes or 0),
            "incremental": False,
        })
        sid = res.get("scan_id")
        if not sid:
            raise AcxError("scan creation returned no scan_id")
        return sid

    def scan(self, scan_id: str) -> dict:
        return self.req("GET", f"scans/{scan_id}")

    def abort(self, scan_id: str) -> None:
        try:
            self.req("POST", f"scans/{scan_id}/abort")
        except AcxError as e:
            if e.status not in (404, 409):  # already finished / gone
                raise

    def vulns(self, scan_id: str, session_id: str, limit: int = 100) -> list[dict]:
        out: list[dict] = []
        cursor: str | int = 0
        for _ in range(500):
            res = self.req("GET", f"scans/{scan_id}/results/{session_id}/vulnerabilities?c={cursor}&l={limit}")
            items = res.get("vulnerabilities") or []
            out.extend(items)
            if len(items) < limit:
                break
            nxt = (res.get("pagination") or {}).get("next_cursor")
            if nxt not in (None, "") and nxt != cursor:
                cursor = nxt
            elif isinstance(cursor, int):
                cursor += limit
            else:
                break
        return out

    def vuln_details(self, scan_id: str, session_id: str, vuln_id: str) -> dict:
        return self.req("GET", f"scans/{scan_id}/results/{session_id}/vulnerabilities/{vuln_id}")

    def http_response(self, scan_id: str, session_id: str, vuln_id: str) -> str | None:
        try:
            return self.req("GET", f"scans/{scan_id}/results/{session_id}/vulnerabilities/{vuln_id}/http_response",
                            raw=True)
        except (AcxError, AcxUnreachable):
            return None


def validate(params: dict) -> dict:
    url = target_url(params.get("url") or params.get("target"), "url")
    profile = params.get("profile")
    profile = choice(profile, "profile", ("full", "high_risk", "xss", "sqli", "crawl")) if profile else None
    creds = params.get("credentials") or None
    if creds is not None:
        if not isinstance(creds, str) or ":" not in creds or len(creds) > 512 or "\n" in creds:
            raise ValidationError("credentials: expected 'user:pass'")
    max_minutes = as_int(params.get("max_minutes"), "max_minutes", 1, 7 * 1440, 0) or None
    common = validate_common(params)
    return {"url": url, "profile": profile, "credentials": creds, "max_minutes": max_minutes,
            "scope": explicit_scope(params.get("scope")), **common}


def default_timeout(params: dict) -> int:
    mm = (params or {}).get("max_minutes")
    try:
        return int(mm) * 60 + 1800 if mm else 24 * 3600
    except (TypeError, ValueError):
        return 24 * 3600


def severity_of(v: dict) -> str:
    try:
        return SEV_MAP.get(int(v.get("severity", 0)), "info")
    except (TypeError, ValueError):
        return parsers.norm_severity(v.get("severity"))


def build_finding(d: dict, response: str | None, target: str | None = None) -> dict:
    esc = parsers.esc
    sev = severity_of(d)
    url = d.get("affects_url") or ""
    rows = [("Vulnerability", d.get("vt_name")), ("Severity", parsers.SEVERITY_LABEL[sev]),
            ("CVSS", d.get("cvss_score")), ("URL", url), ("Parameter", d.get("affects_detail"))]
    html = ["<table>" + "".join(f"<tr><th>{esc(k)}</th><td>{esc(v)}</td></tr>" for k, v in rows if v not in (None, ""))
            + "</table>"]
    for label, key in (("Description", "description"), ("Impact", "impact"), ("Details", "details"),
                       ("Recommendation", "recommendation")):
        if d.get(key):
            html.append(f"<p><strong>{label}:</strong></p><p>{esc(d[key])}</p>")
    refs = [r for r in d.get("references") or [] if isinstance(r, dict) and r.get("href")]
    if refs:
        html.append("<p><strong>References:</strong></p><ul>" + "".join(
            f'<li><a href="{esc(r["href"])}" rel="noopener noreferrer">{esc(r.get("rel") or r["href"])}</a></li>'
            for r in refs[:20]) + "</ul>")
    ev = []
    if d.get("request"):
        ev.append("<p><strong>Request:</strong></p><pre>" + esc(redact_http(str(d["request"]))[:4000]) + "</pre>")
    if response:
        ev.append("<p><strong>Response (truncated):</strong></p><pre>" + esc(redact_http(response)[:3000]) + "</pre>")
    return {
        "key": f"acunetix:{d.get('vt_id') or d.get('vt_name')}:{url}",
        "scanner": "acunetix",
        "title": str(d.get("vt_name") or "Unknown vulnerability")[:250],
        "severity": sev,
        "description_html": "\n".join(html),
        "evidence_html": "\n".join(ev) or None,
        "risk": parsers.risk(sev, d.get("cvss_score")),
        "asset_refs": parsers.url_refs(url) or parsers.url_refs(target or ""),
        "status": "pending",
    }


def run(ctx: ToolContext, client: Acunetix | None = None, sleep=time.sleep) -> int:
    p = ctx.params
    acx = client or Acunetix()
    host = urlsplit(p["url"]).hostname or p["url"]
    checklist = f"Hypnus – acunetix – {host}"
    poll = env_int("ACUNETIX_POLL_INTERVAL", 30)
    flt = FindingFilter(p["min_severity"], p["categories"])
    processed: set[str] = set()

    scan_id = ctx.state.get("scan_id")
    if scan_id:
        try:
            acx.scan(scan_id)
            ctx.log(f"resuming existing Acunetix scan {scan_id}")
        except AcxError as e:
            ctx.log(f"previous scan {scan_id} not found ({e}); starting a new one")
            scan_id = None
    if not scan_id:
        why, _ = policy_for([p["url"]], p.get("scope")).host_reason(host)
        if why:
            ctx.log(f"[scope] refused: {why}")
            return 2
        ctx.log(f"Acunetix scan: {p['url']} min_severity={p['min_severity']} "
                f"categories={','.join(p['categories']) or 'all'} credentials={'yes' if p['credentials'] else 'no'}"
                + (f" max_minutes={p['max_minutes']}" if p["max_minutes"] else ""))
        prof = ProfileResolver(acx, log=ctx.log).resolve(p["min_severity"], p["categories"], p["profile"])
        ctx.log(f"+ scanning profile: {prof['label']} [{prof['profile_id']}]")
        target_id = acx.create_target(p["url"], f"Hypnus scan (job {ctx.job_id}) - {p['url']}")
        ctx.log(f"+ target {target_id}")
        if p["credentials"]:
            acx.configure_login(target_id, p["credentials"])
            ctx.log("+ login credentials configured")
        scan_id = acx.start_scan(target_id, prof["profile_id"], p["max_minutes"])
        ctx.save_state(scan_id=scan_id, target_id=target_id, started_at=time.time(), profile_id=prof["profile_id"],
                       profile_label=prof["label"])
        ctx.log(f"+ scan {scan_id} started")

    started = float(ctx.state.get("started_at") or time.time())
    last_ok = time.monotonic()
    last_status = None
    we_aborted = False
    while True:
        ctx.check_stop()
        try:
            info = acx.scan(scan_id)
            last_ok = time.monotonic()
        except AcxUnreachable as e:
            down = time.monotonic() - last_ok
            ctx.log(f"[warn] Acunetix unreachable for {int(down)}s: {e}")
            if down > UNREACHABLE_LIMIT:
                ctx.log("Acunetix unreachable for more than 10 minutes - giving up (scan keeps running in Acunetix)")
                return 1
            sleep(poll)
            continue
        sess = info.get("current_session") or {}
        status = sess.get("status") or "unknown"
        session_id = sess.get("scan_session_id")
        counts = sess.get("severity_counts") or {}
        prog = sess.get("progress")
        if status != last_status:
            ctx.log(f"status: {status}")
            last_status = status
        if session_id:
            try:
                new = process_vulns(ctx, acx, scan_id, session_id, processed, flt, checklist, p["url"])
                if new:
                    ctx.log(f"+ {new} finding(s) imported")
            except AcxUnreachable as e:
                ctx.log(f"[warn] could not fetch vulnerabilities: {e}")
        pc = {**flt.counts(), **{f"acx_{k}": v for k, v in counts.items() if v}}
        ctx.progress("scan", prog if isinstance(prog, (int, float)) else None, f"Acunetix {status}", pc)
        if status in TERMINAL:
            break
        if p["max_minutes"] and time.time() - started > p["max_minutes"] * 60 + 120:
            ctx.log(f"max_minutes ({p['max_minutes']}) reached - aborting scan")
            acx.abort(scan_id)
            we_aborted = True
            p = {**p, "max_minutes": None}  # wait for the abort to complete
        sleep(poll)
    c = flt.counts()
    ctx.log(f"scan {status}: {c['found']} found, {c['imported']} imported, {c['below_threshold']} below threshold")
    if status == "completed" or (status == "aborted" and we_aborted):
        return 0
    return 1


def process_vulns(ctx: ToolContext, acx: Acunetix, scan_id: str, session_id: str, processed: set[str],
                  flt: FindingFilter, checklist: str, target: str | None = None) -> int:
    batch = []
    for v in acx.vulns(scan_id, session_id):
        vid = v.get("vuln_id")
        if not vid or vid in processed:
            continue
        sev = severity_of(v)
        cats = classify(v.get("vt_name"), v.get("tags") or [])
        if not flt.accept(sev, cats):
            processed.add(vid)  # filtered: counted once, never imported
            continue
        try:
            d = acx.vuln_details(scan_id, session_id, vid)
        except (AcxError, AcxUnreachable) as e:
            flt.found -= 1  # retried next round
            flt.imported -= 1
            ctx.log(f"[warn] details for {vid} unavailable ({e}); will retry")
            continue
        d = {**v, **(d or {})}
        resp = acx.http_response(scan_id, session_id, vid) if d.get("request") else None
        batch.append((vid, build_finding(d, resp, target)))
    if batch:
        ctx.findings(checklist, [f for _, f in batch])
        for vid, _ in batch:  # only after the finding is handed to the worker's persistent outbox
            processed.add(vid)
    return len(batch)


def cleanup(ctx: ToolContext) -> None:
    scan_id = ctx.state.get("scan_id")
    if not scan_id:
        return
    try:
        Acunetix().abort(scan_id)
        print(f"[cleanup] Acunetix scan {scan_id} aborted", flush=True)
    except Exception as e:
        print(f"[cleanup] could not abort Acunetix scan {scan_id}: {e}", flush=True)


if __name__ == "__main__":
    run_cli(sys.modules[__name__])
