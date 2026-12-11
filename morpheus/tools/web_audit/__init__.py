"""web.audit - native web checks (headers, cookies, exposed files, simple active probes) -> pass/fail per catalog item."""
from __future__ import annotations

import re
import threading
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit

from ...config import env_str
from ...targets import policy_for
from ...validate import (Exclusions, ValidationError, as_int, as_list, explicit_scope, normalize_domain,
                         target_url, target_url_or_host)
from ..base import JobStopped, ToolContext
from ..common import checklist_name
from ..findings_policy import FindingFilter, classify, validate_common
from .checks import audit
from .client import Client, RateLimiter
from .findings import SCANNER, emit_assets, to_finding
from .scan import CHECKS, Scan

SLUG = "web.audit"
DESCRIPTION = "Native web checks: security headers, cookies, exposed files, CORS, methods and simple probes -> pass/fail per checklist item"
PARAMS = {"targets": "list of URLs or hosts (max 100)", "hosts": "extra in-scope hosts for redirects (*.example.com allowed)",
          "active": "send active probes: methods, CORS, redirects, host header, CRLF, reflection (default true)",
          "max_requests": "requests per target 50-3000 (default 600)", "concurrency": "targets in parallel 1-10 (default 3)",
          "rate": "requests per second per host 1-50 (default 10)", "host_timeout": "seconds per target 30-3600 (default 600)",
          "pages": "same-site pages to crawl 0-150 (default 40)", "max_params": "parameters to probe 0-100 (default 48)", "min_severity": "info|low|medium|high|critical (default low)",
          "osv": "query api.osv.dev online for CVEs of exact-version detected components (default true)",
          "dom_xss": "opt-in: confirm DOM XSS by driving pages in headless Chromium (default false)",
          "oob": "opt-in: out-of-band SSRF, blind command injection and blind XXE via interactsh (default false)",
          "blind_xss": "opt-in: plant ezXSS blind-XSS payloads (default false; needs ezxss_domain)",
          "ezxss_domain": "ezXSS instance domain for blind_xss (default from MORPHEUS_EZXSS_DOMAIN)",
          "auth_type": "authenticated scan: form | bearer | basic | cookie | header (default none)",
          "login_url": "auth_type=form: URL of the login form (CSRF hidden tokens are carried)",
          "username": "auth_type=form/basic: user name", "password": "auth_type=form/basic: password (secret, never logged or shown)",
          "username_field": "auth_type=form: login form field for the user name (default username)",
          "password_field": "auth_type=form: login form field for the password (default password)",
          "auth_extra": "auth_type=form: extra login fields as k=v&k2=v2 or an object",
          "success_marker": "auth_type=form: a string present only when logged in (enables re-login on expiry)",
          "token": "auth_type=bearer: the bearer token (secret)", "cookie": "auth_type=cookie: a Cookie header string (secret)",
          "auth_header": "auth_type=header: an arbitrary request header as Name: value (secret)",
          "categories": "finding categories", "exclude": "optional hosts", "scope": "optional explicit IPs/CIDRs"}
RESUMABLE = False


def _auth_extra(v) -> dict:
    if isinstance(v, dict):
        return {str(k): str(x) for k, x in v.items()}
    out: dict[str, str] = {}
    for part in str(v or "").split("&"):
        k, _, val = part.partition("=")
        if k.strip():
            out[k.strip()] = val
    return out


def _str(params: dict, key: str) -> str:
    return str(params.get(key) or "").strip()


def validate_auth(params: dict) -> dict | None:
    from ...validate import choice
    at = _str(params, "auth_type").lower()
    if not at:
        return None
    at = choice(at, "auth_type", ("form", "bearer", "basic", "cookie", "header"))
    cfg: dict = {"auth_type": at}
    if at == "form":
        login = _str(params, "login_url")
        if not login:
            raise ValidationError("login_url: required for auth_type=form")
        if not re.match(r"^https?://", login):
            login = f"https://{login}"
        cfg["login_url"] = target_url(login, "login_url")
        cfg["username"], cfg["password"] = _str(params, "username"), str(params.get("password") or "")
        if not cfg["username"] or not cfg["password"]:
            raise ValidationError("username and password: required for auth_type=form")
        cfg["username_field"] = _str(params, "username_field")
        cfg["password_field"] = _str(params, "password_field")
        cfg["success_marker"] = str(params.get("success_marker") or "").strip()
        cfg["extra"] = _auth_extra(params.get("auth_extra"))
    elif at == "bearer":
        cfg["token"] = str(params.get("token") or "").strip()
        if not cfg["token"]:
            raise ValidationError("token: required for auth_type=bearer")
    elif at == "basic":
        cfg["username"], cfg["password"] = _str(params, "username"), str(params.get("password") or "")
        if not cfg["username"]:
            raise ValidationError("username and password: required for auth_type=basic")
    elif at == "cookie":
        cfg["cookie"] = str(params.get("cookie") or "").strip()
        if not cfg["cookie"]:
            raise ValidationError("cookie: required for auth_type=cookie")
    elif at == "header":
        raw = str(params.get("auth_header") or "").strip()
        name, sep, val = raw.partition(":")
        if not sep or not name.strip():
            raise ValidationError("auth_header: required for auth_type=header as 'Name: value'")
        cfg["header_name"], cfg["header_value"] = name.strip(), val.strip()
    return cfg


def _bool(v, default: bool) -> bool:
    if v is None or v == "":
        return default
    return v if isinstance(v, bool) else str(v).strip().lower() in ("1", "true", "yes", "on")


def _host_pattern(v, i: int) -> str:
    s = str(v or "").strip().lower().rstrip(".")
    if s.startswith("*."):
        return "*." + normalize_domain(s[2:], f"hosts[{i}]")
    return target_url_or_host(s, f"hosts[{i}]")


def validate(params: dict) -> dict:
    roots = []
    for i, t in enumerate(as_list(params.get("targets"), "targets", 100)):
        v = target_url_or_host(t, f"targets[{i}]")
        if not re.match(r"^https?://", v):
            v = f"https://{v}" if ":" not in v else f"https://[{v}]"
        parts = urlsplit(v)
        roots.append(v.rstrip("/") if parts.path in ("", "/") and not parts.query else v)
    if not roots:
        raise ValidationError("targets: at least one URL or host required")
    hosts = [_host_pattern(h, i) for i, h in enumerate(as_list(params.get("hosts"), "hosts", 200))]
    excl = [str(x) for x in as_list(params.get("exclude"), "exclude", 1000)]
    Exclusions(excl)
    return {"targets": list(dict.fromkeys(roots)), "hosts": hosts, "active": _bool(params.get("active"), True),
            "max_requests": as_int(params.get("max_requests"), "max_requests", 50, 3000, 600),
            "concurrency": as_int(params.get("concurrency"), "concurrency", 1, 10, 3),
            "rate": as_int(params.get("rate"), "rate", 1, 50, 10),
            "host_timeout": as_int(params.get("host_timeout"), "host_timeout", 30, 3600, 600),
            "pages": as_int(params.get("pages"), "pages", 0, 150, 40),
            "max_params": as_int(params.get("max_params"), "max_params", 0, 100, 48),
            "osv": _bool(params.get("osv"), True), "exclude": excl,
            "dom_xss": _bool(params.get("dom_xss"), False), "oob": _bool(params.get("oob"), False),
            "blind_xss": _bool(params.get("blind_xss"), False),
            "ezxss_domain": str(params.get("ezxss_domain") or env_str("MORPHEUS_EZXSS_DOMAIN", "")).strip(),
            "auth": validate_auth(params),
            "scope": explicit_scope(params.get("scope")), **validate_common(params)}


def default_timeout(params: dict) -> int:
    try:
        n = len(as_list(params.get("targets"), "targets", 100)) or 1
        conc = max(1, min(10, int(params.get("concurrency") or 3)))
        per = max(30, min(3600, int(params.get("host_timeout") or 600)))
    except (TypeError, ValueError, ValidationError):
        return 3600
    return min(6 * 3600, -(-n // conc) * per + 300)


def run(ctx: ToolContext) -> int:
    p = ctx.params
    excl = Exclusions(p["exclude"])
    roots = [r for r in p["targets"] if not excl.url(r)]
    policy = policy_for(p["targets"], p.get("scope"))
    roots = policy.filter_hosts(roots, ctx.log)
    if not roots:
        ctx.log("[scope] no target left")
        return 2
    allowed = sorted({(urlsplit(r).hostname or "").lower() for r in roots} | {h for h in p["hosts"] if "://" not in h}
                     | {(urlsplit(h).hostname or "") for h in p["hosts"] if "://" in h})
    auth_host = (urlsplit(p["auth"]["login_url"]).hostname or "") if (p.get("auth") and p["auth"].get("login_url")) else ""
    if auth_host and auth_host not in allowed and not excl.host(auth_host.lstrip("*.")):
        allowed.append(auth_host)
    allowed = [a for a in allowed if a and not excl.host(a.lstrip("*."))]
    limiter = RateLimiter(p["rate"])
    flt = FindingFilter(p["min_severity"], p["categories"])
    totals = {"pass": 0, "fail": 0, "na": 0}
    lock = threading.Lock()
    reached = 0
    name = checklist_name(SCANNER, [urlsplit(r).hostname or r for r in roots])
    ctx.log(f"web.audit: {len(roots)} target(s), {len(CHECKS)} checks, active={'on' if p['active'] else 'off'}, "
            f"auth={p['auth']['auth_type'] if p.get('auth') else 'off'}, "
            f"max {p['max_requests']} requests/target, {p['rate']} req/s/host, {p['concurrency']} in parallel")
    ctx.progress("audit", 0, f"{len(roots)} targets")

    def one(root: str) -> None:
        nonlocal reached
        client = Client(ctx, allowed, policy, limiter, p["max_requests"], p["host_timeout"])
        auth, unauth = None, None
        if p.get("auth"):
            from .auth import Auth
            auth = Auth(p["auth"])
            auth.login(client, ctx)
            unauth = Client(ctx, allowed, policy, limiter, p["max_requests"], p["host_timeout"])
        scan = Scan(ctx, root, client, p, auth=auth, unauth=unauth)
        if auth:
            scan.session_tokens = auth.session_tokens(client)
        results = audit(scan)
        emit_assets(ctx, root, scan.base)
        passes, fails = [], []
        for chk in CHECKS:
            res = results[chk]
            f = to_finding(root, res)
            if f is None:
                continue
            if res.verdict == "pass":
                passes.append(f)
            elif flt.accept(f["severity"], classify(f["title"], chk) or None):
                fails.append(f)
        counts = {v: sum(1 for r in results.values() if r.verdict == v) for v in totals}
        with lock:
            for k, v in counts.items():
                totals[k] += v
            if scan.base and scan.base.status:
                reached += 1
        for chk in CHECKS:
            res = results[chk]
            mark = {"pass": "PASS", "fail": "FAIL", "na": "n/a "}[res.verdict]
            ctx.log(f"  {mark} {chk:24} {root}  {res.summary[:160]}")
        ctx.log(f"  {root}: {counts['pass']} pass, {counts['fail']} fail, {counts['na']} n/a, {client.count} requests")
        if passes or fails:
            ctx.findings(name, fails + passes)

    done = 0
    with ThreadPoolExecutor(max_workers=p["concurrency"]) as ex:
        for fut in [ex.submit(one, r) for r in roots]:
            try:
                fut.result()
            except JobStopped:
                raise
            except Exception as e:
                ctx.log(f"[error] {type(e).__name__}: {e}")
            done += 1
            ctx.progress("audit", 100 * done // len(roots), f"{done}/{len(roots)} targets",
                         {**ctx.counts, **totals})
    c = flt.counts()
    ctx.progress("audit", 100, f"{totals['pass']} pass, {totals['fail']} fail, {totals['na']} n/a", {**ctx.counts, **totals, **c})
    ctx.log(f"done: {reached}/{len(roots)} target(s) reached; {totals['pass']} pass, {totals['fail']} fail, {totals['na']} n/a; "
            f"{c['imported']} failure(s) imported, {c['below_threshold']} below threshold")
    return 0 if reached else 1
