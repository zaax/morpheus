"""Parsers for external tool output (pure functions, unit tested with fixtures)."""
from __future__ import annotations

import html
import re
import xml.etree.ElementTree as ET
from typing import Any
from urllib.parse import urlsplit

from ..redact import redact_http

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEVERITY_LABEL = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Info"}
SEVERITY_SCORE = {"critical": 9.5, "high": 7.5, "medium": 5.0, "low": 2.5, "info": 0.0}


def norm_severity(s: Any) -> str:
    s = str(s or "").strip().lower()
    if s in ("informational", "information", "none", "unknown", ""):
        return "info"
    return s if s in SEVERITIES else "info"


def risk(severity: str, score: float | None = None) -> dict:
    sev = norm_severity(severity)
    try:
        sc = float(score) if score not in (None, "") else SEVERITY_SCORE[sev]
    except (TypeError, ValueError):
        sc = SEVERITY_SCORE[sev]
    return {"template": "simple", "level": sev, "score": sc, "label": SEVERITY_LABEL[sev]}


def esc(v: Any) -> str:
    return html.escape("" if v is None else str(v), quote=True)


def _list(v: Any) -> list:
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def parse_dnsx(item: dict) -> dict | None:
    host = str(item.get("host") or "").strip().lower().rstrip(".")
    if not host:
        return None
    if item.get("status_code") not in (None, "NOERROR"):
        return None
    return {
        "host": host,
        "a": sorted({str(x) for x in _list(item.get("a"))}),
        "aaaa": sorted({str(x) for x in _list(item.get("aaaa"))}),
        "cname": [str(x).rstrip(".").lower() for x in _list(item.get("cname"))],
        "cdn": (item.get("cdn-name") or item.get("cdn_name")) if item.get("cdn") else None,
        "cdn_type": item.get("cdn-type") or item.get("cdn_type"),
    }


def parse_cdncheck(item: dict) -> dict | None:
    """cdncheck -jsonl line -> {"ip", "kind" """
    ip = str(item.get("ip") or item.get("input") or "").strip()
    if not ip:
        return None
    for kind in ("cdn", "waf", "cloud"):
        if item.get(kind):
            return {"ip": ip, "kind": kind, "name": str(item.get(f"{kind}_name") or kind).lower()}
    return None


def parse_naabu(item: dict) -> dict | None:
    ip = item.get("ip")
    port = item.get("port")
    if isinstance(port, dict):  # some versions: {"Port":443,"Protocol":0,"TLS":false}
        port = port.get("Port") or port.get("port")
    try:
        port = int(port)
    except (TypeError, ValueError):
        return None
    if not ip or not 0 < port < 65536:
        return None
    proto = str(item.get("protocol") or "tcp").lower()
    if proto not in ("tcp", "udp"):
        proto = "tcp"
    return {"host": item.get("host") or ip, "ip": str(ip), "port": port, "proto": proto, "tls": bool(item.get("tls"))}


def port_value(ip: str, port: int, proto: str = "tcp") -> str:
    return f"[{ip}]:{port}/{proto}" if ":" in ip else f"{ip}:{port}/{proto}"


def parse_httpx(item: dict) -> dict | None:
    url = item.get("url")
    if not url or item.get("failed"):
        return None
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    host_name = (parts.hostname or item.get("host") or "").lower()
    ips = [str(x) for x in _list(item.get("a"))] + [str(x) for x in _list(item.get("aaaa"))]
    if item.get("host_ip"):
        ips = [item["host_ip"]] + [i for i in ips if i != item["host_ip"]]
    try:
        port = int(item.get("port") or parts.port or (443 if parts.scheme == "https" else 80))
    except (TypeError, ValueError):
        port = 443 if parts.scheme == "https" else 80
    return {
        "url": url.rstrip("/") if parts.path in ("", "/") and not parts.query else url,
        "input": item.get("input"),
        "host": host_name,
        "scheme": item.get("scheme") or parts.scheme,
        "port": port,
        "status_code": item.get("status_code"),
        "title": (item.get("title") or "")[:300] or None,
        "webserver": item.get("webserver"),
        "tech": [str(t) for t in _list(item.get("tech"))],
        "cdn": item.get("cdn_name") if item.get("cdn") else None,
        "cdn_type": item.get("cdn_type"),
        "ips": ips,
        "content_length": item.get("content_length"),
        "location": item.get("location"),
        "cname": _list(item.get("cname")),
    }


def tech_value(t: str) -> str:
    """httpx/wappalyzer 'Nginx:1.25.3' -> 'Nginx 1.25.3'."""
    t = t.strip()
    if ":" in t:
        name, ver = t.rsplit(":", 1)
        return f"{name.strip()} {ver.strip()}".strip()
    return t


def parse_katana(item: dict) -> str | None:
    req = item.get("request") or {}
    url = req.get("endpoint") or item.get("endpoint") or item.get("url")
    if not url or not str(url).startswith(("http://", "https://")):
        return None
    return str(url)


def host_ref(host: str) -> dict | None:
    """Asset ref for a host name or IP (domain vs subdomain by public suffix)."""
    from ..validate import ValidationError, normalize_domain, normalize_ip, root_domain
    h = str(host or "").strip().lower().rstrip(".").strip("[]")
    if not h:
        return None
    try:
        ip = normalize_ip(h)
        return {"type": "ipv6" if ":" in ip else "ip", "value": ip}
    except ValidationError:
        pass
    try:
        d = normalize_domain(h)
    except ValidationError:
        return None
    return {"type": "domain" if root_domain(d) == d else "subdomain", "value": d}


def url_refs(url: str) -> list[dict]:
    """[url ref (no query/fragment), host ref] for an http(s) URL; [] otherwise."""
    u = str(url or "").strip()
    if not u.startswith(("http://", "https://")):
        return []
    try:
        parts = urlsplit(u)
        parts.port
    except ValueError:
        return []
    clean = f"{parts.scheme}://{parts.netloc}{parts.path or ''}"
    refs = [{"type": "url", "value": clean.rstrip("/") if parts.path in ("", "/") else clean}]
    h = host_ref(parts.hostname or "")
    if h:
        refs.append(h)
    return refs


def target_refs(target: str) -> list[dict]:
    """Refs for a URL, host, host:port or ip:port/proto."""
    t = str(target or "").strip()
    if t.startswith(("http://", "https://")):
        return url_refs(t)
    t = re.sub(r"/(?:tcp|udp)$", "", t, flags=re.I)
    host, port = t, None
    if t.startswith("["):
        host, _, rest = t[1:].partition("]")
        port = rest.lstrip(":") or None
    elif t.count(":") == 1:
        host, port = t.split(":")
    h = host_ref(host)
    if not h:
        return []
    refs = []
    if port and port.isdigit() and h["type"] in ("ip", "ipv6"):
        refs.append({"type": "port", "value": port_value(h["value"], int(port))})
    refs.append(h)
    return refs


def merge_refs(*lists: list[dict], limit: int = 20) -> list[dict]:
    out, seen = [], set()
    for lst in lists:
        for r in lst or []:
            k = (r.get("type"), r.get("value"))
            if r.get("value") and k not in seen:
                seen.add(k)
                out.append(r)
    return out[:limit]


def parse_nuclei(item: dict, scanner: str = "nuclei") -> dict | None:
    tid = item.get("template-id") or item.get("templateID")
    matched = item.get("matched-at") or item.get("matched") or item.get("host")
    if not tid or not matched:
        return None
    info = item.get("info") or {}
    sev = norm_severity(info.get("severity"))
    cls = info.get("classification") or {}
    name = info.get("name") or tid
    matcher = item.get("matcher-name")
    title = f"{name} ({matcher})" if matcher else name

    d = [f"<p>{esc(info.get('description') or name)}</p>"]
    rows = [("Template", tid), ("Matched at", matched), ("Severity", SEVERITY_LABEL[sev])]
    if cls.get("cve-id"):
        rows.append(("CVE", ", ".join(map(str, _list(cls["cve-id"])))))
    if cls.get("cwe-id"):
        rows.append(("CWE", ", ".join(map(str, _list(cls["cwe-id"])))))
    if cls.get("cvss-score"):
        rows.append(("CVSS", f"{cls.get('cvss-score')} {cls.get('cvss-metrics') or ''}".strip()))
    if info.get("tags"):
        rows.append(("Tags", ", ".join(map(str, _list(info["tags"])))))
    d.append("<table>" + "".join(f"<tr><th>{esc(k)}</th><td>{esc(v)}</td></tr>" for k, v in rows) + "</table>")
    if info.get("remediation"):
        d.append(f"<p><strong>Remediation:</strong> {esc(info['remediation'])}</p>")
    refs = [r for r in _list(info.get("reference")) if r]
    if refs:
        d.append("<p><strong>References:</strong></p><ul>" + "".join(
            f'<li><a href="{esc(r)}" rel="noopener noreferrer">{esc(r)}</a></li>' for r in refs[:20]) + "</ul>")

    ev = []
    if item.get("extracted-results"):
        ev.append("<p><strong>Extracted:</strong></p><pre>" + esc("\n".join(map(str, _list(item["extracted-results"])))[:4000]) + "</pre>")
    if item.get("curl-command"):
        ev.append("<p><strong>Reproduce:</strong></p><pre>" + esc(redact_http(item["curl-command"])[:4000]) + "</pre>")
    if item.get("request"):
        ev.append("<p><strong>Request:</strong></p><pre>" + esc(redact_http(str(item["request"]))[:4000]) + "</pre>")
    if item.get("response"):
        ev.append("<p><strong>Response (truncated):</strong></p><pre>" + esc(redact_http(str(item["response"]))[:3000]) + "</pre>")

    refs = target_refs(str(matched)) or target_refs(str(item.get("host") or ""))
    return {
        "key": f"{scanner}:{tid}:{matched}",
        "scanner": scanner,
        "title": str(title)[:250],
        "severity": sev,
        "description_html": "\n".join(d),
        "evidence_html": "\n".join(ev) or None,
        "risk": risk(sev, cls.get("cvss-score")),
        "asset_refs": refs,
        "status": "pending",
    }


def parse_nmap_xml(text: str) -> list[dict]:
    """Parse `nmap -oX` output into hosts with open ports."""
    if "<!ENTITY" in text:  # nmap never emits entities; refuse anything suspicious
        raise ValueError("unexpected entity declaration in nmap XML")
    root = ET.fromstring(text)
    hosts = []
    for h in root.findall("host"):
        st = h.find("status")
        state = st.get("state") if st is not None else "unknown"
        addrs = [(a.get("addr"), a.get("addrtype")) for a in h.findall("address") if a.get("addrtype") in ("ipv4", "ipv6")]
        names = [n.get("name") for n in h.findall("hostnames/hostname") if n.get("name")]
        ports = []
        for p in h.findall("ports/port"):
            ps = p.find("state")
            if ps is None or ps.get("state") != "open":
                continue
            svc = p.find("service")
            service = {}
            if svc is not None:
                service = {k: svc.get(k) for k in ("name", "product", "version", "extrainfo", "tunnel", "ostype")
                           if svc.get(k)}
                cpes = [c.text for c in svc.findall("cpe") if c.text]
                if cpes:
                    service["cpe"] = cpes
            ports.append({"port": int(p.get("portid")), "proto": p.get("protocol") or "tcp", "service": service})
        hosts.append({"state": state, "addresses": [a for a, _ in addrs if a], "hostnames": names, "ports": ports})
    return hosts


def service_value(ip: str, port: int, service: dict) -> str:
    name = service.get("name") or "unknown"
    if service.get("tunnel") == "ssl" and name == "http":
        name = "https"
    parts = [f"{ip}:{port}", name]
    if service.get("product"):
        parts.append(service["product"])
    if service.get("version"):
        parts.append(service["version"])
    return " ".join(parts)
