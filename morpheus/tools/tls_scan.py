"""tls.scan - tlsx on host:port -> TLS findings (protocols, ciphers, certificate) + certificate assets."""
from __future__ import annotations

import re
import sys
from datetime import datetime, timezone
from urllib.parse import urlsplit

from .. import bins
from ..config import env_int
from ..targets import policy_for
from ..validate import (Exclusions, ValidationError, as_list, explicit_scope, normalize_ports, target_host,
                        target_url)
from . import parsers
from .base import ToolContext, run_cli
from .common import checklist_name, emit_findings, host_type, job_timeout, make_finding, tempdir, write_list
from .findings_policy import FindingFilter, validate_common

SLUG = "tls.scan"
DESCRIPTION = "tlsx on host:port -> TLS protocol, cipher and certificate findings + certificate assets"
PARAMS = {"targets": "list of hosts, host:port, ip:port/tcp or https URLs (max 2000)",
          "ports": "ports for bare hosts (default 443)", "ciphers": "enumerate cipher suites (default true)",
          "min_severity": "info|low|medium|high|critical (default low)", "categories": "finding categories",
          "exclude": "optional hosts/IPs/CIDRs", "scope": "optional explicit IPs/CIDRs"}
RESUMABLE = False
SCANNER = "tlsx"
WEB_PORTS = {443, 4443, 8443, 9443, 10443}
EXPIRY_WARN_DAYS = 30
INSECURE_CIPHER = re.compile(r"RC4|3DES|DES-CBC|_DES_|NULL|EXPORT|EXP-|anon|ADH|AECDH|MD5|IDEA|SEED", re.I)
LEGACY = {"ssl30": "SSL 3.0", "tls10": "TLS 1.0", "tls11": "TLS 1.1"}


def _parse_target(t, i: int, ports: list[int]) -> list[dict]:
    if not isinstance(t, str):
        raise ValidationError(f"targets[{i}]: expected a string")
    s = t.strip()
    if re.match(r"(?i)^https?://", s):
        u = target_url(s, f"targets[{i}]")
        parts = urlsplit(u)
        return [{"host": parts.hostname, "port": parts.port or 443, "web": True}]
    s = re.sub(r"/(?:tcp|udp)$", "", s, flags=re.I)
    host, port = s, None
    if s.startswith("["):
        host, _, rest = s[1:].partition("]")
        port = rest.lstrip(":") or None
    elif s.count(":") == 1:
        host, port = s.split(":")
    host = target_host(host, f"targets[{i}]")
    if port is not None:
        if not port.isdigit() or not 0 < int(port) < 65536:
            raise ValidationError(f"targets[{i}]: invalid port")
        return [{"host": host, "port": int(port), "web": int(port) in WEB_PORTS}]
    return [{"host": host, "port": p, "web": p in WEB_PORTS} for p in ports]


def validate(params: dict) -> dict:
    spec = normalize_ports(params.get("ports") or "443", "ports")
    if spec in ("top100", "top1000", "all"):
        raise ValidationError("ports: give an explicit list (e.g. 443,8443)")
    ports: list[int] = []
    for part in spec.split(","):
        a, _, b = part.partition("-")
        ports += list(range(int(a), int(b or a) + 1))
    if len(ports) > 20:
        raise ValidationError("ports: at most 20 ports")
    eps: dict[tuple, dict] = {}
    for i, t in enumerate(as_list(params.get("targets"), "targets", 2000)):
        for ep in _parse_target(t, i, ports):
            eps.setdefault((ep["host"], ep["port"]), ep)
    if not eps:
        raise ValidationError("targets: at least one host required")
    if len(eps) > 5000:
        raise ValidationError("targets: too many host:port pairs (max 5000)")
    excl = [str(x) for x in as_list(params.get("exclude"), "exclude", 1000)]
    Exclusions(excl)
    ciphers = params.get("ciphers", True)
    ciphers = ciphers if isinstance(ciphers, bool) else str(ciphers).strip().lower() in ("1", "true", "yes", "on")
    return {"endpoints": list(eps.values()), "ciphers": ciphers, "exclude": excl,
            "scope": explicit_scope(params.get("scope")), **validate_common(params)}


def default_timeout(params: dict) -> int:
    return 3600


def endpoint(host: str, port: int) -> str:
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def _date(s) -> datetime | None:
    try:
        return datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None


def cert_key_info(pem: str | None) -> dict:
    """{"key": "RSA 2048", "bits", "kind", "sig": "sha256WithRSAEncryption"} from a PEM certificate."""
    if not pem:
        return {}
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

        c = x509.load_pem_x509_certificate(pem.encode())
        k = c.public_key()
        if isinstance(k, rsa.RSAPublicKey):
            kind, bits = "RSA", k.key_size
        elif isinstance(k, ec.EllipticCurvePublicKey):
            kind, bits = "EC", k.curve.key_size
        elif isinstance(k, dsa.DSAPublicKey):
            kind, bits = "DSA", k.key_size
        elif isinstance(k, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
            kind, bits = "EdDSA", 256
        else:
            kind, bits = type(k).__name__, 0
        sig = c.signature_algorithm_oid._name if c.signature_algorithm_oid else ""
        return {"kind": kind, "bits": bits, "key": f"{kind} {bits}", "sig": sig}
    except Exception:
        return {}


def weak_key(info: dict) -> bool:
    return bool(info) and ((info["kind"] in ("RSA", "DSA") and 0 < info["bits"] < 2048)
                           or (info["kind"] == "EC" and 0 < info["bits"] < 224))


def no_forward_secrecy(cipher: str, version: str) -> bool:
    if not cipher or version == "tls13" or cipher.startswith("TLS_AES") or cipher.startswith("TLS_CHACHA20"):
        return False
    return "DHE" not in cipher.upper() and "ECDH" not in cipher.upper()


def analyse(item: dict, web: bool, now: datetime | None = None, ciphers: list[str] | None = None,
            weak: list[str] | None = None) -> list[dict]:
    """Findings for one tlsx result."""
    now = now or datetime.now(timezone.utc)
    host = str(item.get("host") or "")
    port = int(item.get("port") or 443)
    target = endpoint(host, port)
    pre = "https." if web else "tls."
    refs = parsers.target_refs((f"https://{host}" if port == 443 else f"https://{target}") if web else target)
    if not web and refs and refs[0]["type"] != "port":
        ip = item.get("ip")
        if ip and parsers.host_ref(ip):
            refs = parsers.merge_refs([{"type": "port", "value": parsers.port_value(str(ip), port)}], refs)
    cert_rows = [("Endpoint", target), ("Subject", item.get("subject_dn")), ("Issuer", item.get("issuer_dn")),
                 ("Valid from", item.get("not_before")), ("Valid until", item.get("not_after")),
                 ("Names", (item.get("subject_an") or [])[:20])]
    out = []

    def add(fid, title, sev, summary, rows=None, rec=None):
        out.append(make_finding(SCANNER, pre + fid, target, title, sev, summary=summary, rows=rows or cert_rows,
                                recommendation=rec, refs=refs))

    versions = [v for v in item.get("version_enum") or [] if isinstance(v, str)]
    if item.get("tls_version") and item["tls_version"] not in versions:
        versions.append(item["tls_version"])
    if "ssl30" in versions:
        add("sslv3", "SSL 3.0 supported", "high", f"{target} accepts SSL 3.0, which is broken (POODLE).",
            [("Endpoint", target), ("Protocols", sorted(versions))], "Disable SSL 3.0; offer TLS 1.2 and 1.3 only.")
    old = [LEGACY[v] for v in ("tls10", "tls11") if v in versions]
    if old:
        add("legacy-protocols", f"Deprecated TLS versions supported ({', '.join(old)})", "medium",
            f"{target} accepts {' and '.join(old)}, deprecated by RFC 8996.",
            [("Endpoint", target), ("Protocols", sorted(versions))], "Disable TLS 1.0 and 1.1; offer TLS 1.2 and 1.3 only.")
    bad = sorted({c for c in ciphers or [] if INSECURE_CIPHER.search(c)})
    if bad:
        add("insecure-ciphers", "Insecure cipher suites supported", "medium",
            f"{target} accepts cipher suites with broken or export-grade algorithms (RC4, 3DES, DES, NULL, anonymous).",
            [("Endpoint", target), ("Cipher suites", bad[:40])], "Remove these cipher suites from the server configuration.")
    soft = sorted({c for c in weak or [] if c not in bad})
    if soft:
        add("weak-ciphers", "Weak cipher suites supported", "low",
            f"{target} accepts cipher suites without forward secrecy (static RSA key exchange) or in CBC mode.",
            [("Endpoint", target), ("Cipher suites", soft[:40])],
            "Offer only ECDHE suites with AES-GCM or ChaCha20-Poly1305 for TLS 1.2, plus TLS 1.3.")
        if web:
            out[-1]["catalog_key"] = "web.tls.weak_ciphers"
    if no_forward_secrecy(str(item.get("cipher") or ""), str(item.get("tls_version") or "")):
        add("no-forward-secrecy", "Preferred cipher suite without forward secrecy", "low",
            f"{target} negotiates {item.get('cipher')} (static RSA key exchange) by default.",
            [("Endpoint", target), ("Negotiated", f"{item.get('tls_version')} {item.get('cipher')}")],
            "Prefer ECDHE cipher suites and disable static RSA key exchange.")
    exp = _date(item.get("not_after"))
    if item.get("expired") or (exp and exp < now):
        add("expired-cert", "Expired TLS certificate", "high", f"The certificate on {target} expired on {item.get('not_after')}.",
            rec="Renew the certificate and automate renewal.")
    elif exp and (exp - now).days < EXPIRY_WARN_DAYS:
        add("cert-expiring", f"TLS certificate expires in {(exp - now).days} days", "low",
            f"The certificate on {target} expires on {item.get('not_after')}.", rec="Renew the certificate.")
    if item.get("self_signed"):
        add("self-signed-cert", "Self-signed TLS certificate", "medium",
            f"{target} presents a self-signed certificate that clients cannot verify.",
            rec="Use a certificate issued by a publicly trusted CA.")
    elif item.get("untrusted"):
        add("untrusted-cert", "Untrusted TLS certificate chain", "medium",
            f"The certificate chain on {target} does not lead to a trusted root.",
            rec="Install a certificate from a trusted CA including the full intermediate chain.")
    if item.get("mismatched"):
        add("mismatched-cert", "TLS certificate does not match the host name", "medium",
            f"The certificate on {target} is not valid for {host}.", rec="Use a certificate that covers this host name.")
    info = cert_key_info(item.get("certificate"))
    if weak_key(info):
        add("weak-cert-key", f"Weak certificate key ({info['key']})", "medium",
            f"The certificate on {target} uses a {info['key']}-bit key.", cert_rows + [("Key", info["key"])],
            "Reissue the certificate with an RSA 2048+ or ECDSA P-256+ key.")
    if info.get("sig") and re.search(r"md5|sha1", info["sig"], re.I):
        add("weak-cert-signature", f"Weak certificate signature ({info['sig']})", "medium",
            f"The certificate on {target} is signed with {info['sig']}.", cert_rows + [("Signature", info["sig"])],
            "Reissue the certificate with a SHA-256 signature.")
    return out


def cert_value(item: dict) -> str | None:
    cn = item.get("subject_cn") or (item.get("subject_an") or [None])[0]
    if not cn:
        return None
    issuer = item.get("issuer_cn") or (item.get("issuer_org") or ["?"])[0]
    return f"{cn} ({issuer}, until {str(item.get('not_after') or '?')[:10]})"


def emit_assets(ctx: ToolContext, item: dict, ciphers: list[str]) -> None:
    host = str(item.get("host") or "")
    port = int(item.get("port") or 443)
    info = cert_key_info(item.get("certificate"))
    ht = host_type(host)
    ctx.asset(ht, host, status="verified", source=SCANNER)
    if item.get("ip") and parsers.host_ref(str(item["ip"])):
        pv = parsers.port_value(str(item["ip"]), port)
        ctx.asset("port", pv, status="verified", source=SCANNER,
                  metadata={"ip": item["ip"], "port": port, "tls": True, "tls_versions": sorted(item.get("version_enum") or [])})
    cv = cert_value(item)
    if cv:
        ctx.asset("certificate", cv, status="verified", source=SCANNER, metadata={
            "subject": item.get("subject_dn"), "issuer": item.get("issuer_dn"), "names": (item.get("subject_an") or [])[:50],
            "not_before": item.get("not_before"), "not_after": item.get("not_after"),
            "sha256": (item.get("fingerprint_hash") or {}).get("sha256"), "key": info.get("key"), "signature": info.get("sig"),
            "self_signed": bool(item.get("self_signed")) or None, "wildcard": bool(item.get("wildcard_certificate")) or None,
            "endpoint": endpoint(host, port)})
        ctx.edge((ht, host), ("certificate", cv), "serves")


def cipher_list(item: dict, kind: str | None = None) -> list[str]:
    """Enumerated cipher suites, all or of one tlsx class (weak, insecure, secure)."""
    out = []
    for e in item.get("cipher_enum") or []:
        for k, lst in ((e or {}).get("ciphers") or {}).items():
            if kind is None or k == kind:
                out += [str(c) for c in lst or []]
    return out


def run(ctx: ToolContext) -> int:
    p = ctx.params
    excl = Exclusions(p["exclude"])
    eps = [e for e in p["endpoints"] if not excl.host(e["host"])]
    hosts = policy_for([e["host"] for e in eps], p.get("scope")).filter_hosts([e["host"] for e in eps], ctx.log)
    keep = set(hosts)
    eps = [e for e in eps if e["host"] in keep]
    if not eps:
        ctx.log("[scope] no target left")
        return 2
    web = {(e["host"], e["port"]): e["web"] for e in eps}
    tlsx = bins.require("tlsx")
    deadline = job_timeout(ctx, 3600)
    conc = str(env_int("MORPHEUS_TLSX_CONCURRENCY", 25))
    results: dict[tuple, dict] = {}
    ctx.log(f"tls.scan: {len(eps)} endpoint(s), ciphers={'on' if p['ciphers'] else 'off'}")
    ctx.progress("tls", 0, f"probing {len(eps)} endpoints")

    def on_item(item: dict):
        try:
            key = (str(item.get("host") or "").lower(), int(item.get("port") or 0))
        except (TypeError, ValueError):
            return
        if key in web and item.get("probe_status") is not False:
            results.setdefault(key, {}).update(item)

    with tempdir() as wd:
        lst = write_list(wd, "tlsx-in.txt", [endpoint(e["host"], e["port"]) for e in eps])
        base = [tlsx, "-json", "-silent", "-nc", "-duc", "-c", conc, "-timeout", "10", "-retry", "1"]
        ctx.run_jsonl(base + ["-l", lst, "-ve", "-tv", "-cipher", "-ex", "-ss", "-mm", "-un", "-so", "-hash", "sha256", "-cert"],
                      timeout=deadline * (0.4 if p["ciphers"] else 1), on_item=on_item, label="tlsx")
        ctx.progress("tls", 40, f"{len(results)} endpoints answer TLS")
        ciphers: dict[tuple, list[str]] = {}
        weak: dict[tuple, list[str]] = {}
        if p["ciphers"] and results:
            lst2 = write_list(wd, "tlsx-ce.txt", [endpoint(h, prt) for h, prt in results])

            def on_ce(item: dict):
                try:
                    key = (str(item.get("host") or "").lower(), int(item.get("port") or 0))
                except (TypeError, ValueError):
                    return
                ciphers.setdefault(key, []).extend(cipher_list(item))
                weak.setdefault(key, []).extend(cipher_list(item, "weak"))

            ctx.run_jsonl(base + ["-l", lst2, "-ce", "-ct", "weak,insecure", "-cec", str(env_int("MORPHEUS_TLSX_CIPHER_CONCURRENCY", 20))],
                          timeout=max(60, deadline * 0.55), on_item=on_ce, label="tlsx ciphers")
    findings = []
    for key, item in results.items():
        emit_assets(ctx, item, ciphers.get(key, []))
        findings += analyse(item, web[key], ciphers=ciphers.get(key), weak=weak.get(key) if p["ciphers"] else None)
    flt = FindingFilter(p["min_severity"], p["categories"])
    name = checklist_name("tls", [h for h, _ in results] or [e["host"] for e in eps])
    emit_findings(ctx, name, findings, flt)
    c = flt.counts()
    ctx.progress("tls", 100, f"{len(results)} endpoints, {c['imported']} findings", {**ctx.counts, **c})
    ctx.log(f"done: {len(results)} TLS endpoint(s), {c['found']} found, {c['imported']} imported")
    return 0


if __name__ == "__main__":
    run_cli(sys.modules[__name__])
