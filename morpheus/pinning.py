"""TLS certificate pinning for Acunetix (self-signed)."""
from __future__ import annotations

import hashlib
import os
import re
import socket
import ssl

import requests
from requests.adapters import HTTPAdapter

FP_RE = re.compile(r"^[0-9a-f]{64}$")


class PinError(Exception):
    pass


def normalize_fingerprint(value: str | None) -> str:
    fp = (value or "").strip().lower().replace(":", "")
    if not FP_RE.match(fp):
        raise PinError("ACUNETIX_CERT_SHA256 missing or not a SHA-256 hex fingerprint")
    return fp


class FingerprintAdapter(HTTPAdapter):
    """urllib3 checks the peer certificate's digest against the pin on every new connection."""

    def __init__(self, fingerprint: str, **kw):
        self.fingerprint = normalize_fingerprint(fingerprint)
        super().__init__(**kw)

    def init_poolmanager(self, connections, maxsize, block=False, **kw):
        kw["assert_fingerprint"] = self.fingerprint
        kw["cert_reqs"] = ssl.CERT_NONE
        super().init_poolmanager(connections, maxsize, block=block, **kw)

    def cert_verify(self, conn, url, verify, cert):
        super().cert_verify(conn, url, False, cert)  # chain validation off; the fingerprint is the check


def pinned_session(base_url: str, fingerprint: str | None = None) -> requests.Session:
    if not base_url.lower().startswith("https://"):
        raise PinError("ACUNETIX_URL must be https:// for certificate pinning")
    fp = normalize_fingerprint(fingerprint if fingerprint is not None else os.environ.get("ACUNETIX_CERT_SHA256"))
    s = requests.Session()
    s.verify = False  # CA validation off: the pinned fingerprint is checked instead (every https request)
    s.trust_env = False  # no proxies from the environment
    s.mount("https://", FingerprintAdapter(fp))
    return s


def fetch_fingerprint(host: str, port: int, timeout: float = 10.0) -> str:
    """SHA-256 of the DER certificate a server presents (used once to fill ACUNETIX_CERT_SHA256)."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            der = tls.getpeercert(binary_form=True)
    return hashlib.sha256(der).hexdigest()
