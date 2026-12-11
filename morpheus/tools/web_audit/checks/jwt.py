"""JSON Web Tokens served by the application: alg none, a trivially weak HMAC secret, and sensitive claims.

Read-only and offline. Tokens are collected from Set-Cookie, response headers and HTML or script bodies, then
decoded without verification. The weak-secret test is an offline dictionary check against a bundled wordlist of
common and framework-default secrets; it never sends a request. Forging, replay and algorithm-confirmation tests
that require interaction are out of scope.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
from functools import lru_cache
from pathlib import Path

from ..scan import Scan, check

JWT_RX = re.compile(r"eyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{0,}")
WORDLIST = Path(__file__).parent.parent / "data" / "jwt_secrets.txt"
HMAC_ALG = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}
SENSITIVE_CLAIM = re.compile(r"(?i)pass(?:word|wd)?|secret|private|credential|ssn|creditcard|credit_card|card_?number|cvv|"
                             r"pin|api[_-]?key|access[_-]?key|session|mfa|otp|security[_-]?(?:question|answer)")
STANDARD_CLAIM = {"iss", "sub", "aud", "exp", "nbf", "iat", "jti", "typ", "azp", "scope", "scp", "nonce", "at_hash",
                  "c_hash", "auth_time", "acr", "amr", "sid", "ver", "token_type"}
EMAIL_RX = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
PRIVATE_IP = re.compile(r"\b(?:10|127)\.\d{1,3}\.\d{1,3}\.\d{1,3}\b|\b192\.168\.\d{1,3}\.\d{1,3}\b|"
                        r"\b172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}\b")


def _b64url(seg: str) -> bytes:
    pad = "=" * (-len(seg) % 4)
    return base64.urlsafe_b64decode(seg + pad)


def decode(token: str) -> tuple[dict, dict] | None:
    """Header and payload of a JWT, decoded without verifying the signature; None if it does not parse."""
    parts = token.split(".")
    if len(parts) < 2:
        return None
    try:
        header = json.loads(_b64url(parts[0]))
        payload = json.loads(_b64url(parts[1]))
    except (ValueError, TypeError):
        return None
    if not isinstance(header, dict) or not isinstance(payload, dict):
        return None
    return header, payload


@lru_cache(maxsize=1)
def secrets_list() -> list[str]:
    try:
        lines = WORDLIST.read_text().splitlines()
    except OSError:
        return []
    return [ln for ln in lines if ln and not ln.startswith("#")]


def crack_hmac(token: str, alg: str) -> str | None:
    """A secret from the bundled wordlist that verifies the token's HMAC signature, or None."""
    fn = HMAC_ALG.get(alg.upper())
    parts = token.split(".")
    if not fn or len(parts) != 3 or not parts[2]:
        return None
    signing_input = (parts[0] + "." + parts[1]).encode()
    try:
        want = _b64url(parts[2])
    except (ValueError, TypeError):
        return None
    for secret in secrets_list():
        if hmac.compare_digest(hmac.new(secret.encode(), signing_input, fn).digest(), want):
            return secret
    return None


def sensitive_claims(payload: dict) -> list[str]:
    hits = []
    for k, v in payload.items():
        if k in STANDARD_CLAIM:
            continue
        if SENSITIVE_CLAIM.search(k):
            hits.append(k)
            continue
        text = v if isinstance(v, str) else json.dumps(v) if isinstance(v, (dict, list)) else ""
        if text and (EMAIL_RX.search(text) or PRIVATE_IP.search(text) or "-----BEGIN" in text):
            hits.append(k)
    return sorted(set(hits))


def _tokens(s: Scan) -> list[tuple[str, str]]:
    """(token, where) for every distinct JWT seen in cookies, headers and bodies."""
    out: dict[str, str] = {}
    for r in s.c.responses:
        for c in r.cookies:
            for m in JWT_RX.finditer(c):
                out.setdefault(m.group(0), "Set-Cookie")
        for name, val in r.headers.items():
            if name == "set-cookie":
                continue
            for m in JWT_RX.finditer(val):
                out.setdefault(m.group(0), f"header {name}")
        for m in JWT_RX.finditer(r.text):
            out.setdefault(m.group(0), f"body {r.url}")
    for u, t in s.script_texts:
        for m in JWT_RX.finditer(t):
            out.setdefault(m.group(0), f"script {u}")
    for val, where in s.session_tokens:
        for m in JWT_RX.finditer(val):
            out.setdefault(m.group(0), where)
    return list(out.items())


@check("jwt_none", "jwt_weak_secret", "jwt_sensitive")
def tokens(s: Scan) -> None:
    decoded = []
    for tok, where in _tokens(s):
        d = decode(tok)
        if d:
            decoded.append((tok, where, d[0], d[1]))
    if not decoded:
        s.na(("jwt_none", "jwt_weak_secret", "jwt_sensitive"), "no JSON Web Token observed")
        return

    none_hit = next(((w, h) for _, w, h, _ in decoded if str(h.get("alg", "")).lower() == "none"), None)
    if none_hit:
        where, header = none_hit
        s.put("jwt_none", "fail", s.origin, "A JSON Web Token served by the application uses the none algorithm, so it "
              "carries no signature and can be forged.", [("Location", where), ("Header", json.dumps(header))])

    cracked = None
    for tok, where, header, _ in decoded:
        alg = str(header.get("alg", ""))
        if alg.upper() in HMAC_ALG:
            secret = crack_hmac(tok, alg)
            if secret:
                cracked = (where, alg, secret)
                break
    if cracked:
        where, alg, secret = cracked
        s.put("jwt_weak_secret", "fail", s.origin, "A JSON Web Token is signed with a trivially weak secret that a short "
              "offline wordlist recovered, so tokens can be forged.",
              [("Location", where), ("Algorithm", alg), ("Recovered secret", repr(secret))])

    sens = []
    for _, where, _, payload in decoded:
        claims = sensitive_claims(payload)
        if claims:
            sens.append((where, claims))
    if sens:
        where, claims = sens[0]
        s.put("jwt_sensitive", "fail", s.origin, "A JSON Web Token readable by the client carries sensitive claims; tokens "
              "are encoded, not encrypted.", [("Location", where), ("Claims", sorted({c for _, cs in sens for c in cs})[:15])])
