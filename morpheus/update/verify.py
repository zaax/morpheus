from __future__ import annotations

import base64
import hashlib
import re
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

PUBKEY_FILE = Path(__file__).with_name("release_pubkey.txt")
VERSION_RE = re.compile(r"^\d+\.\d+\.\d+$")
SHA_RE = re.compile(r"^[0-9a-f]{64}$")


class VerifyError(Exception):
    pass


def load_public_key(path: Path | None = None) -> Ed25519PublicKey:
    data = (path or PUBKEY_FILE).read_bytes().strip()
    if data.startswith(b"-----BEGIN"):
        key = serialization.load_pem_public_key(data)
    else:
        key = Ed25519PublicKey.from_public_bytes(base64.b64decode(data))
    if not isinstance(key, Ed25519PublicKey):
        raise VerifyError("pinned release key is not an Ed25519 key")
    return key


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def v2_message(version: str, sha256_hex: str) -> bytes:
    return f"{version}\n{sha256_hex.strip().lower()}".encode("ascii")


def verify_signature_v2(version: str, sha256_hex: str, signature_b64: str,
                        pubkey: Ed25519PublicKey | None = None) -> None:
    version = (version or "").strip()
    sha256_hex = (sha256_hex or "").strip().lower()
    if not VERSION_RE.match(version):
        raise VerifyError("invalid version in release offer")
    if not SHA_RE.match(sha256_hex):
        raise VerifyError("invalid sha256 in release offer")
    if not signature_b64:
        raise VerifyError("release offer has no signature_v2")
    try:
        sig = base64.b64decode(signature_b64, validate=True)
    except (ValueError, TypeError):
        raise VerifyError("signature_v2 is not valid base64") from None
    if len(sig) != 64:
        raise VerifyError("signature_v2 has wrong length")
    try:
        (pubkey or load_public_key()).verify(sig, v2_message(version, sha256_hex))
    except InvalidSignature:
        raise VerifyError("signature_v2 does not match the pinned public key and version") from None


def version_key(v: str) -> tuple[int, int, int]:
    if not VERSION_RE.match(v or ""):
        raise VerifyError(f"invalid version {v!r}")
    a, b, c = (int(x) for x in v.split("."))
    return a, b, c


def verify_release(tarball: Path, version: str, sha256_hex: str, signature_v2: str,
                   pubkey: Ed25519PublicKey | None = None) -> None:
    verify_signature_v2(version, sha256_hex, signature_v2 or "", pubkey)
    actual = sha256_file(tarball)
    if actual != sha256_hex.strip().lower():
        raise VerifyError(f"sha256 mismatch: expected {sha256_hex[:12]}…, got {actual[:12]}…")


def sign_v2(version: str, sha256_hex: str, private_key: Ed25519PrivateKey) -> str:
    return base64.b64encode(private_key.sign(v2_message(version, sha256_hex))).decode("ascii")
