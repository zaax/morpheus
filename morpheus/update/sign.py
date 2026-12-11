"""Release key tooling (maintainer machine only, never on workers or in CI). The private key is stored encrypted
(PKCS#8, scrypt-derived key via `cryptography`'s BestAvailableEncryption). The passphrase is read from stdin with
--passphrase-stdin (what scripts/release.sh does), else from $MORPHEUS_RELEASE_PASSPHRASE. stdin is preferred: a
process's environment is readable by other processes of the same user.

    python -m morpheus.update.sign genkey <private_key_path> <public_key_out>
    python -m morpheus.update.sign encrypt <private_key_path>          re-encrypt a plaintext key in place
    python -m morpheus.update.sign [--passphrase-stdin] manifest <private_key_path> <out.json> <version> <sha256hex> <size> [notes]
    python -m morpheus.update.sign verify2 <version> <sha256hex> <signature_v2_b64> [pubkey]
"""
from __future__ import annotations

import datetime
import json
import os
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .verify import VerifyError, load_public_key, sign_v2, verify_signature_v2

PASS_ENV = "MORPHEUS_RELEASE_PASSPHRASE"
MIN_PASSPHRASE = 16
_stdin_pass: str | None = None


def _passphrase() -> bytes:
    pw = _stdin_pass if _stdin_pass is not None else os.environ.get(PASS_ENV, "")
    if len(pw) < MIN_PASSPHRASE:
        raise SystemExit(f"{PASS_ENV} not set (or shorter than {MIN_PASSPHRASE} characters)")
    return pw.encode("utf-8")


def _encrypted_pem(key: Ed25519PrivateKey, passphrase: bytes) -> bytes:
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.BestAvailableEncryption(passphrase))


def _write_private(path: Path, data: bytes) -> None:
    """Atomic replace with mode 600 (the old file, plaintext or not, is unlinked by the rename)."""
    tmp = path.with_name(f".{path.name}.tmp")
    try:
        tmp.unlink()
    except FileNotFoundError:
        pass
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def is_encrypted(path: Path) -> bool:
    return b"ENCRYPTED PRIVATE KEY" in path.read_bytes()


def genkey(priv_path: Path, pub_path: Path) -> None:
    if priv_path.exists():
        raise SystemExit(f"{priv_path} already exists - refusing to overwrite")
    pw = _passphrase()
    priv_path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(priv_path.parent, 0o700)
    key = Ed25519PrivateKey.generate()
    _write_private(priv_path, _encrypted_pem(key, pw))
    pub = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    pub_path.write_bytes(pub)
    print(f"private key: {priv_path} (encrypted; keep it secret, never commit)")
    print(f"public key:  {pub_path}")


def encrypt_in_place(path: Path) -> None:
    data = path.read_bytes()
    if b"ENCRYPTED PRIVATE KEY" in data:
        raise SystemExit(f"{path} is already encrypted")
    key = serialization.load_pem_private_key(data, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise SystemExit("not an Ed25519 private key")
    pem = _encrypted_pem(key, _passphrase())
    check = serialization.load_pem_private_key(pem, password=_passphrase())
    if check.public_key().public_bytes_raw() != key.public_key().public_bytes_raw():
        raise SystemExit("re-encryption check failed - key left unchanged")
    _write_private(path, pem)
    print(f"{path}: encrypted")


def load_private(path: Path) -> Ed25519PrivateKey:
    data = path.read_bytes()
    if b"ENCRYPTED PRIVATE KEY" not in data:
        raise SystemExit(f"{path} is not encrypted - run: python -m morpheus.update.sign encrypt {path}")
    try:
        key = serialization.load_pem_private_key(data, password=_passphrase())
    except (ValueError, TypeError):
        raise SystemExit("cannot decrypt the release key (wrong passphrase?)") from None
    if not isinstance(key, Ed25519PrivateKey):
        raise SystemExit("not an Ed25519 private key")
    return key


def write_manifest(priv: Path, out: Path, version: str, sha: str, size: int, notes: str = "") -> dict:
    key = load_private(priv)
    m = {"version": version, "sha256": sha, "signature_v2": sign_v2(version, sha, key), "size": int(size), "notes": notes,
         "created_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
    # the signature must verify against the public key pinned in the package
    verify_signature_v2(version, sha, m["signature_v2"])
    out.write_text(json.dumps(m, indent=1))
    return m


def main(argv: list[str]) -> int:
    global _stdin_pass
    if argv and argv[0] == "--passphrase-stdin":
        argv = argv[1:]
        _stdin_pass = sys.stdin.readline().rstrip("\r\n")
    if len(argv) >= 3 and argv[0] == "genkey":
        genkey(Path(argv[1]).expanduser(), Path(argv[2]).expanduser())
        return 0
    if len(argv) == 2 and argv[0] == "encrypt":
        encrypt_in_place(Path(argv[1]).expanduser())
        return 0
    if len(argv) in (6, 7) and argv[0] == "manifest":
        try:
            m = write_manifest(Path(argv[1]).expanduser(), Path(argv[2]), argv[3], argv[4], int(argv[5]),
                               argv[6] if len(argv) == 7 else "")
        except VerifyError as e:
            print(f"signature does not verify against the pinned key: {e}", file=sys.stderr)
            return 1
        print(f"manifest {argv[2]}: version {m['version']}, signature_v2")
        return 0
    if len(argv) in (4, 5) and argv[0] == "verify2":
        try:
            verify_signature_v2(argv[1], argv[2], argv[3], load_public_key(Path(argv[4])) if len(argv) == 5 else None)
        except VerifyError as e:
            print(f"INVALID: {e}")
            return 1
        print("OK")
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
