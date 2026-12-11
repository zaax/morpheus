#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = ["cryptography>=43"]
# ///
"""Verify a downloaded Morpheus release: sha256 + signature_v2 against the published public key.

Usage: uv run --script scripts/verify-release.py morpheus-X.Y.Z.tar.gz manifest.json release_pubkey.txt
Take this script and release_pubkey.txt from the repository (git clone), not from the tarball you are checking.
"""
import base64
import hashlib
import json
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.serialization import load_pem_public_key


def main(tarball: str, manifest: str, pubkey: str) -> int:
    m = json.load(open(manifest))
    h = hashlib.sha256()
    with open(tarball, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    sha = h.hexdigest()
    if sha != m.get("sha256"):
        print(f"FAIL sha256 {sha} != manifest {m.get('sha256')}")
        return 1
    key = load_pem_public_key(open(pubkey, "rb").read())
    try:
        key.verify(base64.b64decode(m["signature_v2"]), f"{m['version']}\n{sha}".encode())
    except (InvalidSignature, KeyError, ValueError):
        print("FAIL signature_v2 does not verify with this public key")
        return 1
    print(f"OK morpheus {m['version']} sha256 {sha}")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 4:
        print(__doc__)
        sys.exit(2)
    sys.exit(main(*sys.argv[1:]))
