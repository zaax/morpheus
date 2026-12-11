"""Minimal interactsh client: register an RSA key with a public out-of-band server, mint correlation hosts, poll and decrypt interactions."""
from __future__ import annotations

import base64
import json
import secrets
import uuid
from dataclasses import dataclass

DEFAULT_SERVERS = ("oast.pro", "oast.live", "oast.site", "oast.online", "oast.fun")
ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789"
CORRELATION_LEN = 20
SUFFIX_LEN = 13


def rand(n: int) -> str:
    return "".join(secrets.choice(ALPHABET) for _ in range(n))


@dataclass
class Interaction:
    protocol: str
    full_id: str
    remote: str
    at: str
    raw: str

    @property
    def suffix(self) -> str:
        """The per-injection marker: the interaction host label minus the correlation prefix."""
        return self.full_id[CORRELATION_LEN:] if len(self.full_id) > CORRELATION_LEN else ""


class Interactsh:
    def __init__(self, session, servers=DEFAULT_SERVERS, token: str = ""):
        self.session = session
        self.servers = [s for s in servers if s]
        self.token = token
        self.correlation_id = rand(CORRELATION_LEN)
        self.secret = str(uuid.uuid4())
        self.server: str | None = None
        self._priv = None

    def register(self) -> bool:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import rsa

        self._priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pem = self._priv.public_key().public_bytes(serialization.Encoding.PEM,
                                                    serialization.PublicFormat.SubjectPublicKeyInfo)
        body = json.dumps({"public-key": base64.b64encode(pem).decode(), "secret-key": self.secret,
                           "correlation-id": self.correlation_id})
        headers = {"Content-Type": "application/json"}
        if self.token:
            headers["Authorization"] = self.token
        for srv in self.servers:
            try:
                r = self.session.post(f"https://{srv}/register", data=body, headers=headers, timeout=15)
            except Exception:
                continue
            if r.status_code == 200:
                self.server = srv
                return True
        return False

    def new_host(self) -> tuple[str, str]:
        """A unique interaction host and its correlation suffix; map the suffix to an injection point, then match
        it against Interaction.suffix after polling."""
        suffix = rand(SUFFIX_LEN)
        return f"{self.correlation_id}{suffix}.{self.server}", suffix

    def poll(self) -> list[Interaction]:
        if not self.server:
            return []
        try:
            r = self.session.get(f"https://{self.server}/poll",
                                 params={"id": self.correlation_id, "secret": self.secret}, timeout=15)
            if r.status_code != 200:
                return []
            payload = r.json()
        except Exception:
            return []
        return self.decode(payload)

    def decode(self, payload: dict) -> list[Interaction]:
        data = payload.get("data") or []
        key_b64 = payload.get("aes_key")
        if not data or not key_b64:
            return []
        try:
            key = self._decrypt_key(base64.b64decode(key_b64))
        except Exception:
            return []
        out = []
        for entry in data:
            try:
                obj = json.loads(self._aes_decrypt(key, base64.b64decode(entry)))
            except Exception:
                continue
            out.append(Interaction(obj.get("protocol", ""), obj.get("full-id") or obj.get("unique-id", ""),
                                   obj.get("remote-address", ""), obj.get("timestamp", ""),
                                   (obj.get("raw-request") or "")[:2000]))
        return out

    def _decrypt_key(self, enc: bytes) -> bytes:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding

        return self._priv.decrypt(enc, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),
                                                    algorithm=hashes.SHA256(), label=None))

    @staticmethod
    def _aes_decrypt(key: bytes, blob: bytes) -> bytes:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

        dec = Cipher(algorithms.AES(key), modes.CTR(blob[:16])).decryptor()
        return dec.update(blob[16:]) + dec.finalize()
