from __future__ import annotations

import re
import threading

MASK = "[REDACTED]"

_PATTERNS = [
    # Authorization: Bearer xxx / Basic xxx  (header lines, also inside JSON strings)
    (re.compile(r"(?i)\b(authorization|proxy-authorization)(\s*[:=]\s*)(\"?)(bearer|basic|token|digest)?\s*[^\s\"',;]+"),
     lambda m: f"{m.group(1)}{m.group(2)}{m.group(3)}{(m.group(4) + ' ') if m.group(4) else ''}{MASK}"),
    # X-Api-Key / X-User-Key / X-Auth / X-OTX-API-KEY headers
    (re.compile(r"(?i)\b(x-(?:api|user|otx-api)-key|x-auth|x-apikey|api-key)(\s*[:=]\s*)(\"?)[^\s\"',;]+"),
     lambda m: f"{m.group(1)}{m.group(2)}{m.group(3)}{MASK}"),
    # Cookie / Set-Cookie header values (keep cookie names)
    (re.compile(r"(?im)^((?:set-)?cookie\s*:\s*)(.+)$"),
     lambda m: m.group(1) + re.sub(r"=([^;]*)", "=" + MASK, m.group(2))),
    # key=value style secrets in URLs, CLI output, JSON
    (re.compile(r"(?i)\b(api[_-]?key|apikey|access[_-]?token|auth[_-]?token|token|secret|password|passwd|pwd|user[_-]?key)"
                r"(\"?\s*[=:]\s*\"?)([^\s\"'&,;}]{3,})"),
     lambda m: f"{m.group(1)}{m.group(2)}{MASK}"),
]


class Redactor:
    def __init__(self, secrets: list[str] | None = None):
        self._lock = threading.Lock()
        self._secrets: set[str] = set()
        self._re: re.Pattern | None = None
        if secrets:
            self.add(*secrets)

    def add(self, *values: str | None) -> None:
        with self._lock:
            changed = False
            for v in values:
                if v and len(v) >= 6 and v not in self._secrets:
                    self._secrets.add(v)
                    changed = True
            if changed:
                ordered = sorted(self._secrets, key=len, reverse=True)
                self._re = re.compile("|".join(re.escape(s) for s in ordered))

    def __call__(self, text: str) -> str:
        if not text:
            return text
        rx = self._re
        if rx is not None:
            text = rx.sub(MASK, text)
        for pat, repl in _PATTERNS:
            text = pat.sub(repl, text)
        return text


# Process-wide secret set: credentials, tokens and cookies supplied for authenticated scanning are
# registered here so every redact_http call (evidence, reports, logs that route through it) masks them,
# in addition to the header/value patterns above. Registering is additive and thread-safe.
_GLOBAL = Redactor()


def register_secrets(*values: str | None) -> None:
    """Mask these literal values (and nothing is logged) in every subsequent redact_http call."""
    _GLOBAL.add(*values)


def redact_http(raw: str) -> str:
    """Redact Cookie/Authorization style header values, and any registered secret, in raw HTTP text."""
    return _GLOBAL(raw or "")
