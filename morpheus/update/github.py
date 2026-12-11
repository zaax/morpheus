"""Release downloads from GitHub Releases."""
from __future__ import annotations

import json
import os
import re
from pathlib import Path
from urllib.parse import urljoin, urlsplit

import requests

from .. import VERSION_STRING

ALLOWED_HOSTS = frozenset({"github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com"})
DEFAULT_REPO = "zaax/morpheus"
REPO_ENV = "MORPHEUS_RELEASE_REPO"
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
MAX_REDIRECTS = 5
MAX_MANIFEST = 64 * 1024


class SourceError(Exception):
    pass


def repo() -> str:
    r = (os.environ.get(REPO_ENV) or DEFAULT_REPO).strip()
    if not REPO_RE.match(r) or ".." in r:
        raise SourceError(f"{REPO_ENV}: expected owner/name")
    return r


def asset_url(version: str, name: str) -> str:
    return f"https://github.com/{repo()}/releases/download/v{version}/{name}"


def check_url(url: str) -> str:
    """The URL if it is https on an allowed host (no userinfo, default port), else SourceError."""
    try:
        u = urlsplit(str(url))
        port = u.port
    except ValueError:
        raise SourceError("invalid release URL") from None
    if u.scheme != "https":
        raise SourceError("release URL must be https")
    if u.username or u.password or "@" in u.netloc:
        raise SourceError("release URL must not carry credentials")
    if port not in (None, 443):
        raise SourceError("release URL must use the default port")
    host = (u.hostname or "").lower().rstrip(".")
    if host not in ALLOWED_HOSTS:
        raise SourceError(f"release host {host or '?'} is not allowed")
    return url


def new_session() -> requests.Session:
    s = requests.Session()
    s.trust_env = False  # no proxies or .netrc credentials from the environment
    s.headers.update({"User-Agent": VERSION_STRING, "Accept": "application/octet-stream"})
    return s


def fetch(url: str, max_bytes: int, dest: Path | None = None, session=None, timeout=(10, 300)) -> bytes:
    """GET url (allowlisted, redirects only within the allowlist)."""
    s = session or new_session()
    for _ in range(MAX_REDIRECTS + 1):
        check_url(url)
        r = s.get(url, stream=True, allow_redirects=False, timeout=timeout)
        try:
            if r.status_code in (301, 302, 303, 307, 308):
                loc = r.headers.get("Location")
                if not loc:
                    raise SourceError(f"redirect without Location from {urlsplit(url).hostname}")
                url = urljoin(url, loc)
                continue
            if r.status_code != 200:
                raise SourceError(f"HTTP {r.status_code} from {urlsplit(url).hostname}")
            cl = r.headers.get("Content-Length", "")
            if cl.isdigit() and int(cl) > max_bytes:
                raise SourceError("release download too large")
            size = 0
            chunks: list[bytes] = []
            f = open(dest, "wb") if dest is not None else None
            try:
                for chunk in r.iter_content(1 << 16):
                    size += len(chunk)
                    if size > max_bytes:
                        raise SourceError("release download too large")
                    if f:
                        f.write(chunk)
                    else:
                        chunks.append(chunk)
            finally:
                if f:
                    f.close()
            return b"".join(chunks)
        finally:
            r.close()
    raise SourceError("too many redirects")


def fetch_manifest(version: str, session=None) -> dict:
    """manifest.json of the GitHub release v<version>."""
    raw = fetch(asset_url(version, "manifest.json"), MAX_MANIFEST, session=session, timeout=(10, 30))
    try:
        m = json.loads(raw)
    except ValueError:
        raise SourceError("manifest.json is not JSON") from None
    if not isinstance(m, dict) or str(m.get("version")) != version:
        raise SourceError("manifest.json does not match the offered version")
    return m
