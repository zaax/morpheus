"""Download, verify, install and switch to a new release."""
from __future__ import annotations

import logging
import os
import re
import secrets
import shutil
import subprocess
import tarfile
import time
from pathlib import Path

from .. import __version__, bins
from . import github, guard
from .verify import VERSION_RE, VerifyError, verify_release, verify_signature_v2, version_key

log = logging.getLogger("morpheus.update")

MAX_TARBALL = 200 * 1024 * 1024
REQUIRED = ("morpheus/__init__.py", "pyproject.toml", "uv.lock")
FAILED_RETRY_S = 3600


class UpdateError(Exception):
    pass


def safe_extract(tarball: Path, dest: Path) -> None:
    """Extract only regular files/dirs with relative paths (tarfile 'data' filter + own checks)."""
    with tarfile.open(tarball, "r:gz") as tf:
        members = tf.getmembers()
        for m in members:
            name = m.name
            if name.startswith(("/", "\\")) or ".." in Path(name).parts or ":" in name.split("/")[0]:
                raise UpdateError(f"unsafe path in release: {name!r}")
            if not (m.isfile() or m.isdir()):
                raise UpdateError(f"unsupported member type in release: {name!r}")
        tf.extractall(dest, members=members, filter="data")


class Updater:
    def __init__(self, home: Path, *, uv: str | None = None, current_version: str = __version__,
                 pubkey=None, sync_timeout: int = 900, http=None):
        self.home = Path(home)
        self.http = http  # session for GitHub downloads (tests inject a fake)
        self.uv = uv
        self.current_version = current_version
        self.pubkey = pubkey
        self.sync_timeout = sync_timeout
        self.offer: dict | None = None
        self.failed: dict[str, float] = {}
        self.status: dict | None = guard.load_state(self.home).get("status")

    def consider(self, offer) -> bool:
        """Accept an update offer from the heartbeat."""
        if not isinstance(offer, dict):
            return self.offer is not None
        v = str(offer.get("version") or "")
        if not VERSION_RE.match(v) or v == self.current_version:
            return self.offer is not None
        if v in (guard.load_state(self.home).get("bad_versions") or []):
            return self.offer is not None
        if time.time() - self.failed.get(v, 0) < FAILED_RETRY_S:
            return self.offer is not None
        try:
            if version_key(v) <= version_key(self.current_version):
                raise VerifyError(f"{v} is not newer than the running {self.current_version} (downgrades are refused)")
            if not offer.get("sha256") and not offer.get("signature_v2"):
                offer = self._manifest_offer(v, offer)
            verify_signature_v2(v, str(offer.get("sha256") or ""), str(offer.get("signature_v2") or ""), self.pubkey)
        except VerifyError as e:
            self._fail(v, f"offer rejected: {e}")
            return self.offer is not None
        if not self.offer or self.offer.get("version") != v:
            log.info("update %s offered (current %s) - pausing new claims until idle", v, self.current_version)
        self.offer = {k: offer.get(k) for k in ("version", "sha256", "signature_v2", "size", "url")}
        return True

    def _fail(self, version: str, error: str) -> None:
        log.error("update %s failed: %s", version, error)
        self.failed[version] = time.time()
        self.status = {"version": version, "state": "failed", "error": error[:500]}
        st = guard.load_state(self.home)
        st["status"] = self.status
        guard.save_state(self.home, st)
        if self.offer and self.offer.get("version") == version:
            self.offer = None

    def apply(self) -> bool:
        """Install the pending offer and switch `current`."""
        offer = self.offer
        if not offer:
            return False
        v = offer["version"]
        try:
            self._install(v, offer)
        except Exception as e:
            self._fail(v, f"{type(e).__name__}: {e}")
            return False
        self.offer = None
        return True

    def _install(self, v: str, offer: dict) -> None:
        rel_root = self.home / "releases"
        rel_root.mkdir(parents=True, exist_ok=True)
        dl_dir = self.home / "state" / "updates"
        dl_dir.mkdir(parents=True, exist_ok=True)
        tarball = dl_dir / f"morpheus-{v}.tar.gz"
        self._download(v, tarball, offer)
        verify_release(tarball, v, offer["sha256"], offer.get("signature_v2") or "", self.pubkey)
        log.info("update %s: signature_v2 + sha256 verified", v)

        tmp = rel_root / f".tmp-{v}-{secrets.token_hex(4)}"
        tmp.mkdir()
        try:
            safe_extract(tarball, tmp)
            for req in REQUIRED:
                if not (tmp / req).is_file():
                    raise UpdateError(f"release is missing {req}")
            m = re.search(r'__version__\s*=\s*"([^"]+)"', (tmp / "morpheus/__init__.py").read_text())
            if not m or m.group(1) != v:
                raise UpdateError(f"release version mismatch (package says {m.group(1) if m else '?'})")
            final = rel_root / v
            if final.exists():
                if guard.current_version(self.home) == v:
                    raise UpdateError(f"{v} is already the current release")
                shutil.rmtree(final)
            os.replace(tmp, final)
        except BaseException:
            shutil.rmtree(tmp, ignore_errors=True)
            raise
        try:
            self._uv_sync(final)  # venvs contain absolute paths: create it at its final location
            self._self_check(final)
        except BaseException:
            shutil.rmtree(final, ignore_errors=True)
            raise
        prev = guard.current_version(self.home)
        st = guard.load_state(self.home)
        st.update({"current": v, "previous": prev, "switched_at": time.time(), "pending_verify": True, "starts": [],
                   "status": {"version": v, "state": "installing", "error": None}})
        guard.save_state(self.home, st)
        guard.switch_current(self.home, v)
        removed = guard.prune(self.home)
        try:
            tarball.unlink()
        except OSError:
            pass
        log.info("update %s installed and activated (previous %s, pruned %s) - restarting", v, prev, removed or "-")

    def _manifest_offer(self, v: str, offer: dict) -> dict:
        """An offer with only a version."""
        try:
            m = github.fetch_manifest(v, session=self.http)
            url = offer.get("url") or github.asset_url(v, f"morpheus-{v}.tar.gz")
        except (github.SourceError, OSError, ValueError) as e:  # requests errors are OSErrors
            raise VerifyError(f"no manifest for {v}: {e}") from None
        return {**offer, **{k: m.get(k) for k in ("sha256", "signature_v2", "size")}, "url": url}

    def _download(self, v: str, dest: Path, offer: dict | None = None) -> None:
        offer = offer or {}
        part = dest.with_suffix(".part")
        url = offer.get("url") or github.asset_url(v, f"morpheus-{v}.tar.gz")
        try:
            github.check_url(url)
            cap = MAX_TARBALL
            if str(offer.get("size") or "").isdigit():
                cap = min(MAX_TARBALL, int(offer["size"]) + 1024)
            github.fetch(url, cap, dest=part, session=self.http)
            os.replace(part, dest)
            log.info("update %s downloaded from %s", v, url.split("?")[0])
            return
        except (github.SourceError, OSError) as e:
            part.unlink(missing_ok=True)
            raise UpdateError(f"download from {url.split('?')[0]} failed: {e}") from None

    def _uv_sync(self, path: Path) -> None:
        """Dependencies only, exactly as locked."""
        uv = self.uv or bins.find("uv") or str(Path.home() / ".local/bin/uv")
        p = subprocess.run([uv, "sync", "--frozen", "--no-dev", "--no-install-project", "--quiet"], cwd=path,
                           env=minimal_env(), capture_output=True, text=True, timeout=self.sync_timeout)
        if p.returncode != 0:
            raise UpdateError(f"uv sync failed: {(p.stderr or p.stdout)[-500:]}")
        install_pth(path)

    def _self_check(self, path: Path) -> None:
        py = path / ".venv" / "bin" / "python"
        env = minimal_env()
        env["MORPHEUS_HOME"] = str(self.home)
        p = subprocess.run([str(py), "-I", "-m", "morpheus", "selfcheck"], cwd=path, env=env, capture_output=True,
                           text=True, timeout=120)
        if p.returncode != 0:
            raise UpdateError(f"self-check failed: {(p.stderr or p.stdout)[-500:]}")


def minimal_env() -> dict[str, str]:
    env = {k: os.environ[k] for k in ("HOME", "LANG", "TMPDIR", "USER", "LOGNAME") if k in os.environ}
    env["PATH"] = bins.tool_path_env()
    return env


def install_pth(release: Path) -> Path:
    """Put <release> on the venv's sys.path (what an editable install does, without a build backend)."""
    release = release.resolve()
    sp = sorted((release / ".venv" / "lib").glob("python3.*/site-packages"))
    if len(sp) != 1:
        raise UpdateError(f"cannot find the release venv's site-packages ({len(sp)} candidates)")
    pth = sp[0] / "_morpheus_release.pth"
    pth.write_text(str(release) + "\n")
    return pth
