from __future__ import annotations

import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import dotenv_values

PACKAGE_DIR = Path(__file__).resolve().parent
CODE_ROOT = PACKAGE_DIR.parent  # dir containing pyproject.toml (repo or releases/<v>)


def detect_home() -> Path:
    env = os.environ.get("MORPHEUS_HOME")
    if env:
        return Path(env).expanduser().resolve()
    # running from <home>/releases/<version>/morpheus
    if CODE_ROOT.parent.name == "releases":
        return CODE_ROOT.parent.parent
    return CODE_ROOT


_loaded = False


def load_env(home: Path | None = None) -> None:
    """Load <home>/.env into os.environ without overriding existing variables."""
    global _loaded
    if _loaded:
        return
    home = home or detect_home()
    env_file = home / ".env"
    if env_file.is_file():
        for k, v in dotenv_values(env_file).items():
            if v is not None and k not in os.environ:
                os.environ[k] = v
    _loaded = True


def _get(*names: str, default: str = "") -> str:
    for n in names:
        v = os.environ.get(n)
        if v not in (None, ""):
            return v
    return default


def _int(name: str, default: int, *alts: str) -> int:
    try:
        return int(_get(name, *alts, default=str(default)))
    except ValueError:
        return default


def _float(name: str, default: float) -> float:
    try:
        return float(_get(name, default=str(default)))
    except ValueError:
        return default


def _bool(name: str, default: bool) -> bool:
    v = _get(name, default="1" if default else "0").strip().lower()
    return v in ("1", "true", "yes", "on")


SECRET_NAME_RE = re.compile(r"(KEY|TOKEN|SECRET|PASSWORD|PASS|PAT|CREDENTIAL)S?$|_KEY_|PASSWORD", re.I)

# Provider keys forwarded to tool subprocesses (subfinder etc.)
PROVIDER_ENV = (
    "VIRUSTOTAL_API_KEY", "ALIENVAULT_API_KEY", "HACKERTARGET_API_KEY", "LEAKIX_API_KEY",
    "NETLAS_API_KEY", "CENSYS_PAT", "CENSYS_ORG_ID", "ABUSEIPDB_API_KEY", "SECURITYTRAILS_API_KEY",
    "SHODAN_API_KEY", "CHAOS_API_KEY", "GITHUB_TOKEN", "URLSCAN_API_KEY", "BEVIGIL_API_KEY",
    "FULLHUNT_API_KEY", "INTELX_API_KEY",
)


@dataclass
class Settings:
    home: Path
    api_url: str
    api_key: str
    capacity: int = 3
    poll_interval: int = 10
    heartbeat_interval: int = 30
    shell_jobs: bool = True
    state_dir: Path = field(default_factory=Path)
    log_dir: Path = field(default_factory=Path)
    log_level: str = "INFO"
    output_push_interval: int = 10
    stall_timeout: int = 300
    acunetix_url: str = ""
    acunetix_api_key: str = ""
    artex_url: str = ""
    artex_username: str = "ARTEX"
    artex_password: str = ""
    update_enabled: bool = True

    @property
    def db_path(self) -> Path:
        return self.state_dir / "morpheus.db"

    @property
    def jobs_dir(self) -> Path:
        return self.state_dir / "jobs"

    def ensure_dirs(self) -> None:
        for d in (self.state_dir, self.jobs_dir, self.log_dir):
            d.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.state_dir, 0o700)
        except OSError:
            pass


def default_log_dir() -> Path:
    """macOS: ~/Library/Logs/morpheus; elsewhere $XDG_STATE_HOME/morpheus/logs (~/.local/state/morpheus/logs)."""
    if sys.platform == "darwin":
        return Path.home() / "Library/Logs/morpheus"
    state = os.environ.get("XDG_STATE_HOME") or str(Path.home() / ".local/state")
    return Path(state) / "morpheus" / "logs"


def load_settings() -> Settings:
    home = detect_home()
    load_env(home)
    state_dir = Path(_get("MORPHEUS_STATE_DIR", default=str(home / "state"))).expanduser()
    if not state_dir.is_absolute():
        state_dir = home / state_dir
    log_dir = Path(_get("MORPHEUS_LOG_DIR", default=str(default_log_dir()))).expanduser()
    return Settings(
        home=home,
        api_url=_get("MORPHEUS_API_URL").rstrip("/"),
        api_key=_get("MORPHEUS_API_KEY"),
        capacity=max(1, _int("MORPHEUS_CAPACITY", 3)),
        poll_interval=max(2, _int("MORPHEUS_POLL_INTERVAL", 10)),
        heartbeat_interval=max(5, _int("MORPHEUS_HEARTBEAT_INTERVAL", 30)),
        shell_jobs=_bool("MORPHEUS_SHELL_JOBS", True),
        state_dir=state_dir,
        log_dir=log_dir,
        log_level=_get("MORPHEUS_LOG_LEVEL", default="INFO").upper(),
        output_push_interval=max(2, _int("MORPHEUS_OUTPUT_INTERVAL", 10)),
        stall_timeout=max(30, _int("MORPHEUS_STALL_TIMEOUT", 300)),
        acunetix_url=_get("ACUNETIX_URL").rstrip("/"),
        acunetix_api_key=_get("ACUNETIX_API_KEY"),
        artex_url=_get("ARTEX_URL", default="http://127.0.0.1:8787").rstrip("/"),
        artex_username=_get("ARTEX_USERNAME", default="ARTEX"),
        artex_password=_get("ARTEX_PASSWORD"),
        update_enabled=_bool("MORPHEUS_UPDATES", True),
    )


def secret_values() -> list[str]:
    """All values of secret-looking environment variables (for redaction)."""
    out = []
    for k, v in os.environ.items():
        if v and len(v) >= 6 and SECRET_NAME_RE.search(k):
            out.append(v)
    return out


def env_int(name: str, default: int) -> int:
    return _int(name, default)


def env_float(name: str, default: float) -> float:
    return _float(name, default)


def env_bool(name: str, default: bool) -> bool:
    return _bool(name, default)


def env_str(name: str, default: str = "") -> str:
    return _get(name, default=default)
