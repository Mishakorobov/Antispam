import os
import secrets
from pathlib import Path
from pydantic import BaseModel, Field

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
CACHE_DIR = DATA_DIR / "downloads"
DEFAULT_DB_PATH = DATA_DIR / "antispam_registry.db"

# Ephemeral per-process fallback key used ONLY in dev/test when ANTISPAM_ADMIN_API_KEY is unset.
# In production (ANTISPAM_ENV=production), missing ANTISPAM_ADMIN_API_KEY keeps admin endpoints fail-closed.
_EPHEMERAL_DEV_ADMIN_KEY = secrets.token_urlsafe(32)


def _default_env() -> str:
    return os.getenv("ANTISPAM_ENV", "development").strip().lower()


def _default_admin_api_key() -> str:
    configured = os.getenv("ANTISPAM_ADMIN_API_KEY", "").strip()
    if configured:
        return configured
    if _default_env() in ("production", "prod"):
        return ""
    return _EPHEMERAL_DEV_ADMIN_KEY


def _default_trusted_proxies() -> list[str]:
    raw = os.getenv("ANTISPAM_TRUSTED_PROXIES", "127.0.0.1,::1,testclient")
    return [item.strip() for item in raw.split(",") if item.strip()]


def _default_cors_origins() -> list[str]:
    raw = os.getenv("ANTISPAM_CORS_ORIGINS", "*")
    return [item.strip() for item in raw.split(",") if item.strip()] or ["*"]


def _default_trusted_seeds() -> set[str]:
    return {
        h.strip().lower()
        for h in os.getenv("ANTISPAM_TRUSTED_SEEDS", "").split(",")
        if h.strip()
    }


def _default_ssl_verify() -> bool:
    raw = os.getenv("ANTISPAM_SSL_VERIFY", "true").strip().lower()
    return raw not in ("0", "false", "no", "off")


def _default_ca_bundle() -> str:
    return os.getenv("ANTISPAM_CA_BUNDLE", "").strip()


def _default_github_repo() -> str:
    return os.getenv("GITHUB_REPOSITORY", "Mishakorobov/Antispam")


def _default_github_token() -> str:
    return os.getenv("GITHUB_TOKEN", "") or os.getenv("GH_TOKEN", "")


class Settings(BaseModel):
    # Environment mode ('development', 'test', 'production')
    env: str = Field(default_factory=_default_env)

    # Database configuration (SQLite by default for Android offline compatibility; can be swapped with PostgreSQL)
    database_url: str = f"sqlite:///{DEFAULT_DB_PATH.as_posix()}"

    # Security & Admin Authentication
    admin_api_key: str = Field(default_factory=_default_admin_api_key)
    trusted_proxies: list[str] = Field(default_factory=_default_trusted_proxies)
    cors_origins: list[str] = Field(default_factory=_default_cors_origins)

    # Phase 2 & Phase 5: Anti-Abuse, Sybil Defense, CGNAT allowance & Clustering Thresholds
    default_device_trust_score: float = 1.0
    min_weight_threshold: float = 3.0
    min_distinct_def_for_hundred: int = 6
    max_reports_per_subnet_day: int = 4  # Edge Case 3: CGNAT mobile networks allowance (up to 4 independent devices)

    # Phase 4 & Phase 5: Velocity Spikes & iOS CallKit Export (Apple 50MB memory ceiling)
    velocity_window_minutes: int = 15
    velocity_weight_threshold: float = 1.8
    ios_export_max_numbers: int = 100_000  # Edge Case 4: Capped at 100k numbers to stay well below 50MB CallKit limit

    # Phase 6.3: Trusted Seed Devices ("Founder Mode" for bootstrap fleets)
    trusted_seed_devices: set[str] = Field(default_factory=_default_trusted_seeds)
    trusted_seed_trust_score: float = 3.0

    # Official Mintsifry open data URLs
    registry_sources: dict[str, str] = {
        "ABC-3xx": "https://opendata.digital.gov.ru/downloads/ABC-3xx.csv",
        "ABC-4xx": "https://opendata.digital.gov.ru/downloads/ABC-4xx.csv",
        "ABC-8xx": "https://opendata.digital.gov.ru/downloads/ABC-8xx.csv",
        "ABC-800": "https://opendata.digital.gov.ru/downloads/ABC-800.csv",
        "DEF-9xx": "https://opendata.digital.gov.ru/downloads/DEF-9xx.csv",
    }

    # Download settings
    download_timeout_seconds: float = 60.0
    ssl_verify: bool = Field(default_factory=_default_ssl_verify)
    ca_bundle: str = Field(default_factory=_default_ca_bundle)
    user_agent: str = (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/130.0.0.0 Safari/537.36"
    )

    # Validation constraints
    min_expected_records: int = 400_000

    # GitHub Mirror Fallback Configuration
    github_repository: str = Field(default_factory=_default_github_repo)
    github_token: str = Field(default_factory=_default_github_token)

    def get_httpx_verify(self) -> bool | str:
        """Return custom CA bundle path if configured, otherwise boolean ssl_verify."""
        if self.ca_bundle:
            return self.ca_bundle
        return self.ssl_verify


settings = Settings()
