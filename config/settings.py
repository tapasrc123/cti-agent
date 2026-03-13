"""
CTI Agent - Configuration Settings
Loaded from .env via pydantic-settings
"""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import List, Optional

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # ── Application ──────────────────────────────────────────
    app_name: str = "CTI Agent"
    app_version: str = "1.0.0"
    app_host: str = "0.0.0.0"
    app_port: int = 8000
    app_env: str = "development"
    debug: bool = False
    secret_key: str = "insecure-default-change-me-in-production"

    # ── Database ─────────────────────────────────────────────
    db_url: str = "postgresql://cti_user:password@localhost:5432/cti_agent"
    db_pool_size: int = 10
    db_max_overflow: int = 20

    # ── Collection ────────────────────────────────────────────
    collect_interval_hours: int = 1
    enrichment_enabled: bool = True
    max_iocs_per_collection: int = 5000

    # ── API Keys ─────────────────────────────────────────────
    otx_api_key: Optional[str] = None
    virustotal_api_key: Optional[str] = None
    phishtank_api_key: Optional[str] = None
    maxmind_license_key: Optional[str] = None
    geoip_db_path: str = "data/geoip/GeoLite2-City.mmdb"
    nvd_api_key: Optional[str] = None
    # Abuse.ch API key — required for ThreatFox (free, register at abuse.ch)
    abuse_ch_api_key: Optional[str] = None

    # ── Alerting ─────────────────────────────────────────────
    slack_webhook_url: Optional[str] = None
    slack_channel: str = "#cti-alerts"
    slack_alert_severity: str = "HIGH"

    # ── Rate Limiting ────────────────────────────────────────
    # Set RATE_LIMIT_ENABLED=false to disable entirely (e.g. behind a trusted proxy)
    rate_limit_enabled: bool = True
    rate_limit_per_minute: int = 5
    rate_limit_burst: int = 10

    # ── IOC Retention ─────────────────────────────────────────
    # How many days to keep IOCs in the database.
    # Leave unset (or 0) to retain forever.
    # When set, a daily job deletes IOCs whose last_seen is older than this.
    ioc_retention_days: Optional[int] = None

    # ── Cloudflare ────────────────────────────────────────────
    origin_url: str = "http://localhost:8000"
    cf_worker_token: Optional[str] = None

    # ── STIX / TAXII ─────────────────────────────────────────
    taxii_title: str = "CTI Agent Threat Intelligence"
    taxii_description: str = "Automated CTI feeds"
    taxii_contact: str = "admin@example.com"

    # ── MISP ─────────────────────────────────────────────────
    misp_feed_urls: Optional[str] = None  # comma-separated

    # ── Logging ──────────────────────────────────────────────
    log_level: str = "INFO"
    log_file: str = "logs/cti-agent.log"

    # ── Computed ─────────────────────────────────────────────
    @property
    def is_production(self) -> bool:
        return self.app_env.lower() == "production"

    @property
    def misp_feed_list(self) -> List[str]:
        """Return user-configured extra MISP feed URLs (from MISP_FEED_URLS env var).
        The built-in DEFAULT_FEEDS list in collectors/misp_feeds.py already covers
        CIRCL, Botvrij, Tor exits, IPSum, Emerging Threats, and Feodo CSV.
        Only add extra URLs here if you want to extend beyond those defaults."""
        if self.misp_feed_urls:
            return [u.strip() for u in self.misp_feed_urls.split(",") if u.strip()]
        return []

    @property
    def base_dir(self) -> Path:
        return Path(__file__).parent.parent

    @field_validator("log_level")
    @classmethod
    def validate_log_level(cls, v: str) -> str:
        valid = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}
        if v.upper() not in valid:
            raise ValueError(f"log_level must be one of {valid}")
        return v.upper()


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
