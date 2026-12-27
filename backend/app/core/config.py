"""Central Pydantic Settings configuration for the WebKnit FastAPI backend.

All artifact, registry, and research paths are resolved relative to the single
canonical ``PROJECT_ROOT`` helper rather than hardcoded machine paths.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Annotated

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

PROJECT_ROOT: Path = Path(__file__).resolve().parents[3]


def resolve_project_path(raw_path: str | Path, project_root: Path | None = None) -> Path:
    """Resolve a project-relative path cleanly against ``PROJECT_ROOT``."""
    base = (project_root or PROJECT_ROOT).resolve()
    candidate = Path(raw_path)
    if candidate.is_absolute():
        return candidate.resolve()
    return (base / candidate).resolve()


class Settings(BaseSettings):
    """Validated central backend configuration loaded from environment / ``.env``."""

    model_config = SettingsConfigDict(
        env_prefix="WEBKNIT_",
        env_file=str(PROJECT_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # Application Identity
    app_name: str = "WebKnit"
    api_version: str = "v1"
    app_version: str = "0.8.0"
    env: str = "development"
    debug: bool = False

    # Server & Network Hardening
    backend_host: str = "127.0.0.1"
    backend_port: int = Field(default=8000, ge=1, le=65535)
    cors_origins: Annotated[list[str], NoDecode] = Field(
        default_factory=lambda: ["http://localhost:5173", "http://127.0.0.1:5173"]
    )
    allowed_hosts: Annotated[list[str], NoDecode] = Field(
        default_factory=lambda: ["127.0.0.1", "localhost", "testserver"]
    )

    # Relative Paths (resolved via resolve_project_path)
    model_name: str = "random_forest"
    model_artifact_path: str = "artifacts/models/random_forest/model.joblib"
    model_registry_path: str = "artifacts/model_metadata/model_registry.json"
    verified_brands_path: str = "data/registry/verified_brands.json"
    shared_hosting_path: str = "data/registry/shared_hosting_providers.json"
    threat_intel_providers_path: str = "data/registry/threat_intelligence_providers.json"
    research_metrics_dir: str = "research/metrics"
    research_experiments_dir: str = "research/experiments"
    regression_lab_dir: str = "research/regression_lab"
    manifests_dir: str = "data/manifests"
    log_dir: str = "logs"

    # Logging & Privacy
    log_level: str = "INFO"
    log_raw_urls: bool = False  # Strictly disabled by default to protect URL query tokens / PII

    # Validation, Batching, Caching & Process-Local Rate Limits
    max_url_length: int = Field(default=2048, ge=128, le=8192)
    max_batch_size: int = Field(default=20, ge=1, le=50)
    max_request_body_bytes: int = Field(default=65536, ge=1024, le=1048576)
    research_cache_enabled: bool = True
    rate_limit_enabled: bool = True
    rate_limit_requests: int = Field(default=120, ge=1, le=10000)
    rate_limit_window_seconds: int = Field(default=60, ge=1, le=3600)

    # Block 8 Opt-In Live Security Checks (ALL disabled by default)
    enable_domain_lookups: bool = False
    enable_active_checks: bool = False
    enable_html_inspection: bool = False
    threat_intel_enabled: bool = False
    enable_external_intel: bool = False  # Legacy alias retained; never auto-enables providers

    # External Threat-Intelligence Providers (ALL disabled by default; keys never logged/exposed)
    cloudflare_security_enabled: bool = False
    phishtank_enabled: bool = False
    phishtank_api_key: str = Field(default="", repr=False)
    urlhaus_enabled: bool = False
    urlhaus_auth_key: str = Field(default="", repr=False)
    google_webrisk_enabled: bool = False
    google_webrisk_api_key: str = Field(default="", repr=False)

    # Strict Live-Check Timeouts, Redirect & Response Size Bounds
    dns_query_timeout_seconds: float = Field(default=2.0, ge=0.2, le=10.0)
    dns_total_timeout_seconds: float = Field(default=4.0, ge=0.5, le=15.0)
    rdap_timeout_seconds: float = Field(default=4.0, ge=0.5, le=15.0)
    tls_timeout_seconds: float = Field(default=3.0, ge=0.5, le=15.0)
    http_request_timeout_seconds: float = Field(default=4.0, ge=0.5, le=15.0)
    threat_intel_timeout_seconds: float = Field(default=4.0, ge=0.5, le=15.0)
    scan_timeout_seconds: float = Field(default=10.0, ge=1.0, le=30.0)
    max_redirects: int = Field(default=5, ge=0, le=10)
    html_max_wire_bytes: int = Field(default=524_288, ge=4096, le=2_097_152)
    html_max_decompressed_bytes: int = Field(default=1_048_576, ge=8192, le=4_194_304)
    live_max_batch_size: int = Field(default=5, ge=1, le=20)
    live_check_concurrency: int = Field(default=2, ge=1, le=4)

    @field_validator("env")
    @classmethod
    def _validate_env(cls, value: str) -> str:
        norm = value.strip().lower()
        allowed = {"development", "testing", "staging", "production"}
        if norm not in allowed:
            raise ValueError(f"WEBKNIT_ENV must be one of {sorted(allowed)}, got {value!r}")
        return norm

    @field_validator("log_level")
    @classmethod
    def _validate_log_level(cls, value: str) -> str:
        norm = value.strip().upper()
        allowed = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}
        if norm not in allowed:
            raise ValueError(f"WEBKNIT_LOG_LEVEL must be one of {sorted(allowed)}, got {value!r}")
        return norm

    @field_validator("cors_origins", "allowed_hosts", mode="before")
    @classmethod
    def _parse_csv_list(cls, value: object) -> list[str]:
        if isinstance(value, str):
            return [item.strip() for item in value.split(",") if item.strip()]
        if isinstance(value, (list, tuple)):
            return [str(item).strip() for item in value if str(item).strip()]
        return []

    @model_validator(mode="after")
    def _enforce_production_guardrails(self) -> Settings:
        if self.env == "production":
            if self.debug:
                raise ValueError("WEBKNIT_DEBUG must not be enabled when WEBKNIT_ENV=production")
            if "*" in self.cors_origins:
                raise ValueError("Wildcard CORS origins ('*') are prohibited in production")
            if self.log_raw_urls:
                raise ValueError("WEBKNIT_LOG_RAW_URLS must be false in production")
        if self.model_name != "random_forest":
            raise ValueError(
                "Only the Block 3 provisional production candidate ('random_forest') is permitted "
                "for live inference; automatic switching to experimental models is prohibited."
            )
        return self

    # Resolved path properties (never exposed publicly through API responses)
    @property
    def resolved_model_artifact_path(self) -> Path:
        return resolve_project_path(self.model_artifact_path)

    @property
    def resolved_model_registry_path(self) -> Path:
        return resolve_project_path(self.model_registry_path)

    @property
    def resolved_verified_brands_path(self) -> Path:
        return resolve_project_path(self.verified_brands_path)

    @property
    def resolved_shared_hosting_path(self) -> Path:
        return resolve_project_path(self.shared_hosting_path)

    @property
    def resolved_research_metrics_dir(self) -> Path:
        return resolve_project_path(self.research_metrics_dir)

    @property
    def resolved_research_experiments_dir(self) -> Path:
        return resolve_project_path(self.research_experiments_dir)

    @property
    def resolved_regression_lab_dir(self) -> Path:
        return resolve_project_path(self.regression_lab_dir)

    @property
    def resolved_manifests_dir(self) -> Path:
        return resolve_project_path(self.manifests_dir)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached central application settings."""
    return Settings()


def clear_settings_cache() -> None:
    """Clear cached settings (useful in isolated configuration tests)."""
    get_settings.cache_clear()
