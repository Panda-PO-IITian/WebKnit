"""Common normalized evidence schemas for WebKnit's Block 7 & Block 8 decision engine.

Architectural role:
    Every upstream evidence source (Block 3 Statistical ML, Block 5 Domain
    Intelligence, factual URL structure inspection, and Block 8 opt-in live
    security adapters) is normalized into ``NormalizedEvidenceItem`` records
    inside one ``EvidenceLedger`` before any decision rule or explanation
    template inspects it.

    No numeric weights or probability conversions exist here.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator


class EvidenceSourceType(StrEnum):
    """Canonical identifiers for WebKnit offline and live security evidence sources."""

    ML_CLASSIFIER = "ml_classifier"
    DOMAIN_INTELLIGENCE = "domain_intelligence"
    URL_STRUCTURE = "url_structure"
    # Block 8 opt-in live & external security check sources
    DNS = "dns"
    RDAP = "rdap"
    TLS = "tls"
    REDIRECT_ANALYSIS = "redirect_analysis"
    LIVE_PAGE_INSPECTION = "live_page_inspection"
    THREAT_INTELLIGENCE = "threat_intelligence"


class EvidenceStatus(StrEnum):
    """Six semantically distinct evidence states mandated across Blocks 7 & 8."""

    POSITIVE = "positive"
    NEGATIVE = "negative"
    INCONCLUSIVE = "inconclusive"
    UNAVAILABLE = "unavailable"
    NOT_REQUESTED = "not_requested"
    ERROR = "error"


class EvidenceDirection(StrEnum):
    """Four directional classifications mandated across Blocks 7 & 8."""

    CONCERNING = "concerning"
    REASSURING = "reassuring"
    NEUTRAL = "neutral"
    UNKNOWN = "unknown"


class EvidenceStrength(StrEnum):
    """Qualitative strength classification (never a probability or numeric weight)."""

    LOW = "low"
    MODERATE = "moderate"
    STRONG = "strong"


class EvidenceScope(StrEnum):
    """Granularity scope distinguishing URL/page-level evidence from domain ownership (Block 8)."""

    EXACT_URL = "exact_url"
    HOSTNAME = "hostname"
    REGISTRABLE_DOMAIN = "registrable_domain"
    PAGE_CONTENT = "page_content"
    REDIRECT_DESTINATION = "redirect_destination"
    PROVIDER_DATABASE_RECORD = "provider_database_record"
    URL_STRING = "url_string"


FUTURE_BLOCK8_SOURCES: tuple[EvidenceSourceType, ...] = (
    EvidenceSourceType.DNS,
    EvidenceSourceType.RDAP,
    EvidenceSourceType.TLS,
    EvidenceSourceType.REDIRECT_ANALYSIS,
    EvidenceSourceType.LIVE_PAGE_INSPECTION,
    EvidenceSourceType.THREAT_INTELLIGENCE,
)


class NormalizedEvidenceItem(BaseModel):
    """Atomic, strictly typed evidence record inside WebKnit's Evidence Ledger."""

    model_config = ConfigDict(extra="forbid")

    evidence_id: str = Field(min_length=3, max_length=64)
    source: EvidenceSourceType
    category: str = Field(min_length=2, max_length=80)
    reason_code: str = Field(min_length=2, max_length=96)
    status: EvidenceStatus
    direction: EvidenceDirection
    strength: EvidenceStrength | None = None
    scope: EvidenceScope | None = None
    freshness: str | None = None  # "fresh", "stale", "cached_valid", "unverified", "unknown"
    description: str = Field(min_length=5)
    details: dict[str, Any] = Field(default_factory=dict)
    timestamp_utc: str = Field(min_length=10)
    source_version: str | None = None
    limitations: list[str] = Field(default_factory=list)
    privacy_notes: list[str] = Field(default_factory=list)

    @field_validator("reason_code")
    @classmethod
    def _normalize_reason_code(cls, value: str) -> str:
        cleaned = value.strip().upper()
        if not cleaned:
            raise ValueError("reason_code must be a non-empty string")
        return cleaned


class FutureSecurityCheckSlot(BaseModel):
    """Structured status slot for Block 8 opt-in live/external security integrations."""

    model_config = ConfigDict(extra="forbid")

    source_name: EvidenceSourceType
    check_status: EvidenceStatus = EvidenceStatus.NOT_REQUESTED
    checked: bool = False
    direction: EvidenceDirection = EvidenceDirection.UNKNOWN
    strength: EvidenceStrength | None = None
    provider_version: str | None = None
    timestamp_utc: str | None = None
    summary: str | None = None
    error_state: str | None = None
    limitations: list[str] = Field(default_factory=list)


class EvidenceLedger(BaseModel):
    """Complete normalized, deduplicated evidence collection for one single URL scan."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = "1.1"
    scan_id: str
    submitted_url: str
    normalized_url: str | None = None
    evaluated_at_utc: str
    items: list[NormalizedEvidenceItem] = Field(default_factory=list)
    future_check_slots: list[FutureSecurityCheckSlot] = Field(default_factory=list)
    normalization_warnings: list[str] = Field(default_factory=list)
    duplicate_items_dropped: int = 0

    def by_id(self) -> dict[str, NormalizedEvidenceItem]:
        """Return an O(1) lookup map from evidence_id to NormalizedEvidenceItem."""
        return {item.evidence_id: item for item in self.items}

    def by_source(self, source: EvidenceSourceType) -> list[NormalizedEvidenceItem]:
        """Filter ledger items belonging to one evidence source."""
        return [item for item in self.items if item.source == source]

    def by_reason_code(self, reason_code: str) -> list[NormalizedEvidenceItem]:
        """Filter ledger items matching one canonical reason code."""
        target = reason_code.strip().upper()
        return [item for item in self.items if item.reason_code == target]
