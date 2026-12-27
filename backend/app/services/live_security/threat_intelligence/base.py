"""Abstract base class for WebKnit external threat-intelligence provider adapters."""

from __future__ import annotations

from abc import ABC, abstractmethod

from backend.app.services.live_security.threat_intelligence.schemas import (
    ThreatIntelProviderRecord,
)


class ThreatIntelProviderAdapter(ABC):
    """Provider-independent interface decoupling WebKnit's policy engine from any single vendor."""

    @property
    @abstractmethod
    def provider_id(self) -> str:
        """Stable lowercase provider identifier (e.g., 'phishtank', 'urlhaus', 'google_webrisk')."""

    @property
    @abstractmethod
    def provider_name(self) -> str:
        """Human-readable provider name."""

    @property
    @abstractmethod
    def is_enabled(self) -> bool:
        """Return True ONLY when explicitly enabled in backend config AND required credentials exist."""

    @property
    @abstractmethod
    def missing_credentials(self) -> bool:
        """Return True when enabled in config but mandatory API credentials are absent."""

    @abstractmethod
    def lookup_url(self, target_url: str) -> ThreatIntelProviderRecord:
        """Perform a bounded, read-only lookup for ``target_url`` without submitting user data."""
