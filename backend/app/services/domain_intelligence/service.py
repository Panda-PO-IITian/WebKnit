"""High-level reusable offline Domain Intelligence Service for WebKnit.

This service has ZERO FastAPI request/response coupling and performs strictly
offline analysis on the supplied URL string:
    * No DNS resolution.
    * No RDAP/WHOIS queries.
    * No HTTP requests, redirects, TLS handshakes, or HTML fetching.
    * No external API keys or remote storage of submitted URLs.
    * No final phishing verdict generation (structured evidence only).
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from backend.app.services.domain_intelligence.brand_mention_detector import detect_brand_mentions
from backend.app.services.domain_intelligence.brand_registry import (
    DEFAULT_SHARED_HOSTING_PATH,
    DEFAULT_VERIFIED_BRANDS_PATH,
    LoadedBrandRegistry,
    LoadedSharedHostingRegistry,
    load_brand_registry,
    load_shared_hosting_registry,
)
from backend.app.services.domain_intelligence.domain_parser import parse_url_context
from backend.app.services.domain_intelligence.evidence_builder import (
    build_domain_intelligence_response,
)
from backend.app.services.domain_intelligence.hostname_normalizer import normalize_hostname
from backend.app.services.domain_intelligence.idn_analyzer import (
    analyze_idn,
    load_unicode_security_tables,
)
from backend.app.services.domain_intelligence.official_domain_matcher import match_official_domain
from backend.app.services.domain_intelligence.schemas import DomainIntelligenceResponse
from backend.app.services.domain_intelligence.shared_hosting_detector import detect_shared_hosting
from backend.app.services.domain_intelligence.typosquatting_detector import (
    detect_brand_impersonation_and_lookalikes,
)


class DomainIntelligenceService:
    """Reusable, cached, strictly offline domain and brand intelligence analyzer."""

    def __init__(
        self,
        brand_registry_path: Path | str = DEFAULT_VERIFIED_BRANDS_PATH,
        shared_hosting_path: Path | str = DEFAULT_SHARED_HOSTING_PATH,
    ) -> None:
        self._brand_registry: LoadedBrandRegistry = load_brand_registry(brand_registry_path)
        self._hosting_registry: LoadedSharedHostingRegistry = load_shared_hosting_registry(
            shared_hosting_path
        )
        # Warm Unicode UTS #39 + UAX #24 tables once at service initialization
        load_unicode_security_tables()

    @property
    def brand_registry(self) -> LoadedBrandRegistry:
        return self._brand_registry

    @property
    def hosting_registry(self) -> LoadedSharedHostingRegistry:
        return self._hosting_registry

    def analyze(self, raw_url: str | None) -> DomainIntelligenceResponse:
        """Analyze a submitted URL string offline and return structured domain evidence."""
        parsed = parse_url_context(raw_url)
        normalized_host = normalize_hostname(parsed.original_hostname)

        official_domain = match_official_domain(normalized_host, self._brand_registry)
        hosting_result = detect_shared_hosting(
            normalized_host, self._hosting_registry, official_domain
        )
        idn_result = analyze_idn(normalized_host, self._brand_registry, official_domain)
        mentions = detect_brand_mentions(
            parsed, normalized_host, self._brand_registry, official_domain, hosting_result
        )
        impersonations, lookalikes = detect_brand_impersonation_and_lookalikes(
            parsed,
            normalized_host,
            self._brand_registry,
            official_domain,
            idn_result,
            hosting_result,
        )

        return build_domain_intelligence_response(
            parsed=parsed,
            normalized_host=normalized_host,
            brand_registry=self._brand_registry,
            hosting_registry=self._hosting_registry,
            official_domain=official_domain,
            impersonations=impersonations,
            lookalikes=lookalikes,
            mentions=mentions,
            idn_result=idn_result,
            hosting_result=hosting_result,
        )


@lru_cache(maxsize=1)
def get_default_service() -> DomainIntelligenceService:
    """Return the process-wide cached DomainIntelligenceService instance."""
    return DomainIntelligenceService()


def analyze_url(raw_url: str | None) -> DomainIntelligenceResponse:
    """Analyze a URL using the default cached offline DomainIntelligenceService."""
    return get_default_service().analyze(raw_url)
