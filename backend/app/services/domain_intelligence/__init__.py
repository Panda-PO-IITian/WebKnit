"""WebKnit Block 5 Domain Intelligence, Brand Verification, and Lookalike Detection package."""

from backend.app.services.domain_intelligence.brand_registry import (
    clear_registry_caches,
    load_brand_registry,
    load_shared_hosting_registry,
)
from backend.app.services.domain_intelligence.schemas import (
    AnalysisStatus,
    ContentTrust,
    DomainIntelligenceResponse,
    EvidenceCategory,
    HostingClassification,
    MatchPolicy,
    VerificationStatus,
)
from backend.app.services.domain_intelligence.service import (
    DomainIntelligenceService,
    analyze_url,
    get_default_service,
)

__all__ = [
    "AnalysisStatus",
    "ContentTrust",
    "DomainIntelligenceResponse",
    "DomainIntelligenceService",
    "EvidenceCategory",
    "HostingClassification",
    "MatchPolicy",
    "VerificationStatus",
    "analyze_url",
    "clear_registry_caches",
    "get_default_service",
    "load_brand_registry",
    "load_shared_hosting_registry",
]
