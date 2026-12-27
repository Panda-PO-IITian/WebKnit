"""WebKnit Block 8 provider-independent external threat-intelligence package."""

from backend.app.services.live_security.threat_intelligence.base import ThreatIntelProviderAdapter
from backend.app.services.live_security.threat_intelligence.google_webrisk import (
    GoogleWebRiskAdapter,
)
from backend.app.services.live_security.threat_intelligence.phishtank import PhishTankAdapter
from backend.app.services.live_security.threat_intelligence.privacy_gate import (
    PrivacyGateDecision,
    detect_sensitive_query_parameters,
    evaluate_third_party_privacy_gate,
)
from backend.app.services.live_security.threat_intelligence.provider_policy import (
    evaluate_provider_record_freshness,
)
from backend.app.services.live_security.threat_intelligence.provider_registry import (
    load_provider_inventory,
)
from backend.app.services.live_security.threat_intelligence.schemas import (
    ProviderLookupStatus,
    ThreatCategory,
    ThreatIntelProviderRecord,
    ThreatMatchScope,
)
from backend.app.services.live_security.threat_intelligence.service import (
    ThreatIntelligenceService,
)
from backend.app.services.live_security.threat_intelligence.urlhaus import URLhausAdapter

__all__ = [
    "GoogleWebRiskAdapter",
    "PhishTankAdapter",
    "PrivacyGateDecision",
    "ProviderLookupStatus",
    "ThreatCategory",
    "ThreatIntelProviderAdapter",
    "ThreatIntelProviderRecord",
    "ThreatIntelligenceService",
    "ThreatMatchScope",
    "URLhausAdapter",
    "detect_sensitive_query_parameters",
    "evaluate_provider_record_freshness",
    "evaluate_third_party_privacy_gate",
    "load_provider_inventory",
]
