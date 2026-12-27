"""Evidence normalization converting heterogeneous service outputs into an ``EvidenceLedger``.

Design guarantees:
    * Never mutates upstream ``ModelEvidenceResponse`` or ``DomainEvidenceBlock``.
    * Validates ML prediction/threshold consistency and rejects missing or
      inconsistent scores as explicit ``error`` items instead of silent trust.
    * Preserves ``verified_domain_does_not_imply_page_safety = True``.
    * Strictly classifies path/query brand mentions and shared hosting as
      ``neutral`` context so neither can independently escalate risk.
    * Deduplicates identical evidence records and flags unrecognized reason
      codes safely without escalating verdicts.
    * Populates all six future Block 8 security slots as ``not_requested``
      unless a future adapter supplies real structured evidence.
"""

from __future__ import annotations

import math
import re
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from backend.app.schemas.common import ComponentStatus
from backend.app.services.domain_intelligence.schemas import (
    AnalysisStatus,
    EvidenceCategory,
    HostingClassification,
)

if TYPE_CHECKING:
    from backend.app.schemas.scan import DomainEvidenceBlock, ModelEvidenceResponse
from backend.app.services.explanation_engine.evidence_models import (
    FUTURE_BLOCK8_SOURCES,
    EvidenceDirection,
    EvidenceLedger,
    EvidenceSourceType,
    EvidenceStatus,
    EvidenceStrength,
    FutureSecurityCheckSlot,
    NormalizedEvidenceItem,
)
from backend.app.services.explanation_engine.reason_code_catalog import (
    get_reason_definition,
    is_known_reason_code,
)
from ml.data.url_normalization import normalize_url

_TOKEN_SPLIT_RE = re.compile(r"[^a-z0-9]+")
_OBSERVABLE_AUTH_WORDS: tuple[str, ...] = (
    "login",
    "signin",
    "verify",
    "account",
    "password",
    "secure",
    "banking",
    "confirm",
    "recover",
    "update",
    "wallet",
    "auth",
)
_AUTH_WORD_SET: frozenset[str] = frozenset(_OBSERVABLE_AUTH_WORDS)
_SCORE_TOLERANCE = 1e-9

_FUTURE_SLOT_LIMITATIONS: dict[EvidenceSourceType, str] = {
    EvidenceSourceType.DNS: "Live DNS resolution was not requested for this scan (opt-in check; disabled by default).",
    EvidenceSourceType.RDAP: "Domain registration age and RDAP metadata were not requested for this scan (opt-in check; disabled by default).",
    EvidenceSourceType.TLS: "Live TLS certificate inspection was not requested for this scan (opt-in check; disabled by default).",
    EvidenceSourceType.REDIRECT_ANALYSIS: "HTTP redirect-chain inspection was not requested for this scan (opt-in check; disabled by default).",
    EvidenceSourceType.LIVE_PAGE_INSPECTION: "Live webpage content inspection was not requested for this scan (opt-in check; disabled by default).",
    EvidenceSourceType.THREAT_INTELLIGENCE: "External threat-intelligence lookups were not requested for this scan (opt-in check; disabled by default).",
}


def _validate_iso_timestamp(ts: str | None, fallback_ts: str, warnings: list[str], ctx: str) -> str:
    """Validate an ISO-8601 timestamp or safely fall back while recording a warning."""
    if not ts or not isinstance(ts, str) or len(ts.strip()) < 10:
        warnings.append(f"Missing source timestamp on {ctx}; defaulted to scan evaluation timestamp.")
        return fallback_ts
    cleaned = ts.strip()
    try:
        datetime.fromisoformat(cleaned.replace("Z", "+00:00"))
        return cleaned
    except ValueError:
        warnings.append(
            f"Malformed source timestamp on {ctx}; defaulted to scan evaluation timestamp."
        )
        return fallback_ts


def _extract_observable_auth_wording(raw_url: str) -> tuple[list[str], list[str]]:
    """Extract directly visible sign-in/account tokens from the URL string (factual only).

    This strictly inspects the visible URL text and NEVER attributes a machine-learning
    prediction to any specific feature.
    """
    parsed = normalize_url(raw_url)
    if not parsed.is_valid_url:
        return ([], [])

    found_words: list[str] = []
    locations: list[str] = []

    components = (
        ("path", parsed.path.lower()),
        ("query", parsed.query.lower()),
        ("hostname", parsed.subdomain.lower()),
    )
    for loc, text in components:
        if not text:
            continue
        tokens = [tok for tok in _TOKEN_SPLIT_RE.split(text) if tok]
        matched_here = [tok for tok in tokens if tok in _AUTH_WORD_SET]
        if matched_here:
            if loc not in locations:
                locations.append(loc)
            for word in matched_here:
                if word not in found_words:
                    found_words.append(word)

    return (found_words[:4], locations)


def _normalize_ml_evidence(
    model_evidence: ModelEvidenceResponse | None,
    *,
    timestamp_utc: str,
    warnings: list[str],
) -> list[NormalizedEvidenceItem]:
    """Normalize Block 3 ML inference output while enforcing strict score/threshold consistency."""
    if model_evidence is None:
        defn = get_reason_definition("ML_MODEL_UNAVAILABLE")
        return [
            NormalizedEvidenceItem(
                evidence_id="ev_ml_01",
                source=EvidenceSourceType.ML_CLASSIFIER,
                category=defn.category,
                reason_code=defn.code,
                status=EvidenceStatus.UNAVAILABLE,
                direction=EvidenceDirection.UNKNOWN,
                strength=None,
                description=defn.plain_summary,
                details={"model_name": "random_forest"},
                timestamp_utc=timestamp_utc,
                source_version=None,
                limitations=list(defn.limitations),
            )
        ]

    src_ver = model_evidence.model_version
    base_details: dict[str, Any] = {
        "model_name": model_evidence.model_name,
        "model_version": model_evidence.model_version,
        "feature_schema_version": model_evidence.feature_schema_version,
        "feature_count": model_evidence.feature_count,
        "score_semantics": model_evidence.score_semantics,
        "calibrated_probability": model_evidence.calibrated_probability,
        "operating_threshold": model_evidence.operating_threshold,
        "raw_score": model_evidence.raw_score,
        "predicted_class": model_evidence.predicted_class,
        "predicted_label": model_evidence.predicted_label,
        "artifact_integrity_verified": model_evidence.artifact_integrity_verified,
    }

    if model_evidence.status == ComponentStatus.UNAVAILABLE:
        code = (
            "ML_MODEL_INTEGRITY_FAILED"
            if model_evidence.error_code == "MODEL_INTEGRITY_ERROR"
            else "ML_MODEL_UNAVAILABLE"
        )
        defn = get_reason_definition(code)
        return [
            NormalizedEvidenceItem(
                evidence_id="ev_ml_01",
                source=EvidenceSourceType.ML_CLASSIFIER,
                category=defn.category,
                reason_code=defn.code,
                status=EvidenceStatus.UNAVAILABLE,
                direction=EvidenceDirection.UNKNOWN,
                strength=None,
                description=defn.plain_summary,
                details={**base_details, "error_code": model_evidence.error_code},
                timestamp_utc=timestamp_utc,
                source_version=src_ver,
                limitations=list(defn.limitations),
            )
        ]

    if model_evidence.status in {ComponentStatus.ERROR, ComponentStatus.INVALID_INPUT}:
        defn = get_reason_definition("ML_INFERENCE_ERROR")
        return [
            NormalizedEvidenceItem(
                evidence_id="ev_ml_01",
                source=EvidenceSourceType.ML_CLASSIFIER,
                category=defn.category,
                reason_code=defn.code,
                status=EvidenceStatus.ERROR,
                direction=EvidenceDirection.UNKNOWN,
                strength=None,
                description=defn.plain_summary,
                details={**base_details, "error_code": model_evidence.error_code},
                timestamp_utc=timestamp_utc,
                source_version=src_ver,
                limitations=list(defn.limitations),
            )
        ]

    # Status == SUCCESS: enforce strict Section 5 score, label, and threshold consistency
    raw_score = model_evidence.raw_score
    threshold = model_evidence.operating_threshold
    pred_class = model_evidence.predicted_class
    pred_label = model_evidence.predicted_label

    if (
        raw_score is None
        or threshold is None
        or not math.isfinite(raw_score)
        or not math.isfinite(threshold)
    ):
        warnings.append("ML success payload lacked a finite raw_score or operating_threshold.")
        defn = get_reason_definition("ML_SCORE_MISSING")
        return [
            NormalizedEvidenceItem(
                evidence_id="ev_ml_01",
                source=EvidenceSourceType.ML_CLASSIFIER,
                category=defn.category,
                reason_code=defn.code,
                status=EvidenceStatus.ERROR,
                direction=EvidenceDirection.UNKNOWN,
                strength=None,
                description=defn.plain_summary,
                details=base_details,
                timestamp_utc=timestamp_utc,
                source_version=src_ver,
                limitations=list(defn.limitations),
            )
        ]

    expected_class = 1 if raw_score + _SCORE_TOLERANCE >= threshold else 0
    expected_label = "phishing" if expected_class == 1 else "legitimate"
    if (
        pred_class not in (0, 1)
        or pred_class != expected_class
        or (pred_label is not None and pred_label.lower() != expected_label)
    ):
        warnings.append(
            f"ML prediction/threshold inconsistency detected: predicted_class={pred_class}, "
            f"predicted_label={pred_label!r}, raw_score={raw_score}, threshold={threshold}."
        )
        defn = get_reason_definition("ML_PREDICTION_INCONSISTENT")
        return [
            NormalizedEvidenceItem(
                evidence_id="ev_ml_01",
                source=EvidenceSourceType.ML_CLASSIFIER,
                category=defn.category,
                reason_code=defn.code,
                status=EvidenceStatus.ERROR,
                direction=EvidenceDirection.UNKNOWN,
                strength=None,
                description=defn.plain_summary,
                details={
                    **base_details,
                    "expected_class_from_threshold": expected_class,
                    "expected_label_from_threshold": expected_label,
                },
                timestamp_utc=timestamp_utc,
                source_version=src_ver,
                limitations=list(defn.limitations),
            )
        ]

    # Valid, consistent ML prediction
    if pred_class == 1:
        defn = get_reason_definition("ML_PHISHING_PATTERN_FLAG")
        return [
            NormalizedEvidenceItem(
                evidence_id="ev_ml_01",
                source=EvidenceSourceType.ML_CLASSIFIER,
                category=defn.category,
                reason_code=defn.code,
                status=EvidenceStatus.POSITIVE,
                direction=EvidenceDirection.CONCERNING,
                strength=EvidenceStrength.MODERATE,
                description=defn.plain_summary,
                details=base_details,
                timestamp_utc=timestamp_utc,
                source_version=src_ver,
                limitations=list(defn.limitations),
            )
        ]

    defn = get_reason_definition("ML_LEGITIMATE_PATTERN_RESULT")
    return [
        NormalizedEvidenceItem(
            evidence_id="ev_ml_01",
            source=EvidenceSourceType.ML_CLASSIFIER,
            category=defn.category,
            reason_code=defn.code,
            status=EvidenceStatus.NEGATIVE,
            direction=EvidenceDirection.REASSURING,
            strength=EvidenceStrength.LOW,
            description=defn.plain_summary,
            details=base_details,
            timestamp_utc=timestamp_utc,
            source_version=src_ver,
            limitations=list(defn.limitations),
        )
    ]


def _normalize_domain_evidence(
    domain_evidence: DomainEvidenceBlock | None,
    *,
    timestamp_utc: str,
) -> list[NormalizedEvidenceItem]:
    """Normalize untouched Block 5 domain intelligence evidence into ledger items."""
    if domain_evidence is None or domain_evidence.status == ComponentStatus.UNAVAILABLE:
        defn = get_reason_definition("DOMAIN_SERVICE_UNAVAILABLE")
        return [
            NormalizedEvidenceItem(
                evidence_id="ev_dom_01",
                source=EvidenceSourceType.DOMAIN_INTELLIGENCE,
                category=defn.category,
                reason_code=defn.code,
                status=EvidenceStatus.UNAVAILABLE,
                direction=EvidenceDirection.UNKNOWN,
                strength=None,
                description=defn.plain_summary,
                details={"error_code": domain_evidence.error_code if domain_evidence else None},
                timestamp_utc=timestamp_utc,
                source_version=None,
                limitations=list(defn.limitations),
            )
        ]

    dom_version = (
        f"analyzer:{domain_evidence.metadata.analyzer_version}/registry:{domain_evidence.metadata.registry_version}"
        if domain_evidence.metadata is not None
        else None
    )

    if domain_evidence.status == ComponentStatus.ERROR:
        defn = get_reason_definition("DOMAIN_ANALYSIS_FAILED")
        return [
            NormalizedEvidenceItem(
                evidence_id="ev_dom_01",
                source=EvidenceSourceType.DOMAIN_INTELLIGENCE,
                category=defn.category,
                reason_code=defn.code,
                status=EvidenceStatus.ERROR,
                direction=EvidenceDirection.UNKNOWN,
                strength=None,
                description=defn.plain_summary,
                details={"error_code": domain_evidence.error_code},
                timestamp_utc=timestamp_utc,
                source_version=dom_version,
                limitations=list(defn.limitations),
            )
        ]

    if (
        domain_evidence.status == ComponentStatus.INVALID_INPUT
        or domain_evidence.analysis_status == AnalysisStatus.INVALID_INPUT
    ):
        defn = get_reason_definition("DOMAIN_INVALID_INPUT")
        return [
            NormalizedEvidenceItem(
                evidence_id="ev_dom_01",
                source=EvidenceSourceType.DOMAIN_INTELLIGENCE,
                category=defn.category,
                reason_code=defn.code,
                status=EvidenceStatus.ERROR,
                direction=EvidenceDirection.UNKNOWN,
                strength=None,
                description=defn.plain_summary,
                details={
                    "parse_error": (
                        domain_evidence.domain_analysis.parse_error
                        if domain_evidence.domain_analysis
                        else None
                    )
                },
                timestamp_utc=timestamp_utc,
                source_version=dom_version,
                limitations=list(defn.limitations),
            )
        ]

    items: list[NormalizedEvidenceItem] = []
    dom_analysis = domain_evidence.domain_analysis
    official = domain_evidence.official_domain
    brand = domain_evidence.brand_analysis
    idn = domain_evidence.idn_analysis
    hosting = domain_evidence.hosting_analysis

    # 1. Verified Official Domain Match (reassuring, always preserving page-safety caveat)
    if official is not None and official.status == AnalysisStatus.VERIFIED:
        is_exact = official.evidence_category == EvidenceCategory.BRAND_EXACT_MATCH
        code = "OFFICIAL_DOMAIN_EXACT_MATCH" if is_exact else "OFFICIAL_DOMAIN_SUBDOMAIN_MATCH"
        defn = get_reason_definition(code)
        brand_label = official.display_name or official.brand_id or "a verified organisation"
        items.append(
            NormalizedEvidenceItem(
                evidence_id="ev_dom_official_01",
                source=EvidenceSourceType.DOMAIN_INTELLIGENCE,
                category=defn.category,
                reason_code=defn.code,
                status=EvidenceStatus.POSITIVE,
                direction=EvidenceDirection.REASSURING,
                strength=EvidenceStrength.MODERATE,
                description=(
                    f"The main domain matches {brand_label}'s verified official domain "
                    f"({official.matched_domain})."
                ),
                details={
                    "brand_id": official.brand_id,
                    "display_name": official.display_name,
                    "category": official.category,
                    "matched_domain": official.matched_domain,
                    "match_type": official.match_type,
                    "hosts_user_generated_content": bool(official.hosts_user_generated_content),
                    "verified_domain_does_not_imply_page_safety": True,
                    "source_url": official.source_url,
                },
                timestamp_utc=timestamp_utc,
                source_version=dom_version,
                limitations=list(defn.limitations),
            )
        )

    # 2. Possible Brand Impersonation (concerning)
    if brand is not None:
        for idx, imp in enumerate(brand.possible_impersonations, start=1):
            code = imp.reason_code if is_known_reason_code(imp.reason_code) else "BRAND_EMBEDDED_IN_HOSTNAME"
            defn = get_reason_definition(code)
            items.append(
                NormalizedEvidenceItem(
                    evidence_id=f"ev_dom_imp_{idx:02d}",
                    source=EvidenceSourceType.DOMAIN_INTELLIGENCE,
                    category=defn.category,
                    reason_code=defn.code,
                    status=EvidenceStatus.POSITIVE,
                    direction=EvidenceDirection.CONCERNING,
                    strength=defn.default_strength or EvidenceStrength.STRONG,
                    description=imp.detail,
                    details={
                        "brand_id": imp.brand_id,
                        "display_name": imp.display_name,
                        "matched_hostname_label": imp.matched_hostname_label,
                        "target_brand_token": imp.target_brand_token,
                        "official_reference_domain": imp.official_reference_domain,
                        "actual_hostname": dom_analysis.ascii_hostname if dom_analysis else None,
                    },
                    timestamp_utc=timestamp_utc,
                    source_version=dom_version,
                    limitations=list(defn.limitations),
                )
            )

        # 3. Possible Brand Lookalike (concerning)
        for idx, look in enumerate(brand.possible_lookalikes, start=1):
            code = look.reason_code if is_known_reason_code(look.reason_code) else "LOOKALIKE_EDIT_DISTANCE"
            defn = get_reason_definition(code)
            items.append(
                NormalizedEvidenceItem(
                    evidence_id=f"ev_dom_look_{idx:02d}",
                    source=EvidenceSourceType.DOMAIN_INTELLIGENCE,
                    category=defn.category,
                    reason_code=defn.code,
                    status=EvidenceStatus.POSITIVE,
                    direction=EvidenceDirection.CONCERNING,
                    strength=defn.default_strength or EvidenceStrength.MODERATE,
                    description=look.detail,
                    details={
                        "brand_id": look.brand_id,
                        "display_name": look.display_name,
                        "matched_hostname_label": look.matched_hostname_label,
                        "target_brand_token": look.target_brand_token,
                        "official_reference_domain": look.official_reference_domain,
                        "edit_distance": look.edit_distance,
                        "normalized_similarity": look.normalized_similarity,
                    },
                    timestamp_utc=timestamp_utc,
                    source_version=dom_version,
                    limitations=list(defn.limitations),
                )
            )

        # 4. Brand Mentions in path/query (strictly NEUTRAL — never escalate risk!)
        for idx, mention in enumerate(brand.brand_mentions, start=1):
            if mention.location not in {"path", "query"}:
                # Hostname / userinfo mentions are already represented cleanly by impersonation rules
                continue
            code = (
                "BRAND_MENTION_IN_PATH"
                if mention.location == "path"
                else "BRAND_MENTION_IN_QUERY"
            )
            defn = get_reason_definition(code)
            items.append(
                NormalizedEvidenceItem(
                    evidence_id=f"ev_dom_mention_{idx:02d}",
                    source=EvidenceSourceType.DOMAIN_INTELLIGENCE,
                    category=defn.category,
                    reason_code=defn.code,
                    status=EvidenceStatus.POSITIVE,
                    direction=EvidenceDirection.NEUTRAL,
                    strength=None,
                    description=(
                        f"{mention.display_name} is mentioned only in the URL {mention.location}, "
                        "not in the main website domain."
                    ),
                    details={
                        "brand_id": mention.brand_id,
                        "display_name": mention.display_name,
                        "location": mention.location,
                        "matched_token": mention.matched_token,
                        "triggers_impersonation": False,
                    },
                    timestamp_utc=timestamp_utc,
                    source_version=dom_version,
                    limitations=list(defn.limitations),
                )
            )

    # 5. IDN Mixed Scripts without a verified brand confusable match
    if idn is not None and idn.has_mixed_scripts and not idn.possible_confusables:
        defn = get_reason_definition("IDN_MIXED_SCRIPT_LABEL")
        items.append(
            NormalizedEvidenceItem(
                evidence_id="ev_dom_idn_01",
                source=EvidenceSourceType.DOMAIN_INTELLIGENCE,
                category=defn.category,
                reason_code=defn.code,
                status=EvidenceStatus.INCONCLUSIVE,
                direction=EvidenceDirection.CONCERNING,
                strength=EvidenceStrength.LOW,
                description=defn.plain_summary,
                details={
                    "unicode_hostname": idn.unicode_hostname,
                    "ascii_hostname": idn.ascii_hostname,
                    "scripts_detected": list(idn.scripts_detected),
                    "unicode_version": idn.unicode_version,
                },
                timestamp_utc=timestamp_utc,
                source_version=dom_version,
                limitations=list(defn.limitations),
            )
        )

    # 6. Shared-Hosting / Multi-Tenant Context (strictly NEUTRAL context)
    if hosting is not None:
        if hosting.hosting_classification == HostingClassification.USER_CONTROLLED_TENANT:
            defn = get_reason_definition("SHARED_HOSTING_USER_TENANT")
            items.append(
                NormalizedEvidenceItem(
                    evidence_id="ev_dom_host_01",
                    source=EvidenceSourceType.DOMAIN_INTELLIGENCE,
                    category=defn.category,
                    reason_code=defn.code,
                    status=EvidenceStatus.POSITIVE,
                    direction=EvidenceDirection.NEUTRAL,
                    strength=None,
                    description=(
                        f"This address is hosted on a shared platform "
                        f"({hosting.provider_name or 'shared hosting provider'}), where individual "
                        "pages are controlled by separate users."
                    ),
                    details={
                        "provider_id": hosting.provider_id,
                        "provider_name": hosting.provider_name,
                        "tenant_identifier": hosting.tenant_identifier,
                        "tenant_domain": hosting.tenant_domain,
                        "hosting_type": hosting.hosting_type,
                    },
                    timestamp_utc=timestamp_utc,
                    source_version=dom_version,
                    limitations=list(defn.limitations),
                )
            )
        elif hosting.hosting_classification == HostingClassification.OFFICIAL_PROVIDER_ROOT:
            defn = get_reason_definition("OFFICIAL_SHARED_HOSTING_PROVIDER_ROOT")
            items.append(
                NormalizedEvidenceItem(
                    evidence_id="ev_dom_host_01",
                    source=EvidenceSourceType.DOMAIN_INTELLIGENCE,
                    category=defn.category,
                    reason_code=defn.code,
                    status=EvidenceStatus.POSITIVE,
                    direction=EvidenceDirection.NEUTRAL,
                    strength=None,
                    description=(
                        f"This hostname is the official platform domain for "
                        f"{hosting.provider_name or 'a hosting provider'}."
                    ),
                    details={
                        "provider_id": hosting.provider_id,
                        "provider_name": hosting.provider_name,
                    },
                    timestamp_utc=timestamp_utc,
                    source_version=dom_version,
                    limitations=list(defn.limitations),
                )
            )

    # 7. IP Address Literal Host
    if dom_analysis is not None and dom_analysis.is_ip:
        defn = get_reason_definition("IP_ADDRESS_LITERAL_HOST")
        items.append(
            NormalizedEvidenceItem(
                evidence_id="ev_dom_ip_01",
                source=EvidenceSourceType.DOMAIN_INTELLIGENCE,
                category=defn.category,
                reason_code=defn.code,
                status=EvidenceStatus.POSITIVE,
                direction=EvidenceDirection.CONCERNING,
                strength=EvidenceStrength.LOW,
                description=defn.plain_summary,
                details={"ip_host": dom_analysis.ascii_hostname},
                timestamp_utc=timestamp_utc,
                source_version=dom_version,
                limitations=list(defn.limitations),
            )
        )

    # 8. Unknown Domain (NOT verified and no impersonation/lookalike/IP) — strictly NEUTRAL!
    has_official = official is not None and official.status == AnalysisStatus.VERIFIED
    has_impersonation = bool(brand and (brand.possible_impersonations or brand.possible_lookalikes))
    is_ip = bool(dom_analysis and dom_analysis.is_ip)
    if not has_official and not has_impersonation and not is_ip:
        defn = get_reason_definition("NO_VERIFIED_OFFICIAL_DOMAIN_MATCH")
        items.append(
            NormalizedEvidenceItem(
                evidence_id="ev_dom_unknown_01",
                source=EvidenceSourceType.DOMAIN_INTELLIGENCE,
                category=defn.category,
                reason_code=defn.code,
                status=EvidenceStatus.INCONCLUSIVE,
                direction=EvidenceDirection.NEUTRAL,
                strength=None,
                description=defn.plain_summary,
                details={
                    "hostname": dom_analysis.ascii_hostname if dom_analysis else None,
                    "registrable_domain": dom_analysis.registrable_domain if dom_analysis else None,
                },
                timestamp_utc=timestamp_utc,
                source_version=dom_version,
                limitations=list(defn.limitations),
            )
        )

    return items


def _deduplicate_and_sanitize_items(
    raw_items: list[NormalizedEvidenceItem],
    *,
    fallback_timestamp_utc: str,
    warnings: list[str],
) -> tuple[list[NormalizedEvidenceItem], int]:
    """Deduplicate repeated evidence items and sanitize unknown codes or missing timestamps."""
    deduped: list[NormalizedEvidenceItem] = []
    seen_keys: set[tuple[str, str, str, str]] = set()
    dropped = 0

    for idx, item in enumerate(raw_items):
        ts = _validate_iso_timestamp(
            item.timestamp_utc,
            fallback_timestamp_utc,
            warnings,
            ctx=f"{item.source}:{item.reason_code}",
        )
        code = item.reason_code
        direction = item.direction
        strength = item.strength
        limitations = list(item.limitations)
        details = dict(item.details)

        if not is_known_reason_code(code):
            warnings.append(
                f"Unrecognized reason code '{code}' from source '{item.source}' was mapped to "
                "UNKNOWN_REASON_CODE and prevented from escalating risk."
            )
            details["original_unknown_reason_code"] = code
            code = "UNKNOWN_REASON_CODE"
            direction = EvidenceDirection.UNKNOWN
            strength = None
            defn = get_reason_definition(code)
            for lim in defn.limitations:
                if lim not in limitations:
                    limitations.append(lim)

        dedup_key = (
            str(item.source),
            code,
            str(details.get("brand_id") or details.get("provider_id") or ""),
            str(
                details.get("matched_hostname_label")
                or details.get("matched_domain")
                or details.get("matched_token")
                or details.get("tenant_domain")
                or details.get("ip_host")
                or details.get("provider_name")
                or ""
            ),
        )
        if dedup_key in seen_keys:
            dropped += 1
            continue
        seen_keys.add(dedup_key)

        # Ensure unique evidence_id across deduplicated ledger
        existing_ids = {existing.evidence_id for existing in deduped}
        ev_id = item.evidence_id
        if ev_id in existing_ids:
            ev_id = f"{ev_id}_{idx + 1:02d}"

        deduped.append(
            item.model_copy(
                update={
                    "evidence_id": ev_id,
                    "reason_code": code,
                    "direction": direction,
                    "strength": strength,
                    "timestamp_utc": ts,
                    "details": details,
                    "limitations": limitations,
                }
            )
        )

    return (deduped, dropped)


def _slot_item_priority(item: NormalizedEvidenceItem) -> int:
    """Rank multiple evidence items for the same live source (e.g., multiple TI providers)."""
    if item.status == EvidenceStatus.POSITIVE and item.direction == EvidenceDirection.CONCERNING:
        return 5 if item.details.get("authoritative") is True else 4
    if item.status == EvidenceStatus.INCONCLUSIVE and item.direction == EvidenceDirection.CONCERNING:
        return 3
    if item.status in {EvidenceStatus.POSITIVE, EvidenceStatus.NEGATIVE}:
        return 2
    if item.status in {EvidenceStatus.INCONCLUSIVE, EvidenceStatus.UNAVAILABLE, EvidenceStatus.ERROR}:
        return 1
    return 0


def _build_future_slots(
    extra_evidence: list[NormalizedEvidenceItem],
) -> list[FutureSecurityCheckSlot]:
    """Populate the six Block 8 live security check slots (default: ``not_requested``)."""
    by_source: dict[EvidenceSourceType, NormalizedEvidenceItem] = {}
    for item in extra_evidence:
        if item.source not in FUTURE_BLOCK8_SOURCES:
            continue
        existing = by_source.get(item.source)
        if existing is None or _slot_item_priority(item) > _slot_item_priority(existing):
            by_source[item.source] = item

    slots: list[FutureSecurityCheckSlot] = []
    for source in FUTURE_BLOCK8_SOURCES:
        supplied = by_source.get(source)
        if supplied is not None:
            checked = supplied.status not in {
                EvidenceStatus.NOT_REQUESTED,
                EvidenceStatus.UNAVAILABLE,
                EvidenceStatus.ERROR,
            }
            slots.append(
                FutureSecurityCheckSlot(
                    source_name=source,
                    check_status=supplied.status,
                    checked=checked,
                    direction=supplied.direction,
                    strength=supplied.strength,
                    provider_version=supplied.source_version,
                    timestamp_utc=supplied.timestamp_utc,
                    summary=supplied.description,
                    error_state=(
                        str(supplied.details.get("error_code"))
                        if supplied.status in {EvidenceStatus.ERROR, EvidenceStatus.UNAVAILABLE}
                        else None
                    ),
                    limitations=list(supplied.limitations),
                )
            )
        else:
            slots.append(
                FutureSecurityCheckSlot(
                    source_name=source,
                    check_status=EvidenceStatus.NOT_REQUESTED,
                    checked=False,
                    direction=EvidenceDirection.UNKNOWN,
                    strength=None,
                    limitations=[_FUTURE_SLOT_LIMITATIONS[source]],
                )
            )
    return slots


def normalize_scan_evidence(
    *,
    scan_id: str,
    submitted_url: str,
    normalized_url: str | None,
    checked_at_utc: str | None,
    model_evidence: ModelEvidenceResponse | None,
    domain_evidence: DomainEvidenceBlock | None,
    extra_evidence: list[NormalizedEvidenceItem] | None = None,
    invalid_input_reason: str | None = None,
) -> EvidenceLedger:
    """Normalize ML, Domain Intelligence, factual URL wording, and optional future evidence."""
    warnings: list[str] = []
    now_iso = datetime.now(UTC).isoformat()
    eval_ts = _validate_iso_timestamp(checked_at_utc, now_iso, warnings, ctx="scan_envelope")

    raw_items: list[NormalizedEvidenceItem] = []

    if invalid_input_reason is not None:
        defn = get_reason_definition("INVALID_OR_UNSUPPORTED_URL")
        raw_items.append(
            NormalizedEvidenceItem(
                evidence_id="ev_input_01",
                source=EvidenceSourceType.URL_STRUCTURE,
                category=defn.category,
                reason_code=defn.code,
                status=EvidenceStatus.ERROR,
                direction=EvidenceDirection.UNKNOWN,
                strength=None,
                description=invalid_input_reason,
                details={"invalid_reason": invalid_input_reason},
                timestamp_utc=eval_ts,
                source_version="url_validator_v1",
                limitations=list(defn.limitations),
            )
        )
    else:
        raw_items.extend(
            _normalize_ml_evidence(model_evidence, timestamp_utc=eval_ts, warnings=warnings)
        )
        raw_items.extend(_normalize_domain_evidence(domain_evidence, timestamp_utc=eval_ts))

        # Add strictly factual directly-visible URL auth wording (never fake ML feature attribution)
        auth_words, auth_locations = _extract_observable_auth_wording(submitted_url)
        if auth_words:
            defn = get_reason_definition("URL_OBSERVED_AUTH_WORDING")
            quoted = ", ".join(f'"{w}"' for w in auth_words)
            raw_items.append(
                NormalizedEvidenceItem(
                    evidence_id="ev_url_auth_01",
                    source=EvidenceSourceType.URL_STRUCTURE,
                    category=defn.category,
                    reason_code=defn.code,
                    status=EvidenceStatus.POSITIVE,
                    direction=EvidenceDirection.NEUTRAL,
                    strength=None,
                    description=f"The web address visibly contains sign-in or account wording ({quoted}).",
                    details={
                        "observed_words": auth_words,
                        "locations": auth_locations,
                        "primary_word": auth_words[0],
                    },
                    timestamp_utc=eval_ts,
                    source_version="url_structure_v1",
                    limitations=list(defn.limitations),
                )
            )

    supplied_extra = list(extra_evidence or [])
    raw_items.extend(supplied_extra)

    deduped_items, dropped = _deduplicate_and_sanitize_items(
        raw_items,
        fallback_timestamp_utc=eval_ts,
        warnings=warnings,
    )
    future_slots = _build_future_slots(
        [item for item in deduped_items if item.source in FUTURE_BLOCK8_SOURCES]
    )

    return EvidenceLedger(
        scan_id=scan_id,
        submitted_url=submitted_url,
        normalized_url=normalized_url,
        evaluated_at_utc=eval_ts,
        items=deduped_items,
        future_check_slots=future_slots,
        normalization_warnings=warnings,
        duplicate_items_dropped=dropped,
    )
