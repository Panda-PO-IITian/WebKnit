"""Comprehensive unit tests for Block 7 evidence normalization, decision policy, and edge cases.

Covers every required scenario in the Section 17 acceptance matrix plus defensive
integrity tests (threshold mismatches, missing scores, unavailable registries,
duplicate evidence, missing timestamps, unknown reason codes, invalid statuses,
conservative ``likely_malicious`` protection, and recommendation safety).
"""

from __future__ import annotations

from datetime import datetime

import pytest
from pydantic import ValidationError

from backend.app.schemas.common import ComponentStatus
from backend.app.schemas.scan import (
    SCORE_SEMANTICS_UNCALIBRATED,
    DomainEvidenceBlock,
    ModelEvidenceResponse,
)
from backend.app.services.domain_intelligence.schemas import (
    AnalysisMetadata,
    AnalysisStatus,
    BrandAnalysisResult,
    BrandImpersonationCandidate,
    BrandMentionEvidence,
    ContentTrust,
    DomainAnalysisResult,
    EvidenceCategory,
    HostingAnalysisResult,
    HostingClassification,
    IdnAnalysisResult,
    MatchPolicy,
    OfficialDomainResult,
)
from backend.app.services.explanation_engine import (
    ACTIVE_POLICY_VERSION,
    EvidenceDirection,
    EvidenceSourceType,
    EvidenceStatus,
    EvidenceStrength,
    ExplanationEngineService,
    FinalVerdictCode,
    NormalizedEvidenceItem,
    RecommendedActionType,
)

NOW_ISO = "2026-11-20T10:00:00+00:00"


def _make_ml(
    *,
    status: ComponentStatus = ComponentStatus.SUCCESS,
    predicted_class: int | None = 0,
    predicted_label: str | None = "legitimate",
    raw_score: float | None = 0.12,
    threshold: float | None = 0.40,
    error_code: str | None = None,
) -> ModelEvidenceResponse:
    return ModelEvidenceResponse(
        status=status,
        model_name="random_forest",
        model_version="v1.0.0-block3",
        feature_schema_version="url_features_v1",
        feature_count=36,
        predicted_class=predicted_class if status == ComponentStatus.SUCCESS else None,
        predicted_label=predicted_label if status == ComponentStatus.SUCCESS else None,
        raw_score=raw_score if status == ComponentStatus.SUCCESS else None,
        score_semantics=SCORE_SEMANTICS_UNCALIBRATED,
        calibrated_probability=False,
        operating_threshold=threshold,
        artifact_integrity_verified=(status == ComponentStatus.SUCCESS),
        latency_ms=45.0 if status == ComponentStatus.SUCCESS else None,
        error_code=error_code,
    )


def _base_meta() -> AnalysisMetadata:
    return AnalysisMetadata(
        registry_version="1.0.0",
        shared_hosting_registry_version="1.0.0",
        analyzer_version="1.0.0",
        unicode_version="16.0.0",
        idna_library_version="3.20",
        psl_library_version="5.4.0",
        offline_only=True,
        contains_final_verdict=False,
    )


def _make_domain(
    *,
    status: ComponentStatus = ComponentStatus.SUCCESS,
    hostname: str = "example.com",
    official_brand: tuple[str, str, str, bool] | None = None,
    impersonation: tuple[str, str, str, str] | None = None,
    lookalike: tuple[str, str, str, str] | None = None,
    mention: tuple[str, str, str] | None = None,
    shared_hosting_provider: str | None = None,
    mixed_scripts: bool = False,
    is_ip: bool = False,
) -> DomainEvidenceBlock:
    if status in {ComponentStatus.UNAVAILABLE, ComponentStatus.ERROR}:
        return DomainEvidenceBlock(
            status=status,
            error_code="DOMAIN_ANALYSIS_ERROR",
            error_message="Simulated domain service outage.",
        )

    dom_analysis = DomainAnalysisResult(
        original_hostname=hostname,
        cleaned_hostname=hostname,
        ascii_hostname=hostname,
        unicode_hostname=hostname,
        registrable_domain="" if is_ip else hostname,
        public_suffix="" if is_ip else "com",
        subdomain="",
        host_type="ip" if is_ip else "domain",
        is_ip=is_ip,
        is_valid_host=True,
    )

    if official_brand is not None:
        b_id, b_disp, b_dom, hosts_ugc = official_brand
        exact = hostname == b_dom
        official = OfficialDomainResult(
            status=AnalysisStatus.VERIFIED,
            evidence_category=(
                EvidenceCategory.BRAND_EXACT_MATCH
                if exact
                else EvidenceCategory.BRAND_OFFICIAL_SUBDOMAIN_MATCH
            ),
            brand_id=b_id,
            display_name=b_disp,
            category="technology",
            matched_domain=b_dom,
            domain_role="primary",
            match_type="exact_domain" if exact else "official_subdomain",
            match_policy=MatchPolicy.EXACT_AND_VERIFIED_SUBDOMAINS,
            source_url=f"https://{b_dom}",
            verified_at="2026-11-20",
            hosts_user_generated_content=hosts_ugc,
            verified_domain_does_not_imply_page_safety=True,
            reason_code="VERIFIED_OFFICIAL_EXACT_DOMAIN" if exact else "VERIFIED_OFFICIAL_SUBDOMAIN",
            explanation=f"Verified official domain for {b_disp}.",
        )
        primary_cat = official.evidence_category
        analysis_status = AnalysisStatus.VERIFIED
    else:
        official = OfficialDomainResult(
            status=AnalysisStatus.NOT_APPLICABLE if is_ip else AnalysisStatus.NOT_VERIFIED,
            evidence_category=EvidenceCategory.NO_VERIFIED_BRAND_MATCH,
            reason_code="IP_ADDRESS_LITERAL_HOST" if is_ip else "NO_VERIFIED_OFFICIAL_DOMAIN_MATCH",
            explanation="No verified official domain match.",
        )
        primary_cat = EvidenceCategory.NO_VERIFIED_BRAND_MATCH
        analysis_status = AnalysisStatus.NOT_VERIFIED

    imps: list[BrandImpersonationCandidate] = []
    if impersonation is not None:
        b_id, b_disp, rcode, lbl = impersonation
        imps.append(
            BrandImpersonationCandidate(
                brand_id=b_id,
                display_name=b_disp,
                evidence_category=EvidenceCategory.POSSIBLE_BRAND_IMPERSONATION,
                matched_hostname_label=lbl,
                target_brand_token=b_id,
                official_reference_domain=f"{b_id}.com",
                reason_code=rcode,
                detail=f"Hostname label '{lbl}' resembles {b_disp} with suspicious structure.",
            )
        )
        primary_cat = EvidenceCategory.POSSIBLE_BRAND_IMPERSONATION
        analysis_status = AnalysisStatus.INCONCLUSIVE

    looks: list[BrandImpersonationCandidate] = []
    if lookalike is not None:
        b_id, b_disp, rcode, lbl = lookalike
        looks.append(
            BrandImpersonationCandidate(
                brand_id=b_id,
                display_name=b_disp,
                evidence_category=EvidenceCategory.POSSIBLE_BRAND_LOOKALIKE,
                matched_hostname_label=lbl,
                target_brand_token=b_id,
                official_reference_domain=f"{b_id}.com",
                reason_code=rcode,
                edit_distance=1,
                normalized_similarity=0.83,
                detail=f"Hostname label '{lbl}' looks similar to {b_disp}.",
            )
        )
        if not imps:
            primary_cat = EvidenceCategory.POSSIBLE_BRAND_LOOKALIKE
            analysis_status = AnalysisStatus.INCONCLUSIVE

    mentions: list[BrandMentionEvidence] = []
    if mention is not None:
        b_id, b_disp, loc = mention
        mentions.append(
            BrandMentionEvidence(
                brand_id=b_id,
                display_name=b_disp,
                location=loc,
                matched_token=b_id,
                reason_code="BRAND_MENTION_IN_PATH" if loc == "path" else "BRAND_MENTION_IN_QUERY",
                triggers_impersonation=False,
                detail=f"Brand token '{b_id}' appears in URL {loc}.",
            )
        )
        if not imps and not looks and official_brand is None:
            primary_cat = EvidenceCategory.BRAND_MENTION_ONLY

    idn = IdnAnalysisResult(
        status=AnalysisStatus.INCONCLUSIVE if mixed_scripts else AnalysisStatus.NOT_VERIFIED,
        original_hostname=hostname,
        ascii_hostname=hostname,
        unicode_hostname=hostname,
        is_idn=mixed_scripts,
        is_punycode=mixed_scripts,
        scripts_detected=["Cyrillic", "Latin"] if mixed_scripts else ["Latin"],
        has_mixed_scripts=mixed_scripts,
        is_confusable_with_verified_brand=False,
        unicode_version="16.0.0",
    )

    if shared_hosting_provider is not None:
        hosting = HostingAnalysisResult(
            status=AnalysisStatus.VERIFIED,
            is_shared_hosting=True,
            hosting_classification=HostingClassification.USER_CONTROLLED_TENANT,
            provider_id="github_pages",
            provider_name=shared_hosting_provider,
            official_platform_domain="github.com",
            matched_suffix="github.io",
            hosting_type="static_site_hosting",
            tenant_identifier="alice",
            tenant_domain=hostname,
            user_controlled_content=True,
            content_trust=ContentTrust.UNTRUSTED_USER_CONTROLLED,
            reason_code="SHARED_HOSTING_USER_TENANT",
        )
    else:
        hosting = HostingAnalysisResult(
            status=AnalysisStatus.NOT_VERIFIED,
            is_shared_hosting=False,
            hosting_classification=HostingClassification.UNKNOWN_OR_CUSTOM_DOMAIN,
            content_trust=ContentTrust.UNKNOWN,
            reason_code="UNKNOWN_OR_CUSTOM_DOMAIN",
        )

    return DomainEvidenceBlock(
        status=ComponentStatus.SUCCESS,
        analysis_status=analysis_status,
        primary_evidence_category=primary_cat,
        domain_analysis=dom_analysis,
        official_domain=official,
        brand_analysis=BrandAnalysisResult(
            status=analysis_status,
            evidence_category=primary_cat,
            possible_impersonations=imps,
            possible_lookalikes=looks,
            brand_mentions=mentions,
        ),
        idn_analysis=idn,
        hosting_analysis=hosting,
        metadata=_base_meta(),
        latency_ms=3.5,
    )


# ===========================================================================
# 1. FULL SECTION 17 DECISION POLICY MATRIX (19 CORE SCENARIOS)
# ===========================================================================


@pytest.mark.unit
@pytest.mark.parametrize(
    (
        "case_name",
        "url",
        "ml_ev",
        "dom_ev",
        "invalid_reason",
        "expected_verdict",
        "expected_rule",
        "expected_conflict",
    ),
    [
        (
            "official_paypal_login_ml_warning",
            "https://www.paypal.com/login",
            _make_ml(predicted_class=1, predicted_label="phishing", raw_score=0.82),
            _make_domain(hostname="www.paypal.com", official_brand=("paypal", "PayPal", "paypal.com", False)),
            None,
            FinalVerdictCode.MIXED_SIGNALS,
            "RULE_A_CONFLICTING_ML_AND_OFFICIAL_DOMAIN",
            True,
        ),
        (
            "official_github_login_ml_warning",
            "https://github.com/login",
            _make_ml(predicted_class=1, predicted_label="phishing", raw_score=0.99),
            _make_domain(hostname="github.com", official_brand=("github", "GitHub", "github.com", True)),
            None,
            FinalVerdictCode.MIXED_SIGNALS,
            "RULE_A_CONFLICTING_ML_AND_OFFICIAL_DOMAIN",
            True,
        ),
        (
            "official_sbi_domain_legit",
            "https://onlinesbi.sbi.bank.in/retail",
            _make_ml(predicted_class=0, predicted_label="legitimate", raw_score=0.31),
            _make_domain(
                hostname="onlinesbi.sbi.bank.in",
                official_brand=("sbi", "State Bank of India (SBI)", "sbi.bank.in", False),
            ),
            None,
            FinalVerdictCode.NO_STRONG_INDICATORS,
            "RULE_E_LEGIT_ML_AND_OFFICIAL_DOMAIN",
            False,
        ),
        (
            "paypal_imitation_corroborated",
            "https://paypal-secure-login.example/verify",
            _make_ml(predicted_class=1, predicted_label="phishing", raw_score=0.99),
            _make_domain(
                hostname="paypal-secure-login.example",
                impersonation=("paypal", "PayPal", "BRAND_WITH_SECURITY_KEYWORDS", "paypal-secure-login"),
            ),
            None,
            FinalVerdictCode.SUSPICIOUS,
            "RULE_B_CORROBORATED_IMPERSONATION_OR_LOOKALIKE",
            False,
        ),
        (
            "paypal_lookalike_corroborated",
            "https://paypa1.example/signin",
            _make_ml(predicted_class=1, predicted_label="phishing", raw_score=0.97),
            _make_domain(
                hostname="paypa1.example",
                lookalike=("paypal", "PayPal", "LOOKALIKE_CHAR_SUBSTITUTION", "paypa1"),
            ),
            None,
            FinalVerdictCode.SUSPICIOUS,
            "RULE_B_CORROBORATED_IMPERSONATION_OR_LOOKALIKE",
            False,
        ),
        (
            "legit_ml_strong_impersonation_not_erased",
            "https://paypal-secure-login.example/",
            _make_ml(predicted_class=0, predicted_label="legitimate", raw_score=0.22),
            _make_domain(
                hostname="paypal-secure-login.example",
                impersonation=("paypal", "PayPal", "BRAND_WITH_SECURITY_KEYWORDS", "paypal-secure-login"),
            ),
            None,
            FinalVerdictCode.SUSPICIOUS,
            "RULE_C1_STRONG_IMPERSONATION_DESPITE_LEGIT_ML",
            True,
        ),
        (
            "legit_ml_fuzzy_lookalike_mixed",
            "https://paypa1.example/",
            _make_ml(predicted_class=0, predicted_label="legitimate", raw_score=0.18),
            _make_domain(
                hostname="paypa1.example",
                lookalike=("paypal", "PayPal", "LOOKALIKE_CHAR_SUBSTITUTION", "paypa1"),
            ),
            None,
            FinalVerdictCode.MIXED_SIGNALS,
            "RULE_C2_LOOKALIKE_OR_MIXED_SCRIPT_WITH_LEGIT_ML",
            True,
        ),
        (
            "legit_ml_mixed_scripts_only",
            "https://xn--mixed-example.com/",
            _make_ml(predicted_class=0, predicted_label="legitimate", raw_score=0.15),
            _make_domain(hostname="xn--mixed-example.com", mixed_scripts=True),
            None,
            FinalVerdictCode.MIXED_SIGNALS,
            "RULE_C2_LOOKALIKE_OR_MIXED_SCRIPT_WITH_LEGIT_ML",
            True,
        ),
        (
            "unknown_domain_ml_warning",
            "https://unlisted-site.example/verify",
            _make_ml(predicted_class=1, predicted_label="phishing", raw_score=0.78),
            _make_domain(hostname="unlisted-site.example"),
            None,
            FinalVerdictCode.SUSPICIOUS,
            "RULE_D_ML_PHISHING_WITHOUT_DOMAIN_CORROBORATION",
            False,
        ),
        (
            "unknown_domain_legit_limited_reassurance",
            "https://www.unlisted-blog.example/",
            _make_ml(predicted_class=0, predicted_label="legitimate", raw_score=0.09),
            _make_domain(hostname="www.unlisted-blog.example"),
            None,
            FinalVerdictCode.NO_STRONG_INDICATORS,
            "RULE_F_LEGIT_ML_AND_NO_STRONG_DOMAIN_WARNING",
            False,
        ),
        (
            "brand_in_path_only_never_escalates",
            "https://www.example.com/articles/paypal-security-guide",
            _make_ml(predicted_class=0, predicted_label="legitimate", raw_score=0.05),
            _make_domain(
                hostname="www.example.com",
                mention=("paypal", "PayPal", "path"),
            ),
            None,
            FinalVerdictCode.NO_STRONG_INDICATORS,
            "RULE_F_LEGIT_ML_AND_NO_STRONG_DOMAIN_WARNING",
            False,
        ),
        (
            "brand_in_query_only_never_escalates",
            "https://www.example.com/search?brand=microsoft",
            _make_ml(predicted_class=0, predicted_label="legitimate", raw_score=0.08),
            _make_domain(
                hostname="www.example.com",
                mention=("microsoft", "Microsoft", "query"),
            ),
            None,
            FinalVerdictCode.NO_STRONG_INDICATORS,
            "RULE_F_LEGIT_ML_AND_NO_STRONG_DOMAIN_WARNING",
            False,
        ),
        (
            "shared_hosting_only_never_escalates",
            "https://alice.github.io/portfolio",
            _make_ml(predicted_class=0, predicted_label="legitimate", raw_score=0.14),
            _make_domain(hostname="alice.github.io", shared_hosting_provider="GitHub Pages"),
            None,
            FinalVerdictCode.NO_STRONG_INDICATORS,
            "RULE_F_LEGIT_ML_AND_NO_STRONG_DOMAIN_WARNING",
            False,
        ),
        (
            "model_unavailable_no_strong_warning",
            "https://www.example.com/",
            _make_ml(status=ComponentStatus.UNAVAILABLE, error_code="MODEL_UNAVAILABLE"),
            _make_domain(hostname="www.example.com"),
            None,
            FinalVerdictCode.INSUFFICIENT_INFORMATION,
            "RULE_G2_MODEL_UNAVAILABLE_NO_STRONG_WARNING",
            False,
        ),
        (
            "model_unavailable_strong_impersonation",
            "https://paypal-secure-login.example/",
            _make_ml(status=ComponentStatus.UNAVAILABLE, error_code="MODEL_UNAVAILABLE"),
            _make_domain(
                hostname="paypal-secure-login.example",
                impersonation=("paypal", "PayPal", "BRAND_WITH_SECURITY_KEYWORDS", "paypal-secure-login"),
            ),
            None,
            FinalVerdictCode.SUSPICIOUS,
            "RULE_G1_MODEL_UNAVAILABLE_STRONG_DOMAIN_WARNING",
            False,
        ),
        (
            "domain_unavailable_ml_phishing",
            "https://suspicious-site.example/login",
            _make_ml(predicted_class=1, predicted_label="phishing", raw_score=0.88),
            _make_domain(status=ComponentStatus.UNAVAILABLE),
            None,
            FinalVerdictCode.SUSPICIOUS,
            "RULE_H1_DOMAIN_UNAVAILABLE_ML_PHISHING",
            False,
        ),
        (
            "domain_unavailable_ml_legitimate",
            "https://www.example.com/",
            _make_ml(predicted_class=0, predicted_label="legitimate", raw_score=0.10),
            _make_domain(status=ComponentStatus.UNAVAILABLE),
            None,
            FinalVerdictCode.INSUFFICIENT_INFORMATION,
            "RULE_H2_DOMAIN_UNAVAILABLE_ML_LEGITIMATE",
            False,
        ),
        (
            "both_services_unavailable",
            "https://www.example.com/",
            _make_ml(status=ComponentStatus.UNAVAILABLE, error_code="MODEL_UNAVAILABLE"),
            _make_domain(status=ComponentStatus.UNAVAILABLE),
            None,
            FinalVerdictCode.INSUFFICIENT_INFORMATION,
            "RULE_I_BOTH_SERVICES_UNAVAILABLE",
            False,
        ),
        (
            "invalid_url_input",
            "javascript:alert(1)",
            None,
            None,
            "Unsupported URL scheme 'javascript:'.",
            FinalVerdictCode.INVALID_INPUT,
            "RULE_INVALID_INPUT",
            False,
        ),
    ],
)
def test_decision_policy_core_matrix(
    case_name: str,
    url: str,
    ml_ev: ModelEvidenceResponse | None,
    dom_ev: DomainEvidenceBlock | None,
    invalid_reason: str | None,
    expected_verdict: FinalVerdictCode,
    expected_rule: str,
    expected_conflict: bool,
) -> None:
    """Verify every required scenario in Section 7 and Section 17 produces the exact policy verdict."""
    engine = ExplanationEngineService()
    out = engine.evaluate(
        scan_id=f"scan-{case_name}",
        submitted_url=url,
        normalized_url=None if invalid_reason else url,
        checked_at_utc=NOW_ISO,
        model_evidence=ml_ev,
        domain_evidence=dom_ev,
        invalid_input_reason=invalid_reason,
    )
    assert out.final_assessment.verdict == expected_verdict
    assert out.final_assessment.applied_rule_id == expected_rule
    assert out.final_assessment.policy_version == ACTIVE_POLICY_VERSION
    assert out.final_assessment.has_conflicting_signals is expected_conflict
    assert out.explanation.text
    assert out.recommended_action.text
    assert len(out.future_security_checks) == 6
    assert all(slot.check_status == EvidenceStatus.NOT_REQUESTED for slot in out.future_security_checks)


# ===========================================================================
# 2. DEFENSIVE INTEGRITY & EDGE-CASE TESTS (SECTION 17)
# ===========================================================================


@pytest.mark.unit
def test_inconsistent_model_prediction_and_threshold_discarded_safely() -> None:
    """Score >= threshold with predicted_class=0 (or reverse) must be treated as error, not trusted."""
    engine = ExplanationEngineService()
    inconsistent_ml = _make_ml(
        status=ComponentStatus.SUCCESS,
        predicted_class=0,
        predicted_label="legitimate",
        raw_score=0.95,
        threshold=0.40,
    )
    out = engine.evaluate(
        scan_id="scan-inconsistent",
        submitted_url="https://www.example.com/",
        normalized_url="https://www.example.com/",
        checked_at_utc=NOW_ISO,
        model_evidence=inconsistent_ml,
        domain_evidence=_make_domain(hostname="www.example.com"),
    )
    assert out.final_assessment.verdict == FinalVerdictCode.INSUFFICIENT_INFORMATION
    assert "ML_PREDICTION_INCONSISTENT" in out.researcher_record.reason_codes
    assert any("inconsistency" in w.lower() for w in out.researcher_record.evidence_ledger.normalization_warnings)
    assert "score-threshold mismatch" in out.explanation.text.lower()


@pytest.mark.unit
def test_missing_model_score_discarded_safely() -> None:
    """Missing raw_score on a SUCCESS model payload must map to ML_SCORE_MISSING error."""
    engine = ExplanationEngineService()
    missing_score_ml = _make_ml(
        status=ComponentStatus.SUCCESS,
        predicted_class=0,
        predicted_label="legitimate",
        raw_score=None,
        threshold=0.40,
    )
    out = engine.evaluate(
        scan_id="scan-missing-score",
        submitted_url="https://www.example.com/",
        normalized_url="https://www.example.com/",
        checked_at_utc=NOW_ISO,
        model_evidence=missing_score_ml,
        domain_evidence=_make_domain(hostname="www.example.com"),
    )
    assert out.final_assessment.verdict == FinalVerdictCode.INSUFFICIENT_INFORMATION
    assert "ML_SCORE_MISSING" in out.researcher_record.reason_codes
    assert "incomplete" in out.explanation.text.lower()


@pytest.mark.unit
def test_duplicate_evidence_deduplicated_and_unknown_reason_code_isolated() -> None:
    """Duplicate items are dropped cleanly and unknown reason codes never escalate risk."""
    engine = ExplanationEngineService()
    dup_item = NormalizedEvidenceItem(
        evidence_id="ev_dup_01",
        source=EvidenceSourceType.DOMAIN_INTELLIGENCE,
        category="unknown_domain",
        reason_code="NO_VERIFIED_OFFICIAL_DOMAIN_MATCH",
        status=EvidenceStatus.INCONCLUSIVE,
        direction=EvidenceDirection.NEUTRAL,
        strength=None,
        description="Duplicate unknown domain record.",
        details={"hostname": "www.example.com"},
        timestamp_utc=NOW_ISO,
    )
    unknown_code_item = NormalizedEvidenceItem(
        evidence_id="ev_unknown_99",
        source=EvidenceSourceType.DNS,
        category="experimental",
        reason_code="NON_EXISTENT_CUSTOM_ALERT_CODE",
        status=EvidenceStatus.POSITIVE,
        direction=EvidenceDirection.CONCERNING,
        strength=EvidenceStrength.STRONG,
        description="Unregistered custom code.",
        timestamp_utc=NOW_ISO,
    )
    out = engine.evaluate(
        scan_id="scan-dup-unknown",
        submitted_url="https://www.example.com/",
        normalized_url="https://www.example.com/",
        checked_at_utc=NOW_ISO,
        model_evidence=_make_ml(predicted_class=0, predicted_label="legitimate", raw_score=0.08),
        domain_evidence=_make_domain(hostname="www.example.com"),
        extra_evidence=[dup_item, unknown_code_item],
    )
    ledger = out.researcher_record.evidence_ledger
    assert ledger.duplicate_items_dropped >= 1
    assert "UNKNOWN_REASON_CODE" in out.researcher_record.reason_codes
    assert out.final_assessment.verdict == FinalVerdictCode.NO_STRONG_INDICATORS
    assert any("unrecognized reason code" in w.lower() for w in ledger.normalization_warnings)


@pytest.mark.unit
def test_missing_timestamp_handled_with_explicit_warning_and_invalid_status_rejected() -> None:
    """Missing scan timestamp defaults safely with warning; invalid evidence status fails validation."""
    engine = ExplanationEngineService()
    out = engine.evaluate(
        scan_id="scan-missing-ts",
        submitted_url="https://www.example.com/",
        normalized_url="https://www.example.com/",
        checked_at_utc=None,
        model_evidence=_make_ml(predicted_class=0, predicted_label="legitimate", raw_score=0.10),
        domain_evidence=_make_domain(hostname="www.example.com"),
    )
    ledger = out.researcher_record.evidence_ledger
    assert ledger.evaluated_at_utc
    datetime.fromisoformat(ledger.evaluated_at_utc.replace("Z", "+00:00"))
    assert any("missing source timestamp" in w.lower() for w in ledger.normalization_warnings)

    with pytest.raises(ValidationError):
        NormalizedEvidenceItem(
            evidence_id="ev_bad_status",
            source=EvidenceSourceType.DNS,
            category="dns_check",
            reason_code="DNS_RESOLUTION_SUMMARY",
            status="totally_made_up_status",  # type: ignore[arg-type]
            direction=EvidenceDirection.NEUTRAL,
            description="Invalid status test.",
            timestamp_utc=NOW_ISO,
        )


@pytest.mark.unit
def test_likely_malicious_reserved_conservatively_and_future_block8_hook_ready() -> None:
    """Offline signals NEVER emit likely_malicious; only fresh, authoritative Block 8 TI unlocks it."""
    engine = ExplanationEngineService()

    out_offline = engine.evaluate(
        scan_id="scan-max-offline",
        submitted_url="https://paypal-secure-login.github.io/verify",
        normalized_url="https://paypal-secure-login.github.io/verify",
        checked_at_utc=NOW_ISO,
        model_evidence=_make_ml(predicted_class=1, predicted_label="phishing", raw_score=1.0),
        domain_evidence=_make_domain(
            hostname="paypal-secure-login.github.io",
            impersonation=("paypal", "PayPal", "BRAND_WITH_SECURITY_KEYWORDS", "paypal-secure-login"),
            shared_hosting_provider="GitHub Pages",
        ),
    )
    assert out_offline.final_assessment.verdict == FinalVerdictCode.SUSPICIOUS

    stale_ti = NormalizedEvidenceItem(
        evidence_id="ev_ti_stale",
        source=EvidenceSourceType.THREAT_INTELLIGENCE,
        category="threat_intelligence",
        reason_code="THREAT_INTEL_AUTHORITATIVE_MATCH",
        status=EvidenceStatus.POSITIVE,
        direction=EvidenceDirection.CONCERNING,
        strength=EvidenceStrength.STRONG,
        description="Stale listing.",
        details={"authoritative": True, "fresh": False, "provider_name": "TestFeed"},
        timestamp_utc=NOW_ISO,
    )
    out_stale = engine.evaluate(
        scan_id="scan-stale-ti",
        submitted_url="https://paypal-secure-login.example/verify",
        normalized_url="https://paypal-secure-login.example/verify",
        checked_at_utc=NOW_ISO,
        model_evidence=_make_ml(predicted_class=1, predicted_label="phishing", raw_score=0.95),
        domain_evidence=_make_domain(hostname="paypal-secure-login.example"),
        extra_evidence=[stale_ti],
    )
    assert out_stale.final_assessment.verdict == FinalVerdictCode.SUSPICIOUS

    fresh_ti = stale_ti.model_copy(
        update={
            "evidence_id": "ev_ti_fresh",
            "details": {"authoritative": True, "fresh": True, "provider_name": "AuthoritativeFeed"},
        }
    )
    out_ti = engine.evaluate(
        scan_id="scan-fresh-ti",
        submitted_url="https://paypal-secure-login.example/verify",
        normalized_url="https://paypal-secure-login.example/verify",
        checked_at_utc=NOW_ISO,
        model_evidence=_make_ml(predicted_class=1, predicted_label="phishing", raw_score=0.95),
        domain_evidence=_make_domain(hostname="paypal-secure-login.example"),
        extra_evidence=[fresh_ti],
    )
    assert out_ti.final_assessment.verdict == FinalVerdictCode.LIKELY_MALICIOUS
    assert out_ti.final_assessment.applied_rule_id == "RULE_V2_AUTHORITATIVE_EXACT_URL_THREAT_MATCH"
    ti_slot = next(
        s for s in out_ti.future_security_checks if s.source_name == EvidenceSourceType.THREAT_INTELLIGENCE
    )
    assert ti_slot.checked is True
    assert ti_slot.check_status == EvidenceStatus.POSITIVE

    # Historical risk_policy_v1 remains preserved and directly evaluable for audit parity
    out_ti_v1 = engine.evaluate(
        scan_id="scan-fresh-ti-v1",
        submitted_url="https://paypal-secure-login.example/verify",
        normalized_url="https://paypal-secure-login.example/verify",
        checked_at_utc=NOW_ISO,
        model_evidence=_make_ml(predicted_class=1, predicted_label="phishing", raw_score=0.95),
        domain_evidence=_make_domain(hostname="paypal-secure-login.example"),
        extra_evidence=[fresh_ti],
        policy_version="risk_policy_v1",
    )
    assert out_ti_v1.final_assessment.verdict == FinalVerdictCode.LIKELY_MALICIOUS
    assert out_ti_v1.final_assessment.policy_version == "risk_policy_v1"
    assert out_ti_v1.final_assessment.applied_rule_id == "RULE_FUTURE_AUTHORITATIVE_THREAT_INTEL"


@pytest.mark.unit
def test_recommendation_safety_and_verdict_consistency() -> None:
    """Confirm recommended actions match each verdict and never advise clicking suspicious links."""
    engine = ExplanationEngineService()
    out_susp = engine.evaluate(
        scan_id="scan-rec-1",
        submitted_url="https://paypal-secure-login.example/verify",
        normalized_url="https://paypal-secure-login.example/verify",
        checked_at_utc=NOW_ISO,
        model_evidence=_make_ml(predicted_class=1, predicted_label="phishing", raw_score=0.95),
        domain_evidence=_make_domain(
            hostname="paypal-secure-login.example",
            impersonation=("paypal", "PayPal", "BRAND_WITH_SECURITY_KEYWORDS", "paypal-secure-login"),
        ),
    )
    assert out_susp.recommended_action.action_type == RecommendedActionType.AVOID_AND_USE_OFFICIAL_SITE
    assert "click" not in out_susp.recommended_action.text.lower()
    assert "do not enter" in out_susp.recommended_action.text.lower()

    out_shared = engine.evaluate(
        scan_id="scan-rec-2",
        submitted_url="https://alice.github.io/portfolio",
        normalized_url="https://alice.github.io/portfolio",
        checked_at_utc=NOW_ISO,
        model_evidence=_make_ml(predicted_class=0, predicted_label="legitimate", raw_score=0.10),
        domain_evidence=_make_domain(hostname="alice.github.io", shared_hosting_provider="GitHub Pages"),
    )
    assert out_shared.recommended_action.action_type == RecommendedActionType.VERIFY_HOSTED_PAGE_OWNER
