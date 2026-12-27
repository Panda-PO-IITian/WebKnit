"""Explanation quality, evidence traceability, and deterministic golden fixture tests (Block 7).

Verifies:
    * Deterministic golden natural-English explanations for GitHub login,
      PayPal login, SBI official domain, PayPal impersonation, PayPal lookalike,
      brand-mention-only, and missing-model scenarios.
    * Strict absence of overclaiming phrases, probability mischaracterizations,
      raw decimal model scores, unrun-check claims, and generic vague one-liners.
    * 100% sentence-to-evidence_id traceability in ``researcher_record.explanation_trace``.
    * Quality-validator rejection of fabricated or untraced sentences.
"""

from __future__ import annotations

import re

import pytest

from backend.app.schemas.common import ComponentStatus
from backend.app.services.explanation_engine import (
    EvidenceLedger,
    ExplanationEngineService,
    ExplanationTraceItem,
    FinalVerdictCode,
)
from backend.app.services.explanation_engine.explanation_generator import (
    _validate_explanation_quality,
)
from tests.unit.test_explanation_engine_policy import NOW_ISO, _make_domain, _make_ml

_BANNED_OVERCLAIM_PATTERNS = (
    "100% safe",
    "completely safe",
    "guaranteed legitimate",
    "100% trusted",
    "virus-free",
    "fully verified",
    "probability of phishing",
    "% chance",
    "random forest",
    "predict_proba",
    "uts #39",
    "valid tls certificate",
    "dns record confirmed",
    "newly registered domain",
)

_VAGUE_ONE_LINERS = {
    "the url looks suspicious.",
    "our model detected phishing.",
    "this website seems safe.",
}


def _assert_universal_explanation_quality(out, *, expect_offline: bool = True) -> None:
    text = out.explanation.text
    lowered = text.lower()
    assert len(text) >= 40
    assert lowered not in _VAGUE_ONE_LINERS

    # No prohibited certainty, probability, jargon, or fake live-check claims
    for banned in _BANNED_OVERCLAIM_PATTERNS:
        assert banned not in lowered, f"Forbidden phrase {banned!r} found in: {text}"

    # Never expose raw decimal ML probability scores in plain-English prose
    assert not re.search(r"\b0\.\d{2,}\b", text), f"Raw decimal score leaked in explanation: {text}"

    # Full sentence-level traceability against actual ledger evidence_ids
    traces = out.researcher_record.explanation_trace
    assert 2 <= len(traces) <= 5
    ledger_ids = out.researcher_record.evidence_ledger.by_id()
    seen_sentences: set[str] = set()
    for idx, tr in enumerate(traces):
        assert tr.sentence_index == idx
        assert tr.sentence.strip()
        assert tr.sentence[-1] in ".!?"
        assert tr.sentence.lower() not in seen_sentences, f"Duplicate sentence in explanation: {tr.sentence}"
        seen_sentences.add(tr.sentence.lower())
        assert len(tr.evidence_ids) >= 1
        for ev_id in tr.evidence_ids:
            assert ev_id in ledger_ids

    # Public explanation evidence_references must all resolve in the ledger
    assert len(out.explanation.evidence_references) >= 1
    for ref in out.explanation.evidence_references:
        assert ref in ledger_ids

    if expect_offline:
        assert "live website checks" in lowered or "offline" in lowered or out.final_assessment.verdict in {
            FinalVerdictCode.SUSPICIOUS,
            FinalVerdictCode.MIXED_SIGNALS,
            FinalVerdictCode.INVALID_INPUT,
        }


@pytest.mark.unit
def test_golden_fixture_github_login_mixed_signals() -> None:
    """Golden fixture 1: https://github.com/login (ML phishing + verified GitHub)."""
    engine = ExplanationEngineService()
    ml_ev = _make_ml(predicted_class=1, predicted_label="phishing", raw_score=0.99998)
    dom_ev = _make_domain(
        hostname="github.com",
        official_brand=("github", "GitHub", "github.com", True),
    )

    out1 = engine.evaluate(
        scan_id="golden-github-1",
        submitted_url="https://github.com/login",
        normalized_url="https://github.com/login",
        checked_at_utc=NOW_ISO,
        model_evidence=ml_ev,
        domain_evidence=dom_ev,
    )
    out2 = engine.evaluate(
        scan_id="golden-github-2",
        submitted_url="https://github.com/login",
        normalized_url="https://github.com/login",
        checked_at_utc=NOW_ISO,
        model_evidence=ml_ev,
        domain_evidence=dom_ev,
    )

    # Strict determinism across repeated runs
    assert out1.explanation.text == out2.explanation.text
    assert out1.final_assessment.verdict == FinalVerdictCode.MIXED_SIGNALS
    assert out1.final_assessment.has_conflicting_signals is True
    _assert_universal_explanation_quality(out1)

    expected_text = (
        'WebKnit noticed the word "login" in this address, which appears on genuine websites as well '
        "as scam pages, and its URL-pattern check raised a concern. "
        "However, the main domain matches GitHub's verified website, which is reassuring, though "
        "matching an official domain does not guarantee that every hosted page or user-submitted "
        "section is safe. "
        "Because the URL-pattern check raised a concern while the domain check was reassuring and "
        "live website checks were not run, check the full web address carefully before signing in "
        "or sharing sensitive details, or navigate to GitHub directly from a bookmark you already trust."
    )
    assert out1.explanation.text == expected_text
    assert "ev_url_auth_01" in out1.explanation.evidence_references
    assert "ev_ml_01" in out1.explanation.evidence_references
    assert "ev_dom_official_01" in out1.explanation.evidence_references


@pytest.mark.unit
def test_golden_fixture_paypal_login_mixed_signals() -> None:
    """Golden fixture 2: https://www.paypal.com/login (ML phishing + verified PayPal)."""
    engine = ExplanationEngineService()
    out = engine.evaluate(
        scan_id="golden-paypal-login",
        submitted_url="https://www.paypal.com/login",
        normalized_url="https://www.paypal.com/login",
        checked_at_utc=NOW_ISO,
        model_evidence=_make_ml(predicted_class=1, predicted_label="phishing", raw_score=0.817108),
        domain_evidence=_make_domain(
            hostname="www.paypal.com",
            official_brand=("paypal", "PayPal", "paypal.com", False),
        ),
    )
    assert out.final_assessment.verdict == FinalVerdictCode.MIXED_SIGNALS
    _assert_universal_explanation_quality(out)

    expected_text = (
        'WebKnit noticed the word "login" in this address, which appears on genuine websites as well '
        "as scam pages, and its URL-pattern check raised a concern. "
        "However, the main domain matches PayPal's verified website, which is reassuring, though "
        "matching an official domain does not guarantee that every individual page or transaction is safe. "
        "Because the URL-pattern check raised a concern while the domain check was reassuring and "
        "live website checks were not run, check the full web address carefully before signing in "
        "or sharing sensitive details, or navigate to PayPal directly from a bookmark you already trust."
    )
    assert out.explanation.text == expected_text


@pytest.mark.unit
def test_golden_fixture_sbi_official_domain_no_strong_indicators() -> None:
    """Golden fixture 3: https://onlinesbi.sbi.bank.in/retail (ML legit + verified SBI)."""
    engine = ExplanationEngineService()
    out = engine.evaluate(
        scan_id="golden-sbi-official",
        submitted_url="https://onlinesbi.sbi.bank.in/retail",
        normalized_url="https://onlinesbi.sbi.bank.in/retail",
        checked_at_utc=NOW_ISO,
        model_evidence=_make_ml(predicted_class=0, predicted_label="legitimate", raw_score=0.315547),
        domain_evidence=_make_domain(
            hostname="onlinesbi.sbi.bank.in",
            official_brand=("sbi", "State Bank of India (SBI)", "sbi.bank.in", False),
        ),
    )
    assert out.final_assessment.verdict == FinalVerdictCode.NO_STRONG_INDICATORS
    _assert_universal_explanation_quality(out)

    expected_text = (
        "The main domain matches the verified website for State Bank of India (SBI), and WebKnit's "
        "URL-pattern check did not find strong warning signs in the address. "
        "While this is reassuring based on offline address checks, matching an official domain does "
        "not guarantee that every page or transaction is safe, and live website checks were not performed. "
        "Proceed with normal caution and verify the full address and requested action before entering "
        "passwords, banking details, or personal information."
    )
    assert out.explanation.text == expected_text
    assert "does not guarantee" in out.explanation.text.lower()


@pytest.mark.unit
def test_golden_fixture_paypal_impersonation_suspicious() -> None:
    """Golden fixture 4: https://paypal-secure-login.example/verify (ML phishing + PayPal impersonation)."""
    engine = ExplanationEngineService()
    out = engine.evaluate(
        scan_id="golden-paypal-imp",
        submitted_url="https://paypal-secure-login.example/verify",
        normalized_url="https://paypal-secure-login.example/verify",
        checked_at_utc=NOW_ISO,
        model_evidence=_make_ml(predicted_class=1, predicted_label="phishing", raw_score=0.997869),
        domain_evidence=_make_domain(
            hostname="paypal-secure-login.example",
            impersonation=("paypal", "PayPal", "BRAND_WITH_SECURITY_KEYWORDS", "paypal-secure-login"),
        ),
    )
    assert out.final_assessment.verdict == FinalVerdictCode.SUSPICIOUS
    _assert_universal_explanation_quality(out)

    expected_text = (
        "This address combines PayPal's name with account or security wording, but its main domain "
        "does not match PayPal's verified website. "
        "WebKnit's URL-pattern check also found structural patterns resembling phishing addresses "
        "seen in its training data, which reinforces the concern. "
        "Do not enter your password, payment details, or personal information here. Instead, "
        "navigate to PayPal's official website independently by typing its address yourself or "
        "using a saved bookmark."
    )
    assert out.explanation.text == expected_text


@pytest.mark.unit
def test_explanation_path_mention_never_accuses_impersonation_and_missing_model_is_honest() -> None:
    """Path/query brand mentions must never be called impersonation; missing model must be stated honestly."""
    engine = ExplanationEngineService()

    # 1. Path brand mention with legitimate ML
    out_path = engine.evaluate(
        scan_id="qual-path-mention",
        submitted_url="https://www.example.com/articles/paypal-security-guide",
        normalized_url="https://www.example.com/articles/paypal-security-guide",
        checked_at_utc=NOW_ISO,
        model_evidence=_make_ml(predicted_class=0, predicted_label="legitimate", raw_score=0.01),
        domain_evidence=_make_domain(
            hostname="www.example.com",
            mention=("paypal", "PayPal", "path"),
        ),
    )
    assert out_path.final_assessment.verdict == FinalVerdictCode.NO_STRONG_INDICATORS
    _assert_universal_explanation_quality(out_path)
    assert "not treated as impersonating paypal" in out_path.explanation.text.lower()
    assert "page path" in out_path.explanation.text.lower()

    # 2. Missing ML model with unknown domain
    out_missing = engine.evaluate(
        scan_id="qual-missing-ml",
        submitted_url="https://www.example.com/",
        normalized_url="https://www.example.com/",
        checked_at_utc=NOW_ISO,
        model_evidence=_make_ml(status=ComponentStatus.UNAVAILABLE, error_code="MODEL_UNAVAILABLE"),
        domain_evidence=_make_domain(hostname="www.example.com"),
    )
    assert out_missing.final_assessment.verdict == FinalVerdictCode.INSUFFICIENT_INFORMATION
    _assert_universal_explanation_quality(out_missing)
    assert "unavailable" in out_missing.explanation.text.lower()
    assert "not enough information" in out_missing.explanation.text.lower()


@pytest.mark.unit
def test_explanation_quality_validator_blocks_prohibited_claims_and_broken_traces() -> None:
    """Internal quality guard must reject forbidden claims, unrun live claims, and untraced text."""
    empty_ledger = EvidenceLedger(
        scan_id="val-guard",
        submitted_url="https://example.com/",
        normalized_url="https://example.com/",
        evaluated_at_utc=NOW_ISO,
    )
    valid_trace = [
        ExplanationTraceItem(
            sentence_index=0,
            sentence="Bad text.",
            evidence_ids=["ev_nonexistent"],
            reason_codes=["ML_LEGITIMATE_PATTERN_RESULT"],
            supports_role="reassuring",
        )
    ]

    with pytest.raises(ValueError, match="prohibited phrase"):
        _validate_explanation_quality(
            full_text="This website is completely safe and 100% trusted.",
            traces=valid_trace,
            ledger=empty_ledger,
            offline_only=True,
        )

    with pytest.raises(ValueError, match="falsely claimed live check"):
        _validate_explanation_quality(
            full_text="This website has a valid TLS certificate.",
            traces=valid_trace,
            ledger=empty_ledger,
            offline_only=True,
        )

    with pytest.raises(ValueError, match="unknown evidence_id"):
        _validate_explanation_quality(
            full_text="WebKnit checked this web address.",
            traces=valid_trace,
            ledger=empty_ledger,
            offline_only=True,
        )
