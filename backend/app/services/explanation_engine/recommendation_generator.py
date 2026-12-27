"""Deterministic, user-safe recommended action generator aligned with Section 11.

Safety invariants:
    * Never instructs the user to click or open a suspicious URL to inspect it.
    * Never claims a link is guaranteed safe or tells users to click suggested links automatically.
    * Every verdict and contextual scenario maps cleanly to one specific, actionable next step.
"""

from __future__ import annotations

from backend.app.services.explanation_engine.decision_policy import PolicyDecision
from backend.app.services.explanation_engine.evidence_interpreter import InterpretationSummary
from backend.app.services.explanation_engine.verdict_schemas import (
    FinalVerdictCode,
    RecommendedAction,
    RecommendedActionType,
)


def generate_recommended_action(
    decision: PolicyDecision,
    interp: InterpretationSummary,
) -> RecommendedAction:
    """Produce one safe, specific recommended user action matching ``decision`` and ``interp``."""
    verdict = decision.verdict

    if verdict == FinalVerdictCode.INVALID_INPUT:
        return RecommendedAction(
            action_type=RecommendedActionType.CHECK_ADDRESS_FORMAT,
            text=(
                "Check the web address for typos or missing characters, and make sure it uses "
                "a standard http:// or https:// address before trying again."
            ),
        )

    if verdict == FinalVerdictCode.LIKELY_MALICIOUS:
        is_malware = any(
            item.reason_code == "THREAT_INTEL_MALWARE_MATCH"
            or str(item.details.get("threat_category") or "").lower() in {"malware_distribution", "malware"}
            for item in interp.authoritative_threat_intel_items
        )
        if is_malware:
            return RecommendedAction(
                action_type=RecommendedActionType.DO_NOT_ENTER_SENSITIVE_INFO,
                text=(
                    "Do not open this link, download any files from it, or run anything it offers. "
                    "Close the message and verify any needed software only through an official website "
                    "you navigate to yourself."
                ),
            )
        return RecommendedAction(
            action_type=RecommendedActionType.DO_NOT_ENTER_SENSITIVE_INFO,
            text=(
                "Do not open this link or enter any passwords, banking details, or personal "
                "information. Reach the organisation only by typing its official website address "
                "yourself."
            ),
        )

    if verdict == FinalVerdictCode.SUSPICIOUS:
        primary_warn = interp.primary_impersonation_or_lookalike
        if primary_warn is not None:
            brand_name = str(
                primary_warn.details.get("display_name")
                or primary_warn.details.get("brand_id")
                or "the organisation"
            )
            return RecommendedAction(
                action_type=RecommendedActionType.AVOID_AND_USE_OFFICIAL_SITE,
                text=(
                    f"Do not enter your password, payment details, or personal information here. "
                    f"Instead, navigate to {brand_name}'s official website independently by typing "
                    "its address yourself or using a saved bookmark."
                ),
            )
        if interp.shared_hosting_tenant_item is not None:
            return RecommendedAction(
                action_type=RecommendedActionType.VERIFY_HOSTED_PAGE_OWNER,
                text=(
                    "Avoid opening this link or sharing sensitive details until you confirm who "
                    "controls this specific hosted page through an independent, trusted source."
                ),
            )
        return RecommendedAction(
            action_type=RecommendedActionType.DO_NOT_ENTER_SENSITIVE_INFO,
            text=(
                "Avoid opening this link or entering passwords, payment details, or personal "
                "information until you verify the organisation through an independent official source."
            ),
        )

    if verdict == FinalVerdictCode.MIXED_SIGNALS:
        if interp.has_official_domain:
            brand_name = interp.official_brand_name or "the organisation"
            return RecommendedAction(
                action_type=RecommendedActionType.VERIFY_BEFORE_SENSITIVE_ACTION,
                text=(
                    f"Check the full web address carefully before signing in or sharing sensitive "
                    f"details, or navigate to {brand_name} directly from a bookmark you already trust."
                ),
            )
        return RecommendedAction(
            action_type=RecommendedActionType.VERIFY_BEFORE_SENSITIVE_ACTION,
            text=(
                "Double-check the exact spelling of the web address and confirm the organisation "
                "independently before entering any login or payment details."
            ),
        )

    if verdict == FinalVerdictCode.INSUFFICIENT_INFORMATION:
        return RecommendedAction(
            action_type=RecommendedActionType.RETRY_OR_VERIFY_OFFICIALLY,
            text=(
                "Repeat the scan later when all checks are available, and avoid entering "
                "sensitive details until you confirm the website through an official source."
            ),
        )

    # FinalVerdictCode.NO_STRONG_INDICATORS
    if interp.has_official_domain:
        brand_name = interp.official_brand_name or "the organisation"
        if interp.official_hosts_ugc:
            return RecommendedAction(
                action_type=RecommendedActionType.PROCEED_WITH_STANDARD_CAUTION,
                text=(
                    f"Proceed with normal caution: confirm the specific page or user content on "
                    f"{brand_name} and check the full address before signing in or running downloads."
                ),
            )
        return RecommendedAction(
            action_type=RecommendedActionType.PROCEED_WITH_STANDARD_CAUTION,
            text=(
                "Proceed with normal caution and verify the full address and requested action "
                "before entering passwords, banking details, or personal information."
            ),
        )

    if interp.shared_hosting_tenant_item is not None:
        return RecommendedAction(
            action_type=RecommendedActionType.VERIFY_HOSTED_PAGE_OWNER,
            text=(
                "Verify the specific page owner and purpose rather than relying on the shared "
                "hosting platform before sharing any personal or login information."
            ),
        )

    return RecommendedAction(
        action_type=RecommendedActionType.VERIFY_INDEPENDENTLY,
        text=(
            "Check that you recognise the organisation independently and confirm the full web "
            "address before entering passwords or payment information."
        ),
    )
