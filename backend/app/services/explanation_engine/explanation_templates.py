"""Deterministic, evidence-mapped natural-English sentence builders for WebKnit.

Every template helper returns a ``DraftSentence`` explicitly bound to the exact
``evidence_id`` and ``reason_code`` records present in the current scan's
``EvidenceLedger``. No sentence is ever emitted without real supporting evidence,
and no template describes uncalibrated ML scores as probabilities or claims
unrun Block 8 checks succeeded.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from backend.app.services.explanation_engine.evidence_models import NormalizedEvidenceItem


@dataclass(frozen=True)
class DraftSentence:
    """Single traced natural-English sentence candidate prior to quality verification."""

    text: str
    evidence_ids: tuple[str, ...]
    reason_codes: tuple[str, ...]
    supports_role: str
    limitations: tuple[str, ...] = field(default_factory=tuple)


def possessive_brand(name: str) -> str:
    """Format a brand display name into clean English possessive form."""
    cleaned = name.strip()
    if not cleaned:
        return "the organisation's"
    if cleaned.endswith("s"):
        return f"{cleaned}'"
    return f"{cleaned}'s"


def verified_website_phrase(name: str) -> str:
    """Return natural English phrase for a verified organisation's website."""
    cleaned = name.strip()
    if not cleaned:
        return "a verified organisation's website"
    if cleaned.endswith(")"):
        return f"the verified website for {cleaned}"
    return f"{possessive_brand(cleaned)} verified website"


def _brand_name(item: NormalizedEvidenceItem) -> str:
    val = item.details.get("display_name") or item.details.get("brand_id")
    return str(val).strip() if val else "a known organisation"


def build_impersonation_or_lookalike_sentence(item: NormalizedEvidenceItem) -> DraftSentence:
    """Build a specific plain-English sentence for one hostname impersonation or lookalike item."""
    brand = _brand_name(item)
    brand_poss = possessive_brand(brand)
    code = item.reason_code

    if code == "BRAND_WITH_SECURITY_KEYWORDS":
        text = (
            f"This address combines {brand_poss} name with account or security wording, "
            f"but its main domain does not match {brand_poss} verified website."
        )
    elif code == "DECEPTIVE_USERINFO_BRAND_SPOOF":
        text = (
            f"This address places {brand_poss} name before an '@' symbol to disguise the true "
            "destination, which actually routes to a different, unverified website."
        )
    elif code == "OFFICIAL_DOMAIN_EMBEDDED_IN_HOSTNAME":
        text = (
            f"This address embeds {brand_poss} official domain inside a longer hostname that "
            "actually points to a different, unverified website."
        )
    elif code == "IDN_HOMOGLYPH_CONFUSABLE":
        text = (
            f"This address uses lookalike characters from another alphabet to visually mimic "
            f"{brand_poss} domain, even though the real destination does not match {brand_poss} "
            "verified website."
        )
    elif code == "HYPHENATED_BRAND_IMITATION":
        text = (
            f"This address splits {brand_poss} name with hyphens inside an unverified domain "
            f"that does not match {brand_poss} official website."
        )
    elif code == "BRAND_IN_DECEPTIVE_SUBDOMAIN":
        text = (
            f"This address places {brand_poss} name in a subdomain under a different, unverified "
            "main domain."
        )
    elif code in {"BRAND_EMBEDDED_IN_REGISTRABLE_DOMAIN", "BRAND_EMBEDDED_IN_HOSTNAME"}:
        text = (
            f"This address includes {brand_poss} name inside an unverified website address "
            f"that does not match {brand_poss} official domain."
        )
    elif code == "LOOKALIKE_CHAR_SUBSTITUTION":
        text = (
            f"This address substitutes characters to look similar to {brand_poss} name, "
            f"while using a different website address that does not match {brand_poss} verified domain."
        )
    elif code == "LOOKALIKE_MISSING_CHAR":
        text = (
            f"This address omits a letter from {brand_poss} name, making it look similar "
            "while pointing to a different, unverified website."
        )
    elif code == "LOOKALIKE_REPEATED_CHAR":
        text = (
            f"This address repeats a letter in {brand_poss} name, making it look similar "
            "while pointing to a different, unverified website."
        )
    elif code == "LOOKALIKE_TRANSPOSITION":
        text = (
            f"This address swaps letters in {brand_poss} name, making it look similar "
            "while pointing to a different, unverified website."
        )
    elif code == "LOOKALIKE_EDIT_DISTANCE":
        text = (
            f"This address closely resembles {brand_poss} name with slight spelling changes, "
            "while pointing to a different, unverified website."
        )
    elif code == "IDN_MIXED_SCRIPT_LABEL":
        text = (
            "This address mixes characters from different alphabets inside a single domain label, "
            "a pattern sometimes used to disguise web addresses."
        )
    else:
        text = (
            f"This address contains domain patterns that resemble {brand_poss} name while "
            f"pointing to a different, unverified website."
        )

    return DraftSentence(
        text=text,
        evidence_ids=(item.evidence_id,),
        reason_codes=(item.reason_code,),
        supports_role="concerning",
        limitations=tuple(item.limitations),
    )


def build_ml_concerning_sentence(
    ml_item: NormalizedEvidenceItem,
    *,
    corroborated_by_domain: bool = False,
    auth_wording_item: NormalizedEvidenceItem | None = None,
    with_official_conflict: bool = False,
) -> DraftSentence:
    """Describe an ML phishing-pattern flag without inventing probabilities or feature causes."""
    if with_official_conflict and auth_wording_item is not None:
        primary_word = str(auth_wording_item.details.get("primary_word") or "login")
        text = (
            f'WebKnit noticed the word "{primary_word}" in this address, which appears on genuine '
            "websites as well as scam pages, and its URL-pattern check raised a concern."
        )
        return DraftSentence(
            text=text,
            evidence_ids=(auth_wording_item.evidence_id, ml_item.evidence_id),
            reason_codes=(auth_wording_item.reason_code, ml_item.reason_code),
            supports_role="conflict",
            limitations=tuple(auth_wording_item.limitations + ml_item.limitations),
        )

    if corroborated_by_domain:
        text = (
            "WebKnit's URL-pattern check also found structural patterns resembling phishing "
            "addresses seen in its training data, which reinforces the concern."
        )
    else:
        text = (
            "WebKnit's URL-pattern check found structural patterns in this address that resemble "
            "phishing links seen in its training data, though URL patterns alone do not confirm "
            "a website is malicious."
        )

    return DraftSentence(
        text=text,
        evidence_ids=(ml_item.evidence_id,),
        reason_codes=(ml_item.reason_code,),
        supports_role="concerning",
        limitations=tuple(ml_item.limitations),
    )


def build_ml_reassuring_sentence(
    ml_item: NormalizedEvidenceItem,
    *,
    contrasts_with_domain_warning: bool = False,
) -> DraftSentence:
    """Describe a legitimate ML classification honestly without guaranteeing safety."""
    if contrasts_with_domain_warning:
        text = (
            "Although WebKnit's URL-pattern check did not flag this address as phishing on its "
            "own, that result does not rule out domain imitation."
        )
        role = "conflict"
    else:
        text = "WebKnit's URL-pattern check did not find strong warning signs in this address."
        role = "reassuring"

    return DraftSentence(
        text=text,
        evidence_ids=(ml_item.evidence_id,),
        reason_codes=(ml_item.reason_code,),
        supports_role=role,
        limitations=tuple(ml_item.limitations),
    )


def build_official_domain_sentence(
    official_item: NormalizedEvidenceItem,
    *,
    contrasts_with_ml: bool = False,
    paired_with_reassuring_ml: NormalizedEvidenceItem | None = None,
) -> DraftSentence:
    """Describe a verified official domain match while always preserving page-safety caveats."""
    brand = _brand_name(official_item)
    site_phrase = verified_website_phrase(brand)
    hosts_ugc = bool(official_item.details.get("hosts_user_generated_content"))

    ugc_caveat = (
        "every hosted page or user-submitted section is safe"
        if hosts_ugc
        else "every individual page or transaction is safe"
    )

    if contrasts_with_ml:
        text = (
            f"However, the main domain matches {site_phrase}, which is reassuring, "
            f"though matching an official domain does not guarantee that {ugc_caveat}."
        )
        return DraftSentence(
            text=text,
            evidence_ids=(official_item.evidence_id,),
            reason_codes=(official_item.reason_code,),
            supports_role="reassuring",
            limitations=tuple(official_item.limitations),
        )

    if paired_with_reassuring_ml is not None:
        text = (
            f"The main domain matches {site_phrase}, and WebKnit's URL-pattern "
            "check did not find strong warning signs in the address."
        )
        return DraftSentence(
            text=text,
            evidence_ids=(official_item.evidence_id, paired_with_reassuring_ml.evidence_id),
            reason_codes=(official_item.reason_code, paired_with_reassuring_ml.reason_code),
            supports_role="reassuring",
            limitations=tuple(official_item.limitations + paired_with_reassuring_ml.limitations),
        )

    text = (
        f"The main domain matches {site_phrase}, which is reassuring for domain "
        f"ownership, though it does not guarantee that {ugc_caveat}."
    )
    return DraftSentence(
        text=text,
        evidence_ids=(official_item.evidence_id,),
        reason_codes=(official_item.reason_code,),
        supports_role="reassuring",
        limitations=tuple(official_item.limitations),
    )


def build_official_caveat_sentence(
    official_item: NormalizedEvidenceItem,
    *,
    offline_only: bool = True,
) -> DraftSentence:
    """Explicit limitation sentence paired with official-domain ``no_strong_indicators``."""
    hosts_ugc = bool(official_item.details.get("hosts_user_generated_content"))
    scope_phrase = (
        "every hosted page or user-contributed section is safe"
        if hosts_ugc
        else "every page or transaction is safe"
    )
    offline_tail = (
        ", and live website checks were not performed" if offline_only else ""
    )
    text = (
        f"While this is reassuring based on offline address checks, matching an official domain "
        f"does not guarantee that {scope_phrase}{offline_tail}."
    )
    return DraftSentence(
        text=text,
        evidence_ids=(official_item.evidence_id,),
        reason_codes=(official_item.reason_code,),
        supports_role="limitation",
        limitations=tuple(official_item.limitations),
    )


def build_path_query_mention_sentence(mention_item: NormalizedEvidenceItem) -> DraftSentence:
    """Clarify that a brand name in the path or query is NOT hostname impersonation."""
    brand = _brand_name(mention_item)
    location = str(mention_item.details.get("location") or "path")
    loc_phrase = "the page path" if location == "path" else "the search or query parameters"
    text = (
        f"{brand} is mentioned only in {loc_phrase} rather than the main website domain, "
        f"which is normal for articles or searches and is not treated as impersonating {brand}."
    )
    return DraftSentence(
        text=text,
        evidence_ids=(mention_item.evidence_id,),
        reason_codes=(mention_item.reason_code,),
        supports_role="context",
        limitations=tuple(mention_item.limitations),
    )


def build_shared_hosting_sentence(host_item: NormalizedEvidenceItem) -> DraftSentence:
    """Explain shared-hosting tenant context neutrally without trusting or condemning it."""
    provider = str(host_item.details.get("provider_name") or "a shared hosting platform")
    text = (
        f"This address is hosted on a shared platform ({provider}), where individual pages are "
        "controlled by separate users rather than the provider itself, so the hosting service "
        "alone neither proves trustworthiness nor proves malicious intent."
    )
    return DraftSentence(
        text=text,
        evidence_ids=(host_item.evidence_id,),
        reason_codes=(host_item.reason_code,),
        supports_role="context",
        limitations=tuple(host_item.limitations),
    )


def build_ip_literal_sentence(ip_item: NormalizedEvidenceItem) -> DraftSentence:
    """Explain direct IP address usage in everyday English."""
    text = (
        "This address connects directly to a numeric IP address instead of a registered domain "
        "name, which is unusual for most everyday public websites."
    )
    return DraftSentence(
        text=text,
        evidence_ids=(ip_item.evidence_id,),
        reason_codes=(ip_item.reason_code,),
        supports_role="concerning",
        limitations=tuple(ip_item.limitations),
    )


def build_unknown_domain_limitation_sentence(
    unknown_item: NormalizedEvidenceItem,
    *,
    offline_only: bool = True,
) -> DraftSentence:
    """Explain an unlisted domain neutrally with offline check boundaries."""
    if offline_only:
        text = (
            "The main domain is not in WebKnit's verified brand registry (which does not by itself "
            "mean the site is unsafe), and live website checks were not run, so these offline "
            "checks offer limited reassurance."
        )
    else:
        text = (
            "The main domain is not in WebKnit's verified brand registry (which does not by itself "
            "mean the site is unsafe), so domain ownership could not be independently confirmed."
        )
    return DraftSentence(
        text=text,
        evidence_ids=(unknown_item.evidence_id,),
        reason_codes=(unknown_item.reason_code,),
        supports_role="limitation",
        limitations=tuple(unknown_item.limitations),
    )


def build_unavailable_component_sentence(
    *,
    ml_item: NormalizedEvidenceItem | None,
    dom_item: NormalizedEvidenceItem | None,
    both_unavailable: bool,
) -> DraftSentence:
    """Honestly describe which component(s) were unavailable, errored, or inconsistent."""
    if both_unavailable:
        ids = tuple(item.evidence_id for item in (ml_item, dom_item) if item is not None)
        codes = tuple(item.reason_code for item in (ml_item, dom_item) if item is not None)
        lims = tuple(
            lim for item in (ml_item, dom_item) if item is not None for lim in item.limitations
        )
        text = (
            "WebKnit could not complete its URL-pattern model check or its domain verification "
            "checks during this scan, and live website checks were not performed."
        )
        return DraftSentence(
            text=text,
            evidence_ids=ids,
            reason_codes=codes,
            supports_role="unavailable",
            limitations=lims,
        )

    if ml_item is not None and dom_item is None:
        if ml_item.reason_code == "ML_PREDICTION_INCONSISTENT":
            reason_phrase = (
                "its URL-pattern model result had to be discarded because of an internal "
                "score-threshold mismatch"
            )
        elif ml_item.reason_code == "ML_SCORE_MISSING":
            reason_phrase = (
                "its URL-pattern model result was incomplete and could not be used"
            )
        elif ml_item.reason_code == "ML_MODEL_INTEGRITY_FAILED":
            reason_phrase = (
                "its URL-pattern detection model failed integrity verification and was disabled"
            )
        else:
            reason_phrase = "its URL-pattern detection model was unavailable during this check"
        text = f"WebKnit could examine the website's domain structure, but {reason_phrase}."
        return DraftSentence(
            text=text,
            evidence_ids=(ml_item.evidence_id,),
            reason_codes=(ml_item.reason_code,),
            supports_role="unavailable",
            limitations=tuple(ml_item.limitations),
        )

    assert dom_item is not None
    text = (
        "WebKnit ran its URL-pattern check, but its domain and brand verification service "
        "was unavailable during this scan, so domain ownership and brand imitation could not be checked."
    )
    return DraftSentence(
        text=text,
        evidence_ids=(dom_item.evidence_id,),
        reason_codes=(dom_item.reason_code,),
        supports_role="unavailable",
        limitations=tuple(dom_item.limitations),
    )


def build_authoritative_ti_sentence(
    ti_item: NormalizedEvidenceItem,
    *,
    on_official_domain: bool = False,
    official_brand_name: str | None = None,
    on_shared_hosting: bool = False,
) -> DraftSentence:
    """Build a plain-English sentence for a fresh, verified exact-URL threat-intelligence match.

    Strictly preserves provider threat categories (e.g., URLhaus malware distribution is
    NEVER rewritten as phishing) and clearly distinguishes page-level threat listings from
    domain ownership when hosted on an official or shared-hosting domain.
    """
    provider = str(ti_item.details.get("provider_name") or "an authoritative security feed")
    code = ti_item.reason_code
    threat_cat = str(ti_item.details.get("threat_category") or "").lower()

    if code == "THREAT_INTEL_MALWARE_MATCH" or threat_cat == "malware_distribution":
        base = (
            f"A current security listing from {provider} reports this exact address for "
            "malware distribution."
        )
    elif code == "THREAT_INTEL_PHISHING_MATCH" or threat_cat == "phishing":
        base = (
            f"A current, verified phishing listing from {provider} actively flags this exact "
            "web address."
        )
    elif code == "THREAT_INTEL_WEBRISK_MATCH":
        label_map = {
            "social_engineering": "phishing or social engineering",
            "malware": "malware",
            "unwanted_software": "unwanted software",
        }
        cat_phrase = label_map.get(threat_cat, "harmful content")
        base = (
            f"A current security listing from {provider} actively flags this exact address for "
            f"{cat_phrase}."
        )
    else:
        base = (
            f"A current security listing from {provider} reports this exact address as actively "
            "malicious."
        )

    if on_official_domain:
        site_phrase = verified_website_phrase(official_brand_name or "a verified organisation")
        text = (
            f"{base[:-1]}, even though the main domain matches {site_phrase}—which suggests this "
            "specific hosted page or user-submitted link may be compromised or abusive."
        )
    elif on_shared_hosting:
        text = (
            f"{base[:-1]} This warning applies to this specific user-hosted page rather than "
            "condemning every unrelated site on the shared hosting platform."
        )
    else:
        text = base

    return DraftSentence(
        text=text,
        evidence_ids=(ti_item.evidence_id,),
        reason_codes=(ti_item.reason_code,),
        supports_role="concerning",
        limitations=tuple(ti_item.limitations),
    )


def build_domain_wide_ti_conflict_sentence(
    ti_item: NormalizedEvidenceItem,
    official_item: NormalizedEvidenceItem | None = None,
) -> DraftSentence:
    """Explain a broad domain-wide threat listing honestly without condemning unrelated pages."""
    provider = str(ti_item.details.get("provider_name") or "an external security feed")
    if official_item is not None:
        brand = _brand_name(official_item)
        site_phrase = verified_website_phrase(brand)
        text = (
            f"{provider} carries a broad domain-level threat listing that conflicts with the "
            f"verified domain match for {site_phrase}, so WebKnit treated this carefully rather "
            "than condemning every page on the platform."
        )
        return DraftSentence(
            text=text,
            evidence_ids=(ti_item.evidence_id, official_item.evidence_id),
            reason_codes=(ti_item.reason_code, official_item.reason_code),
            supports_role="conflict",
            limitations=tuple(ti_item.limitations + official_item.limitations),
        )
    text = (
        f"{provider} carries a broad domain-level security listing for this domain, though no "
        "exact-page confirmation was returned for this specific path."
    )
    return DraftSentence(
        text=text,
        evidence_ids=(ti_item.evidence_id,),
        reason_codes=(ti_item.reason_code,),
        supports_role="concerning",
        limitations=tuple(ti_item.limitations),
    )


def build_tls_concerning_sentence(tls_item: NormalizedEvidenceItem) -> DraftSentence:
    """Explain verified live TLS certificate failures clearly in everyday English."""
    code = tls_item.reason_code
    if code == "TLS_HOSTNAME_MISMATCH":
        text = (
            "Live HTTPS inspection found that the website's security certificate does not match "
            "this web address, which is a serious technical warning sign."
        )
    elif code == "TLS_CERTIFICATE_EXPIRED":
        text = (
            "Live HTTPS inspection found that the website's security certificate has expired, "
            "which prevents browsers from trusting the encrypted connection."
        )
    elif code == "TLS_SELF_SIGNED":
        text = (
            "Live HTTPS inspection found a self-signed security certificate that is not backed "
            "by a trusted certificate authority."
        )
    else:
        text = (
            "Live HTTPS inspection found an untrusted security certificate chain that could not "
            "be verified against trusted authorities."
        )
    return DraftSentence(
        text=text,
        evidence_ids=(tls_item.evidence_id,),
        reason_codes=(tls_item.reason_code,),
        supports_role="concerning",
        limitations=tuple(tls_item.limitations),
    )


def build_tls_valid_context_sentence(tls_item: NormalizedEvidenceItem) -> DraftSentence:
    """Describe a valid HTTPS certificate while explicitly refuting the HTTPS-equals-safe myth."""
    text = (
        "Live HTTPS inspection confirmed an active, properly matched encrypted connection, "
        "though HTTPS encryption only protects traffic in transit and does not prove a website "
        "is legitimate or safe."
    )
    return DraftSentence(
        text=text,
        evidence_ids=(tls_item.evidence_id,),
        reason_codes=(tls_item.reason_code,),
        supports_role="reassuring",
        limitations=tuple(tls_item.limitations),
    )


def build_redirect_concerning_sentence(redir_item: NormalizedEvidenceItem) -> DraftSentence:
    """Explain dangerous redirect findings (HTTPS downgrade, blocked private target, loop)."""
    code = redir_item.reason_code
    if code == "REDIRECT_HTTPS_DOWNGRADE":
        final_host = str(redir_item.details.get("final_hostname") or "an unencrypted address")
        text = (
            f"Live redirect inspection showed this link redirecting from encrypted HTTPS down to "
            f"unencrypted HTTP ({final_host}), exposing traffic along the way."
        )
    elif code == "REDIRECT_BLOCKED_RESTRICTED_TARGET":
        text = (
            "Live redirect inspection stopped immediately because the link attempted to redirect "
            "toward a private, internal, or unsupported network address."
        )
    else:
        text = (
            "Live redirect inspection detected a redirect loop that prevented the address from "
            "reaching a normal public destination."
        )
    return DraftSentence(
        text=text,
        evidence_ids=(redir_item.evidence_id,),
        reason_codes=(redir_item.reason_code,),
        supports_role="concerning",
        limitations=tuple(redir_item.limitations),
    )


def build_redirect_cross_domain_sentence(redir_item: NormalizedEvidenceItem) -> DraftSentence:
    """Explain a cross-domain redirect neutrally without over-claiming maliciousness."""
    final_host = str(redir_item.details.get("final_hostname") or "another website")
    hops = redir_item.details.get("redirect_count")
    hop_phrase = f" across {hops} redirects" if isinstance(hops, int) and hops > 1 else ""
    text = (
        f"Live redirect inspection showed this link forwards{hop_phrase} to a different website "
        f"domain ({final_host}); cross-domain redirects are common for link shorteners and "
        "legitimate services, so check the final destination carefully."
    )
    return DraftSentence(
        text=text,
        evidence_ids=(redir_item.evidence_id,),
        reason_codes=(redir_item.reason_code,),
        supports_role="context",
        limitations=tuple(redir_item.limitations),
    )


def build_html_external_cred_sentence(html_item: NormalizedEvidenceItem) -> DraftSentence:
    """Explain static HTML detection of a password form posting to an external domain."""
    hosts = html_item.details.get("external_form_hostnames") or []
    dest_phrase = f" ({hosts[0]})" if hosts else ""
    text = (
        f"Limited static page inspection found a password form configured to send submitted "
        f"details to a different external domain{dest_phrase}, which is a strong caution sign."
    )
    return DraftSentence(
        text=text,
        evidence_ids=(html_item.evidence_id,),
        reason_codes=(html_item.reason_code,),
        supports_role="concerning",
        limitations=tuple(html_item.limitations),
    )


def build_rdap_context_sentence(rdap_item: NormalizedEvidenceItem) -> DraftSentence | None:
    """Explain RDAP registration age or unavailability honestly without over-claiming."""
    code = rdap_item.reason_code
    if code == "RDAP_RECENTLY_REGISTERED":
        age_days = rdap_item.details.get("domain_age_days")
        age_phrase = (
            f"about {age_days} days ago"
            if isinstance(age_days, int) and age_days >= 0
            else "within the past month"
        )
        text = (
            f"Public registration records indicate this domain was registered recently ({age_phrase}), "
            "which warrants extra caution even though new websites are not automatically malicious."
        )
        return DraftSentence(
            text=text,
            evidence_ids=(rdap_item.evidence_id,),
            reason_codes=(rdap_item.reason_code,),
            supports_role="context",
            limitations=tuple(rdap_item.limitations),
        )
    if code in {"RDAP_UNAVAILABLE", "RDAP_UNSUPPORTED_TLD"}:
        text = (
            "Public domain registration records were unavailable during this check, so domain age "
            "could not be verified."
        )
        return DraftSentence(
            text=text,
            evidence_ids=(rdap_item.evidence_id,),
            reason_codes=(rdap_item.reason_code,),
            supports_role="limitation",
            limitations=tuple(rdap_item.limitations),
        )
    return None


def build_dns_context_sentence(dns_item: NormalizedEvidenceItem) -> DraftSentence | None:
    """Explain notable live DNS outcomes (NXDOMAIN or blocked private IP) accurately."""
    code = dns_item.reason_code
    if code == "DNS_NXDOMAIN":
        text = (
            "Live DNS checks found no active domain records for this address at the time of "
            "scanning, which means the site is currently unreachable or unregistered."
        )
        return DraftSentence(
            text=text,
            evidence_ids=(dns_item.evidence_id,),
            reason_codes=(dns_item.reason_code,),
            supports_role="context",
            limitations=tuple(dns_item.limitations),
        )
    if code == "DNS_RESTRICTED_IP_BLOCKED":
        text = (
            "Live DNS lookup pointed to a private or restricted network address, so WebKnit "
            "blocked live website fetching to protect internal networks."
        )
        return DraftSentence(
            text=text,
            evidence_ids=(dns_item.evidence_id,),
            reason_codes=(dns_item.reason_code,),
            supports_role="limitation",
            limitations=tuple(dns_item.limitations),
        )
    return None


def build_ti_status_context_sentence(ti_item: NormalizedEvidenceItem) -> DraftSentence | None:
    """Explain threat-intelligence privacy skips, consent gates, stale listings, or no-match honestly."""
    code = ti_item.reason_code
    provider = str(ti_item.details.get("provider_name") or "an external security feed")
    if code == "THREAT_INTEL_STALE_MATCH":
        text = (
            f"{provider} had an older or unverified record for this address, which WebKnit did "
            "not treat as current confirmation of an active threat."
        )
        return DraftSentence(
            text=text,
            evidence_ids=(ti_item.evidence_id,),
            reason_codes=(ti_item.reason_code,),
            supports_role="context",
            limitations=tuple(ti_item.limitations),
        )
    if code == "THREAT_INTEL_CONSENT_REQUIRED":
        text = (
            "External threat-intelligence lookups were not run because sharing the URL with "
            "third-party security providers was not enabled."
        )
        return DraftSentence(
            text=text,
            evidence_ids=(ti_item.evidence_id,),
            reason_codes=(ti_item.reason_code,),
            supports_role="limitation",
            limitations=tuple(ti_item.limitations),
        )
    if code == "THREAT_INTEL_PRIVACY_SKIPPED_SENSITIVE_URL":
        text = (
            "External threat-intelligence lookups were skipped automatically because the web "
            "address appears to contain sensitive parameters such as tokens or personal details."
        )
        return DraftSentence(
            text=text,
            evidence_ids=(ti_item.evidence_id,),
            reason_codes=(ti_item.reason_code,),
            supports_role="limitation",
            limitations=tuple(ti_item.limitations),
        )
    if code == "THREAT_INTEL_NO_MATCH":
        text = (
            f"Queried external security data from {provider} had no active listing for this "
            "address, though absence from a security list never proves a website is safe."
        )
        return DraftSentence(
            text=text,
            evidence_ids=(ti_item.evidence_id,),
            reason_codes=(ti_item.reason_code,),
            supports_role="context",
            limitations=tuple(ti_item.limitations),
        )
    return None
