"""Canonical catalog of all WebKnit reason codes across Blocks 3, 5, 6, 7, and future Block 8.

Every normalized evidence item maps to a documented entry here so decision
rules, explanation templates, and Researcher View traces share a single source
of truth with explicit limitations and zero silent unknown-code hallucinations.
"""

from __future__ import annotations

from dataclasses import dataclass

from backend.app.services.explanation_engine.evidence_models import (
    EvidenceDirection,
    EvidenceSourceType,
    EvidenceStrength,
)


@dataclass(frozen=True)
class ReasonCodeDefinition:
    """Documented metadata and guardrails for one canonical WebKnit reason code."""

    code: str
    source: EvidenceSourceType
    category: str
    default_direction: EvidenceDirection
    default_strength: EvidenceStrength | None
    plain_summary: str
    limitations: tuple[str, ...]
    future_block8: bool = False


REASON_CODE_CATALOG: dict[str, ReasonCodeDefinition] = {
    # =========================================================================
    # Statistical Machine Learning (Block 3 Provisional Random Forest)
    # =========================================================================
    "ML_PHISHING_PATTERN_FLAG": ReasonCodeDefinition(
        code="ML_PHISHING_PATTERN_FLAG",
        source=EvidenceSourceType.ML_CLASSIFIER,
        category="ml_classification",
        default_direction=EvidenceDirection.CONCERNING,
        default_strength=EvidenceStrength.MODERATE,
        plain_summary=(
            "WebKnit's URL-pattern model flagged structural patterns resembling phishing "
            "addresses seen in its training data."
        ),
        limitations=(
            "The model score is an uncalibrated benchmark-relative value, not a real-world phishing probability.",
            "On the unseen-domain external URL-Phish V2 benchmark, the provisional URL-only model had a 30.35% false-positive rate.",
            "URL-pattern analysis alone cannot confirm that a website is malicious.",
        ),
    ),
    "ML_LEGITIMATE_PATTERN_RESULT": ReasonCodeDefinition(
        code="ML_LEGITIMATE_PATTERN_RESULT",
        source=EvidenceSourceType.ML_CLASSIFIER,
        category="ml_classification",
        default_direction=EvidenceDirection.REASSURING,
        default_strength=EvidenceStrength.LOW,
        plain_summary=(
            "WebKnit's URL-pattern model did not classify this address as phishing at its "
            "operating threshold."
        ),
        limitations=(
            "A non-phishing URL-pattern result does not guarantee that the webpage or destination is safe.",
            "Short, clean-looking phishing links or pages hosted on trusted cloud platforms can still bypass URL-only inspection.",
        ),
    ),
    "ML_MODEL_UNAVAILABLE": ReasonCodeDefinition(
        code="ML_MODEL_UNAVAILABLE",
        source=EvidenceSourceType.ML_CLASSIFIER,
        category="component_availability",
        default_direction=EvidenceDirection.UNKNOWN,
        default_strength=None,
        plain_summary="WebKnit's URL-pattern detection model was unavailable during this check.",
        limitations=(
            "An unavailable model does not imply the address is safe or suspicious.",
        ),
    ),
    "ML_MODEL_INTEGRITY_FAILED": ReasonCodeDefinition(
        code="ML_MODEL_INTEGRITY_FAILED",
        source=EvidenceSourceType.ML_CLASSIFIER,
        category="component_availability",
        default_direction=EvidenceDirection.UNKNOWN,
        default_strength=None,
        plain_summary=(
            "WebKnit's URL-pattern detection model failed integrity verification and was not used."
        ),
        limitations=(
            "No fallback model was substituted and no model prediction was generated.",
        ),
    ),
    "ML_INFERENCE_ERROR": ReasonCodeDefinition(
        code="ML_INFERENCE_ERROR",
        source=EvidenceSourceType.ML_CLASSIFIER,
        category="component_error",
        default_direction=EvidenceDirection.UNKNOWN,
        default_strength=None,
        plain_summary="WebKnit's URL-pattern model encountered an error while evaluating this address.",
        limitations=(
            "A failed model evaluation provides no positive or negative security evidence.",
        ),
    ),
    "ML_PREDICTION_INCONSISTENT": ReasonCodeDefinition(
        code="ML_PREDICTION_INCONSISTENT",
        source=EvidenceSourceType.ML_CLASSIFIER,
        category="data_integrity_error",
        default_direction=EvidenceDirection.UNKNOWN,
        default_strength=None,
        plain_summary=(
            "WebKnit discarded the URL-pattern model result because its predicted class did not "
            "match its score and operating threshold."
        ),
        limitations=(
            "Inconsistent model metadata cannot be used to support a reassuring or suspicious decision.",
        ),
    ),
    "ML_SCORE_MISSING": ReasonCodeDefinition(
        code="ML_SCORE_MISSING",
        source=EvidenceSourceType.ML_CLASSIFIER,
        category="data_integrity_error",
        default_direction=EvidenceDirection.UNKNOWN,
        default_strength=None,
        plain_summary=(
            "WebKnit discarded the URL-pattern model result because the model score or threshold "
            "was missing."
        ),
        limitations=(
            "Incomplete model outputs are treated as an error rather than a neutral prediction.",
        ),
    ),
    # =========================================================================
    # Domain Intelligence — Verified Official Domains (Block 5)
    # =========================================================================
    "OFFICIAL_DOMAIN_EXACT_MATCH": ReasonCodeDefinition(
        code="OFFICIAL_DOMAIN_EXACT_MATCH",
        source=EvidenceSourceType.DOMAIN_INTELLIGENCE,
        category="official_domain_match",
        default_direction=EvidenceDirection.REASSURING,
        default_strength=EvidenceStrength.MODERATE,
        plain_summary="The main domain exactly matches a verified official organisation website.",
        limitations=(
            "Matching a verified official domain confirms domain ownership only and does not guarantee that every page or user-submitted content is safe.",
        ),
    ),
    "OFFICIAL_DOMAIN_SUBDOMAIN_MATCH": ReasonCodeDefinition(
        code="OFFICIAL_DOMAIN_SUBDOMAIN_MATCH",
        source=EvidenceSourceType.DOMAIN_INTELLIGENCE,
        category="official_domain_match",
        default_direction=EvidenceDirection.REASSURING,
        default_strength=EvidenceStrength.MODERATE,
        plain_summary="The hostname matches a verified official subdomain of a known organisation.",
        limitations=(
            "Matching a verified official domain confirms domain ownership only and does not guarantee that every page or sign-in flow is safe.",
        ),
    ),
    "NO_VERIFIED_OFFICIAL_DOMAIN_MATCH": ReasonCodeDefinition(
        code="NO_VERIFIED_OFFICIAL_DOMAIN_MATCH",
        source=EvidenceSourceType.DOMAIN_INTELLIGENCE,
        category="unknown_domain",
        default_direction=EvidenceDirection.NEUTRAL,
        default_strength=None,
        plain_summary="The domain does not match an entry in WebKnit's verified brand registry.",
        limitations=(
            "WebKnit's curated registry covers a selected set of verified organisations; an unlisted domain is not automatically suspicious.",
        ),
    ),
    # =========================================================================
    # Domain Intelligence — Brand Impersonation & Lookalikes (Block 5)
    # =========================================================================
    "DECEPTIVE_USERINFO_BRAND_SPOOF": ReasonCodeDefinition(
        code="DECEPTIVE_USERINFO_BRAND_SPOOF",
        source=EvidenceSourceType.DOMAIN_INTELLIGENCE,
        category="possible_brand_impersonation",
        default_direction=EvidenceDirection.CONCERNING,
        default_strength=EvidenceStrength.STRONG,
        plain_summary=(
            "The address places a verified brand name before an '@' symbol while routing to a "
            "different destination website."
        ),
        limitations=(
            "Heuristic impersonation evidence is concerning but does not independently prove malicious intent.",
        ),
    ),
    "OFFICIAL_DOMAIN_EMBEDDED_IN_HOSTNAME": ReasonCodeDefinition(
        code="OFFICIAL_DOMAIN_EMBEDDED_IN_HOSTNAME",
        source=EvidenceSourceType.DOMAIN_INTELLIGENCE,
        category="possible_brand_impersonation",
        default_direction=EvidenceDirection.CONCERNING,
        default_strength=EvidenceStrength.STRONG,
        plain_summary=(
            "An unverified hostname embeds an official brand domain ahead of a different "
            "destination domain."
        ),
        limitations=(
            "Heuristic impersonation evidence is concerning but does not independently prove malicious intent.",
        ),
    ),
    "IDN_HOMOGLYPH_CONFUSABLE": ReasonCodeDefinition(
        code="IDN_HOMOGLYPH_CONFUSABLE",
        source=EvidenceSourceType.DOMAIN_INTELLIGENCE,
        category="possible_brand_impersonation",
        default_direction=EvidenceDirection.CONCERNING,
        default_strength=EvidenceStrength.STRONG,
        plain_summary=(
            "The address uses lookalike characters from another alphabet that visually mimic "
            "a verified organisation's domain."
        ),
        limitations=(
            "Confusable character evidence is strong impersonation heuristic evidence but not standalone confirmation of fraud.",
        ),
    ),
    "BRAND_WITH_SECURITY_KEYWORDS": ReasonCodeDefinition(
        code="BRAND_WITH_SECURITY_KEYWORDS",
        source=EvidenceSourceType.DOMAIN_INTELLIGENCE,
        category="possible_brand_impersonation",
        default_direction=EvidenceDirection.CONCERNING,
        default_strength=EvidenceStrength.STRONG,
        plain_summary=(
            "An unverified hostname combines a verified brand name with account or security wording."
        ),
        limitations=(
            "Heuristic hostname impersonation evidence warrants caution but does not independently prove malicious activity.",
        ),
    ),
    "BRAND_IN_DECEPTIVE_SUBDOMAIN": ReasonCodeDefinition(
        code="BRAND_IN_DECEPTIVE_SUBDOMAIN",
        source=EvidenceSourceType.DOMAIN_INTELLIGENCE,
        category="possible_brand_impersonation",
        default_direction=EvidenceDirection.CONCERNING,
        default_strength=EvidenceStrength.STRONG,
        plain_summary=(
            "A subdomain uses a verified brand name beneath a different, unverified main domain."
        ),
        limitations=(
            "Heuristic hostname impersonation evidence warrants caution but does not independently prove malicious activity.",
        ),
    ),
    "HYPHENATED_BRAND_IMITATION": ReasonCodeDefinition(
        code="HYPHENATED_BRAND_IMITATION",
        source=EvidenceSourceType.DOMAIN_INTELLIGENCE,
        category="possible_brand_impersonation",
        default_direction=EvidenceDirection.CONCERNING,
        default_strength=EvidenceStrength.STRONG,
        plain_summary="An unverified hostname splits a verified brand name with hyphens.",
        limitations=(
            "Heuristic hostname impersonation evidence warrants caution but does not independently prove malicious activity.",
        ),
    ),
    "BRAND_EMBEDDED_IN_REGISTRABLE_DOMAIN": ReasonCodeDefinition(
        code="BRAND_EMBEDDED_IN_REGISTRABLE_DOMAIN",
        source=EvidenceSourceType.DOMAIN_INTELLIGENCE,
        category="possible_brand_impersonation",
        default_direction=EvidenceDirection.CONCERNING,
        default_strength=EvidenceStrength.STRONG,
        plain_summary=(
            "An unverified domain joins a verified brand name directly with an account or "
            "security word."
        ),
        limitations=(
            "Heuristic hostname impersonation evidence warrants caution but does not independently prove malicious activity.",
        ),
    ),
    "BRAND_EMBEDDED_IN_HOSTNAME": ReasonCodeDefinition(
        code="BRAND_EMBEDDED_IN_HOSTNAME",
        source=EvidenceSourceType.DOMAIN_INTELLIGENCE,
        category="possible_brand_impersonation",
        default_direction=EvidenceDirection.CONCERNING,
        default_strength=EvidenceStrength.MODERATE,
        plain_summary=(
            "An unverified hostname includes a verified brand name alongside additional words."
        ),
        limitations=(
            "Heuristic hostname impersonation evidence warrants caution and may occasionally overlap with fan or third-party sites.",
        ),
    ),
    "LOOKALIKE_CHAR_SUBSTITUTION": ReasonCodeDefinition(
        code="LOOKALIKE_CHAR_SUBSTITUTION",
        source=EvidenceSourceType.DOMAIN_INTELLIGENCE,
        category="possible_brand_lookalike",
        default_direction=EvidenceDirection.CONCERNING,
        default_strength=EvidenceStrength.MODERATE,
        plain_summary=(
            "The hostname substitutes visually similar characters or digits to resemble a "
            "verified brand name."
        ),
        limitations=(
            "Spelling similarity is heuristic lookalike evidence rather than confirmed fraud.",
        ),
    ),
    "LOOKALIKE_MISSING_CHAR": ReasonCodeDefinition(
        code="LOOKALIKE_MISSING_CHAR",
        source=EvidenceSourceType.DOMAIN_INTELLIGENCE,
        category="possible_brand_lookalike",
        default_direction=EvidenceDirection.CONCERNING,
        default_strength=EvidenceStrength.MODERATE,
        plain_summary="The hostname omits a character from a verified brand name.",
        limitations=("Spelling similarity is heuristic lookalike evidence rather than confirmed fraud.",),
    ),
    "LOOKALIKE_REPEATED_CHAR": ReasonCodeDefinition(
        code="LOOKALIKE_REPEATED_CHAR",
        source=EvidenceSourceType.DOMAIN_INTELLIGENCE,
        category="possible_brand_lookalike",
        default_direction=EvidenceDirection.CONCERNING,
        default_strength=EvidenceStrength.MODERATE,
        plain_summary="The hostname repeats a character in a verified brand name.",
        limitations=("Spelling similarity is heuristic lookalike evidence rather than confirmed fraud.",),
    ),
    "LOOKALIKE_TRANSPOSITION": ReasonCodeDefinition(
        code="LOOKALIKE_TRANSPOSITION",
        source=EvidenceSourceType.DOMAIN_INTELLIGENCE,
        category="possible_brand_lookalike",
        default_direction=EvidenceDirection.CONCERNING,
        default_strength=EvidenceStrength.MODERATE,
        plain_summary="The hostname swaps adjacent letters in a verified brand name.",
        limitations=("Spelling similarity is heuristic lookalike evidence rather than confirmed fraud.",),
    ),
    "LOOKALIKE_EDIT_DISTANCE": ReasonCodeDefinition(
        code="LOOKALIKE_EDIT_DISTANCE",
        source=EvidenceSourceType.DOMAIN_INTELLIGENCE,
        category="possible_brand_lookalike",
        default_direction=EvidenceDirection.CONCERNING,
        default_strength=EvidenceStrength.MODERATE,
        plain_summary="The hostname closely resembles a verified brand name with slight spelling changes.",
        limitations=("Spelling similarity is heuristic lookalike evidence rather than confirmed fraud.",),
    ),
    "IDN_MIXED_SCRIPT_LABEL": ReasonCodeDefinition(
        code="IDN_MIXED_SCRIPT_LABEL",
        source=EvidenceSourceType.DOMAIN_INTELLIGENCE,
        category="idn_mixed_scripts",
        default_direction=EvidenceDirection.CONCERNING,
        default_strength=EvidenceStrength.LOW,
        plain_summary="A domain label mixes characters from incompatible writing systems.",
        limitations=(
            "Mixed writing systems inside one label warrant caution, though non-ASCII domains alone are not inherently malicious.",
        ),
    ),
    # =========================================================================
    # Domain Intelligence — Neutral Context & Component States (Block 5)
    # =========================================================================
    "BRAND_MENTION_IN_PATH": ReasonCodeDefinition(
        code="BRAND_MENTION_IN_PATH",
        source=EvidenceSourceType.DOMAIN_INTELLIGENCE,
        category="brand_mention_only",
        default_direction=EvidenceDirection.NEUTRAL,
        default_strength=None,
        plain_summary="A brand name appears only in the page path, not in the main domain.",
        limitations=(
            "Brand names in a page path are common in articles, reviews, and guides and do not independently indicate impersonation.",
        ),
    ),
    "BRAND_MENTION_IN_QUERY": ReasonCodeDefinition(
        code="BRAND_MENTION_IN_QUERY",
        source=EvidenceSourceType.DOMAIN_INTELLIGENCE,
        category="brand_mention_only",
        default_direction=EvidenceDirection.NEUTRAL,
        default_strength=None,
        plain_summary="A brand name appears only in the query parameters, not in the main domain.",
        limitations=(
            "Brand names in search or tracking parameters do not independently indicate impersonation.",
        ),
    ),
    "BRAND_MENTION_IN_HOSTNAME": ReasonCodeDefinition(
        code="BRAND_MENTION_IN_HOSTNAME",
        source=EvidenceSourceType.DOMAIN_INTELLIGENCE,
        category="brand_mention_context",
        default_direction=EvidenceDirection.NEUTRAL,
        default_strength=None,
        plain_summary="A brand term appears inside an unverified hostname.",
        limitations=("Presence of a word in a hostname is contextual unless paired with impersonation evidence.",),
    ),
    "SHARED_HOSTING_USER_TENANT": ReasonCodeDefinition(
        code="SHARED_HOSTING_USER_TENANT",
        source=EvidenceSourceType.DOMAIN_INTELLIGENCE,
        category="shared_hosting_context",
        default_direction=EvidenceDirection.NEUTRAL,
        default_strength=None,
        plain_summary="The address is hosted as an individual user site on a shared hosting platform.",
        limitations=(
            "Shared hosting platforms serve both legitimate creators and abusive tenants; hosting context alone does not prove safety or malicious intent.",
        ),
    ),
    "OFFICIAL_SHARED_HOSTING_PROVIDER_ROOT": ReasonCodeDefinition(
        code="OFFICIAL_SHARED_HOSTING_PROVIDER_ROOT",
        source=EvidenceSourceType.DOMAIN_INTELLIGENCE,
        category="shared_hosting_context",
        default_direction=EvidenceDirection.NEUTRAL,
        default_strength=None,
        plain_summary="The hostname is the official root website of a hosting platform.",
        limitations=(
            "Provider root websites may still host user-generated pages or repositories.",
        ),
    ),
    "IP_ADDRESS_LITERAL_HOST": ReasonCodeDefinition(
        code="IP_ADDRESS_LITERAL_HOST",
        source=EvidenceSourceType.DOMAIN_INTELLIGENCE,
        category="ip_literal_host",
        default_direction=EvidenceDirection.CONCERNING,
        default_strength=EvidenceStrength.LOW,
        plain_summary="The address connects directly to a numeric IP address rather than a registered domain name.",
        limitations=(
            "Direct IP addresses are uncommon for public consumer websites, though internal or developer tools sometimes use them.",
        ),
    ),
    "DOMAIN_SERVICE_UNAVAILABLE": ReasonCodeDefinition(
        code="DOMAIN_SERVICE_UNAVAILABLE",
        source=EvidenceSourceType.DOMAIN_INTELLIGENCE,
        category="component_availability",
        default_direction=EvidenceDirection.UNKNOWN,
        default_strength=None,
        plain_summary="WebKnit's domain and brand verification service was unavailable during this check.",
        limitations=("Missing domain checks cannot confirm domain identity or rule out impersonation.",),
    ),
    "DOMAIN_ANALYSIS_FAILED": ReasonCodeDefinition(
        code="DOMAIN_ANALYSIS_FAILED",
        source=EvidenceSourceType.DOMAIN_INTELLIGENCE,
        category="component_error",
        default_direction=EvidenceDirection.UNKNOWN,
        default_strength=None,
        plain_summary="WebKnit's domain analysis encountered an unexpected error.",
        limitations=("A failed domain check provides no reassuring or concerning evidence.",),
    ),
    "DOMAIN_INVALID_INPUT": ReasonCodeDefinition(
        code="DOMAIN_INVALID_INPUT",
        source=EvidenceSourceType.DOMAIN_INTELLIGENCE,
        category="invalid_input",
        default_direction=EvidenceDirection.UNKNOWN,
        default_strength=None,
        plain_summary="The submitted web address could not be parsed into a valid hostname.",
        limitations=("Malformed addresses cannot be evaluated reliably.",),
    ),
    # =========================================================================
    # Directly Observable Factual URL Context (Never Fake Model Attribution)
    # =========================================================================
    "URL_OBSERVED_AUTH_WORDING": ReasonCodeDefinition(
        code="URL_OBSERVED_AUTH_WORDING",
        source=EvidenceSourceType.URL_STRUCTURE,
        category="url_lexical_observation",
        default_direction=EvidenceDirection.NEUTRAL,
        default_strength=None,
        plain_summary="The submitted web address directly contains sign-in or account-related wording.",
        limitations=(
            "Sign-in and account words appear on both legitimate websites and scam pages.",
            "This reflects directly visible URL text and is not a per-feature attribution of the machine-learning model.",
        ),
    ),
    "INVALID_OR_UNSUPPORTED_URL": ReasonCodeDefinition(
        code="INVALID_OR_UNSUPPORTED_URL",
        source=EvidenceSourceType.URL_STRUCTURE,
        category="invalid_input",
        default_direction=EvidenceDirection.UNKNOWN,
        default_strength=None,
        plain_summary="The submitted text is not a valid or supported HTTP/HTTPS web address.",
        limitations=("WebKnit only evaluates syntactically valid HTTP or HTTPS web addresses.",),
    ),
    # =========================================================================
    # Block 8 Live Security Intelligence Reason Codes (Opt-In Only)
    # =========================================================================
    "DNS_RECORDS_RESOLVED": ReasonCodeDefinition(
        code="DNS_RECORDS_RESOLVED",
        source=EvidenceSourceType.DNS,
        category="dns_resolution",
        default_direction=EvidenceDirection.NEUTRAL,
        default_strength=None,
        plain_summary="Live DNS resolution returned public address records for this hostname.",
        limitations=("DNS resolution confirms technical reachability only and never proves safety.",),
    ),
    "DNS_NXDOMAIN": ReasonCodeDefinition(
        code="DNS_NXDOMAIN",
        source=EvidenceSourceType.DNS,
        category="dns_resolution",
        default_direction=EvidenceDirection.NEUTRAL,
        default_strength=None,
        plain_summary="DNS reported that this domain name does not currently exist (NXDOMAIN).",
        limitations=("NXDOMAIN does not independently prove maliciousness.",),
    ),
    "DNS_NO_RECORDS": ReasonCodeDefinition(
        code="DNS_NO_RECORDS",
        source=EvidenceSourceType.DNS,
        category="dns_resolution",
        default_direction=EvidenceDirection.UNKNOWN,
        default_strength=None,
        plain_summary="Live DNS lookup returned no active A or AAAA records.",
        limitations=("Missing DNS records do not independently prove phishing.",),
    ),
    "DNS_TIMEOUT": ReasonCodeDefinition(
        code="DNS_TIMEOUT",
        source=EvidenceSourceType.DNS,
        category="dns_resolution",
        default_direction=EvidenceDirection.UNKNOWN,
        default_strength=None,
        plain_summary="Live DNS resolution timed out before records could be retrieved.",
        limitations=("A DNS timeout is distinct from NXDOMAIN or a clean resolution.",),
    ),
    "DNS_RESTRICTED_IP_BLOCKED": ReasonCodeDefinition(
        code="DNS_RESTRICTED_IP_BLOCKED",
        source=EvidenceSourceType.DNS,
        category="ssrf_protection",
        default_direction=EvidenceDirection.NEUTRAL,
        default_strength=None,
        plain_summary="DNS resolved to a private or restricted IP address, so active fetching was blocked.",
        limitations=("Blocking private IPs prevents SSRF and is not a confirmed phishing verdict.",),
    ),
    "DNS_ERROR": ReasonCodeDefinition(
        code="DNS_ERROR",
        source=EvidenceSourceType.DNS,
        category="dns_resolution",
        default_direction=EvidenceDirection.UNKNOWN,
        default_strength=None,
        plain_summary="Live DNS resolution encountered a technical error.",
        limitations=("DNS errors provide neither reassuring nor concerning evidence.",),
    ),
    "RDAP_RECENTLY_REGISTERED": ReasonCodeDefinition(
        code="RDAP_RECENTLY_REGISTERED",
        source=EvidenceSourceType.RDAP,
        category="domain_registration",
        default_direction=EvidenceDirection.CONCERNING,
        default_strength=EvidenceStrength.LOW,
        plain_summary="RDAP records show this domain was registered recently (< 30 days).",
        limitations=("Newly registered domains are not automatically malicious and never justify a suspicious verdict alone.",),
    ),
    "RDAP_ESTABLISHED_DOMAIN": ReasonCodeDefinition(
        code="RDAP_ESTABLISHED_DOMAIN",
        source=EvidenceSourceType.RDAP,
        category="domain_registration",
        default_direction=EvidenceDirection.NEUTRAL,
        default_strength=None,
        plain_summary="RDAP registration records were retrieved for this domain.",
        limitations=("Domain age alone does not prove safety or maliciousness.",),
    ),
    "RDAP_LONG_ESTABLISHED_DOMAIN": ReasonCodeDefinition(
        code="RDAP_LONG_ESTABLISHED_DOMAIN",
        source=EvidenceSourceType.RDAP,
        category="domain_registration",
        default_direction=EvidenceDirection.NEUTRAL,
        default_strength=None,
        plain_summary="RDAP records show this domain has been registered for more than two years.",
        limitations=("Older domains can still be compromised or host malicious pages.",),
    ),
    "RDAP_UNKNOWN_AGE": ReasonCodeDefinition(
        code="RDAP_UNKNOWN_AGE",
        source=EvidenceSourceType.RDAP,
        category="domain_registration",
        default_direction=EvidenceDirection.NEUTRAL,
        default_strength=None,
        plain_summary="RDAP responded without disclosing a domain creation date.",
        limitations=("Redacted or missing registration dates are normal and not suspicious.",),
    ),
    "RDAP_NOT_FOUND": ReasonCodeDefinition(
        code="RDAP_NOT_FOUND",
        source=EvidenceSourceType.RDAP,
        category="domain_registration",
        default_direction=EvidenceDirection.NEUTRAL,
        default_strength=None,
        plain_summary="No registration record was found in the authoritative RDAP service.",
        limitations=("RDAP absence does not independently prove maliciousness.",),
    ),
    "RDAP_UNSUPPORTED_TLD": ReasonCodeDefinition(
        code="RDAP_UNSUPPORTED_TLD",
        source=EvidenceSourceType.RDAP,
        category="domain_registration",
        default_direction=EvidenceDirection.UNKNOWN,
        default_strength=None,
        plain_summary="No authoritative HTTPS RDAP endpoint was available for this top-level domain.",
        limitations=("Unsupported TLDs provide no registration evidence.",),
    ),
    "RDAP_UNAVAILABLE": ReasonCodeDefinition(
        code="RDAP_UNAVAILABLE",
        source=EvidenceSourceType.RDAP,
        category="domain_registration",
        default_direction=EvidenceDirection.UNKNOWN,
        default_strength=None,
        plain_summary="Domain registration data could not be retrieved from RDAP.",
        limitations=("Unavailable RDAP results are never treated as clean registration records.",),
    ),
    "TLS_CERTIFICATE_VALID": ReasonCodeDefinition(
        code="TLS_CERTIFICATE_VALID",
        source=EvidenceSourceType.TLS,
        category="tls_certificate",
        default_direction=EvidenceDirection.REASSURING,
        default_strength=EvidenceStrength.LOW,
        plain_summary="The server presented a valid TLS certificate matching the hostname.",
        limitations=("A valid HTTPS certificate encrypts traffic but NEVER proves a website is legitimate or safe.",),
    ),
    "TLS_CERTIFICATE_EXPIRED": ReasonCodeDefinition(
        code="TLS_CERTIFICATE_EXPIRED",
        source=EvidenceSourceType.TLS,
        category="tls_certificate",
        default_direction=EvidenceDirection.CONCERNING,
        default_strength=EvidenceStrength.MODERATE,
        plain_summary="The website's TLS security certificate has expired.",
        limitations=("An expired certificate is a technical security concern, not proof of phishing.",),
    ),
    "TLS_HOSTNAME_MISMATCH": ReasonCodeDefinition(
        code="TLS_HOSTNAME_MISMATCH",
        source=EvidenceSourceType.TLS,
        category="tls_certificate",
        default_direction=EvidenceDirection.CONCERNING,
        default_strength=EvidenceStrength.MODERATE,
        plain_summary="The website's TLS certificate does not match the requested domain name.",
        limitations=("A certificate hostname mismatch is a concerning security condition, not standalone phishing proof.",),
    ),
    "TLS_UNTRUSTED_CHAIN": ReasonCodeDefinition(
        code="TLS_UNTRUSTED_CHAIN",
        source=EvidenceSourceType.TLS,
        category="tls_certificate",
        default_direction=EvidenceDirection.CONCERNING,
        default_strength=EvidenceStrength.MODERATE,
        plain_summary="The website's TLS certificate chain could not be verified against trusted authorities.",
        limitations=("An untrusted certificate chain is concerning but does not independently prove phishing.",),
    ),
    "TLS_SELF_SIGNED": ReasonCodeDefinition(
        code="TLS_SELF_SIGNED",
        source=EvidenceSourceType.TLS,
        category="tls_certificate",
        default_direction=EvidenceDirection.CONCERNING,
        default_strength=EvidenceStrength.MODERATE,
        plain_summary="The website uses a self-signed TLS certificate not trusted by standard browsers.",
        limitations=("Self-signed certificates warrant caution but do not independently prove phishing.",),
    ),
    "TLS_HANDSHAKE_FAILED": ReasonCodeDefinition(
        code="TLS_HANDSHAKE_FAILED",
        source=EvidenceSourceType.TLS,
        category="tls_certificate",
        default_direction=EvidenceDirection.UNKNOWN,
        default_strength=None,
        plain_summary="The TLS security handshake failed or timed out.",
        limitations=("Handshake failures may reflect server outages or misconfigurations.",),
    ),
    "TLS_NOT_APPLICABLE": ReasonCodeDefinition(
        code="TLS_NOT_APPLICABLE",
        source=EvidenceSourceType.TLS,
        category="tls_certificate",
        default_direction=EvidenceDirection.NEUTRAL,
        default_strength=None,
        plain_summary="TLS certificate verification did not apply because the address uses plain HTTP.",
        limitations=("Plain HTTP connections are not encrypted.",),
    ),
    "TLS_UNAVAILABLE": ReasonCodeDefinition(
        code="TLS_UNAVAILABLE",
        source=EvidenceSourceType.TLS,
        category="tls_certificate",
        default_direction=EvidenceDirection.UNKNOWN,
        default_strength=None,
        plain_summary="TLS certificate inspection could not be performed.",
        limitations=("Unavailable TLS checks are never treated as valid HTTPS.",),
    ),
    "REDIRECT_CHAIN_CLEAN": ReasonCodeDefinition(
        code="REDIRECT_CHAIN_CLEAN",
        source=EvidenceSourceType.REDIRECT_ANALYSIS,
        category="redirect_context",
        default_direction=EvidenceDirection.NEUTRAL,
        default_strength=None,
        plain_summary="Redirect inspection completed cleanly without suspicious redirect patterns.",
        limitations=("Clean redirects do not prove page safety.",),
    ),
    "REDIRECT_CROSS_DOMAIN": ReasonCodeDefinition(
        code="REDIRECT_CROSS_DOMAIN",
        source=EvidenceSourceType.REDIRECT_ANALYSIS,
        category="redirect_context",
        default_direction=EvidenceDirection.NEUTRAL,
        default_strength=None,
        plain_summary="This address redirected to a different domain name.",
        limitations=("Cross-domain redirects are common on legitimate services and are contextual evidence only.",),
    ),
    "REDIRECT_HTTPS_DOWNGRADE": ReasonCodeDefinition(
        code="REDIRECT_HTTPS_DOWNGRADE",
        source=EvidenceSourceType.REDIRECT_ANALYSIS,
        category="redirect_security",
        default_direction=EvidenceDirection.CONCERNING,
        default_strength=EvidenceStrength.MODERATE,
        plain_summary="This address redirected from encrypted HTTPS down to unencrypted HTTP.",
        limitations=("Protocol downgrades weaken transport security and warrant caution.",),
    ),
    "REDIRECT_LOOP_DETECTED": ReasonCodeDefinition(
        code="REDIRECT_LOOP_DETECTED",
        source=EvidenceSourceType.REDIRECT_ANALYSIS,
        category="redirect_security",
        default_direction=EvidenceDirection.CONCERNING,
        default_strength=EvidenceStrength.LOW,
        plain_summary="This address entered a redirect loop.",
        limitations=("Redirect loops are a technical warning and may be caused by server misconfiguration.",),
    ),
    "REDIRECT_LIMIT_EXCEEDED": ReasonCodeDefinition(
        code="REDIRECT_LIMIT_EXCEEDED",
        source=EvidenceSourceType.REDIRECT_ANALYSIS,
        category="redirect_security",
        default_direction=EvidenceDirection.CONCERNING,
        default_strength=EvidenceStrength.LOW,
        plain_summary="This address exceeded WebKnit's maximum allowed redirect hops.",
        limitations=("Excessive redirect chains are capped for safety.",),
    ),
    "REDIRECT_BLOCKED_RESTRICTED_TARGET": ReasonCodeDefinition(
        code="REDIRECT_BLOCKED_RESTRICTED_TARGET",
        source=EvidenceSourceType.REDIRECT_ANALYSIS,
        category="redirect_security",
        default_direction=EvidenceDirection.CONCERNING,
        default_strength=EvidenceStrength.MODERATE,
        plain_summary="A redirect pointed toward a restricted internal, local, or unsupported destination and was blocked.",
        limitations=("WebKnit stopped immediately without contacting the restricted target.",),
    ),
    "REDIRECT_ERROR": ReasonCodeDefinition(
        code="REDIRECT_ERROR",
        source=EvidenceSourceType.REDIRECT_ANALYSIS,
        category="redirect_security",
        default_direction=EvidenceDirection.UNKNOWN,
        default_strength=None,
        plain_summary="Redirect-chain analysis could not be completed.",
        limitations=("Connection errors provide no positive or negative verdict evidence.",),
    ),
    "HTML_STATIC_INSPECTED": ReasonCodeDefinition(
        code="HTML_STATIC_INSPECTED",
        source=EvidenceSourceType.LIVE_PAGE_INSPECTION,
        category="html_static_analysis",
        default_direction=EvidenceDirection.NEUTRAL,
        default_strength=None,
        plain_summary="Bounded static HTML inspection completed without finding cross-domain credential forms.",
        limitations=("Static HTML inspection does not execute JavaScript or inspect external sub-resources.",),
    ),
    "HTML_LOGIN_FORM_PRESENT": ReasonCodeDefinition(
        code="HTML_LOGIN_FORM_PRESENT",
        source=EvidenceSourceType.LIVE_PAGE_INSPECTION,
        category="html_form_analysis",
        default_direction=EvidenceDirection.NEUTRAL,
        default_strength=None,
        plain_summary="Static page inspection detected a sign-in or password input field.",
        limitations=("Login forms are standard on legitimate websites and never independently increase risk.",),
    ),
    "HTML_EXTERNAL_FORM_ACTION": ReasonCodeDefinition(
        code="HTML_EXTERNAL_FORM_ACTION",
        source=EvidenceSourceType.LIVE_PAGE_INSPECTION,
        category="html_form_analysis",
        default_direction=EvidenceDirection.NEUTRAL,
        default_strength=None,
        plain_summary="Static page inspection observed a form posting to a different domain.",
        limitations=("Cross-domain form actions are contextual evidence and not standalone phishing proof.",),
    ),
    "HTML_SUSPICIOUS_EXTERNAL_CREDENTIAL_FORM": ReasonCodeDefinition(
        code="HTML_SUSPICIOUS_EXTERNAL_CREDENTIAL_FORM",
        source=EvidenceSourceType.LIVE_PAGE_INSPECTION,
        category="html_form_analysis",
        default_direction=EvidenceDirection.CONCERNING,
        default_strength=EvidenceStrength.MODERATE,
        plain_summary="Static page inspection found a password form configured to submit to a different external domain.",
        limitations=("Some legitimate SSO flows submit across partner domains; interpret alongside domain identity.",),
    ),
    "HTML_NON_HTML_CONTENT": ReasonCodeDefinition(
        code="HTML_NON_HTML_CONTENT",
        source=EvidenceSourceType.LIVE_PAGE_INSPECTION,
        category="html_static_analysis",
        default_direction=EvidenceDirection.NEUTRAL,
        default_strength=None,
        plain_summary="The destination returned non-HTML content, so static HTML inspection was skipped.",
        limitations=("Only text/html and application/xhtml+xml responses are parsed.",),
    ),
    "HTML_SIZE_LIMIT_EXCEEDED": ReasonCodeDefinition(
        code="HTML_SIZE_LIMIT_EXCEEDED",
        source=EvidenceSourceType.LIVE_PAGE_INSPECTION,
        category="html_static_analysis",
        default_direction=EvidenceDirection.UNKNOWN,
        default_strength=None,
        plain_summary="The page response exceeded WebKnit's bounded size or decompression limit.",
        limitations=("Oversized responses are aborted cleanly to prevent memory exhaustion.",),
    ),
    "HTML_INSPECTION_ERROR": ReasonCodeDefinition(
        code="HTML_INSPECTION_ERROR",
        source=EvidenceSourceType.LIVE_PAGE_INSPECTION,
        category="html_static_analysis",
        default_direction=EvidenceDirection.UNKNOWN,
        default_strength=None,
        plain_summary="Static HTML inspection could not be completed.",
        limitations=("Failed page fetches provide no reassuring or concerning evidence.",),
    ),
    "LIVE_CHECK_BLOCKED_RESTRICTED_DESTINATION": ReasonCodeDefinition(
        code="LIVE_CHECK_BLOCKED_RESTRICTED_DESTINATION",
        source=EvidenceSourceType.LIVE_PAGE_INSPECTION,
        category="ssrf_protection",
        default_direction=EvidenceDirection.UNKNOWN,
        default_strength=None,
        plain_summary="Active fetching was blocked because the destination resolved to a restricted or internal address.",
        limitations=("SSRF protection prevented any connection to private or restricted networks.",),
    ),
    "THREAT_INTEL_AUTHORITATIVE_MATCH": ReasonCodeDefinition(
        code="THREAT_INTEL_AUTHORITATIVE_MATCH",
        source=EvidenceSourceType.THREAT_INTELLIGENCE,
        category="threat_intelligence",
        default_direction=EvidenceDirection.CONCERNING,
        default_strength=EvidenceStrength.STRONG,
        plain_summary="An authoritative, current external threat-intelligence source listed this exact address.",
        limitations=("Subject to upstream feed freshness and occasional false listings.",),
    ),
    "THREAT_INTEL_PHISHING_MATCH": ReasonCodeDefinition(
        code="THREAT_INTEL_PHISHING_MATCH",
        source=EvidenceSourceType.THREAT_INTELLIGENCE,
        category="threat_intelligence",
        default_direction=EvidenceDirection.CONCERNING,
        default_strength=EvidenceStrength.STRONG,
        plain_summary="An external phishing-intelligence provider reported a verified phishing match for this exact address.",
        limitations=("Provider-reported match; subject to upstream freshness and accuracy terms.",),
    ),
    "THREAT_INTEL_MALWARE_MATCH": ReasonCodeDefinition(
        code="THREAT_INTEL_MALWARE_MATCH",
        source=EvidenceSourceType.THREAT_INTELLIGENCE,
        category="threat_intelligence",
        default_direction=EvidenceDirection.CONCERNING,
        default_strength=EvidenceStrength.STRONG,
        plain_summary="An external security provider reported this exact address for active malware distribution.",
        limitations=("Malware distribution is distinct from phishing; subject to upstream listing freshness.",),
    ),
    "THREAT_INTEL_WEBRISK_MATCH": ReasonCodeDefinition(
        code="THREAT_INTEL_WEBRISK_MATCH",
        source=EvidenceSourceType.THREAT_INTELLIGENCE,
        category="threat_intelligence",
        default_direction=EvidenceDirection.CONCERNING,
        default_strength=EvidenceStrength.STRONG,
        plain_summary="Google Cloud Web Risk flagged this exact address as an active security threat.",
        limitations=("Subject to provider expiry time and occasional upstream false listings.",),
    ),
    "THREAT_INTEL_STALE_MATCH": ReasonCodeDefinition(
        code="THREAT_INTEL_STALE_MATCH",
        source=EvidenceSourceType.THREAT_INTELLIGENCE,
        category="threat_intelligence",
        default_direction=EvidenceDirection.CONCERNING,
        default_strength=EvidenceStrength.LOW,
        plain_summary="An external provider returned an expired, offline, or unverified historical listing.",
        limitations=("Stale or unverified listings cannot justify a likely_malicious verdict.",),
    ),
    "THREAT_INTEL_NO_MATCH": ReasonCodeDefinition(
        code="THREAT_INTEL_NO_MATCH",
        source=EvidenceSourceType.THREAT_INTELLIGENCE,
        category="threat_intelligence",
        default_direction=EvidenceDirection.NEUTRAL,
        default_strength=None,
        plain_summary="No known match was found in the contacted threat-intelligence provider's available data.",
        limitations=("No match does NOT mean the website is safe; newly created threats are often unlisted.",),
    ),
    "THREAT_INTEL_CONSENT_REQUIRED": ReasonCodeDefinition(
        code="THREAT_INTEL_CONSENT_REQUIRED",
        source=EvidenceSourceType.THREAT_INTELLIGENCE,
        category="privacy_consent",
        default_direction=EvidenceDirection.UNKNOWN,
        default_strength=None,
        plain_summary="External threat-intelligence lookup was skipped because third-party URL sharing consent was not granted.",
        limitations=("No external threat-intelligence providers were contacted.",),
    ),
    "THREAT_INTEL_PRIVACY_SKIPPED_SENSITIVE_URL": ReasonCodeDefinition(
        code="THREAT_INTEL_PRIVACY_SKIPPED_SENSITIVE_URL",
        source=EvidenceSourceType.THREAT_INTELLIGENCE,
        category="privacy_protection",
        default_direction=EvidenceDirection.UNKNOWN,
        default_strength=None,
        plain_summary="External threat-intelligence lookup was skipped because the URL contains sensitive query parameters.",
        limitations=("Remove tokens, credentials, or personal parameters before requesting third-party checks.",),
    ),
    "THREAT_INTEL_PROVIDER_DISABLED": ReasonCodeDefinition(
        code="THREAT_INTEL_PROVIDER_DISABLED",
        source=EvidenceSourceType.THREAT_INTELLIGENCE,
        category="provider_configuration",
        default_direction=EvidenceDirection.UNKNOWN,
        default_strength=None,
        plain_summary="No external threat-intelligence providers are currently enabled in backend configuration.",
        limitations=("Disabled providers provide no positive or negative verdict evidence.",),
    ),
    "THREAT_INTEL_RATE_LIMITED": ReasonCodeDefinition(
        code="THREAT_INTEL_RATE_LIMITED",
        source=EvidenceSourceType.THREAT_INTELLIGENCE,
        category="threat_intelligence",
        default_direction=EvidenceDirection.UNKNOWN,
        default_strength=None,
        plain_summary="External threat-intelligence lookup was rate-limited by the provider.",
        limitations=("Rate-limited lookups are distinct from no-match results.",),
    ),
    "THREAT_INTEL_UNAVAILABLE": ReasonCodeDefinition(
        code="THREAT_INTEL_UNAVAILABLE",
        source=EvidenceSourceType.THREAT_INTELLIGENCE,
        category="threat_intelligence",
        default_direction=EvidenceDirection.UNKNOWN,
        default_strength=None,
        plain_summary="External threat-intelligence lookup could not be completed.",
        limitations=("Provider errors or timeouts never count as a clean no-match.",),
    ),
    "DNS_RESOLUTION_SUMMARY": ReasonCodeDefinition(
        code="DNS_RESOLUTION_SUMMARY",
        source=EvidenceSourceType.DNS,
        category="dns_check",
        default_direction=EvidenceDirection.NEUTRAL,
        default_strength=None,
        plain_summary="Live DNS lookup summary.",
        limitations=("DNS presence does not prove safety.",),
    ),
    "RDAP_REGISTRATION_SUMMARY": ReasonCodeDefinition(
        code="RDAP_REGISTRATION_SUMMARY",
        source=EvidenceSourceType.RDAP,
        category="rdap_check",
        default_direction=EvidenceDirection.NEUTRAL,
        default_strength=None,
        plain_summary="Domain registration age and RDAP metadata summary.",
        limitations=("Domain age alone never determines a verdict.",),
    ),
    "TLS_CERTIFICATE_SUMMARY": ReasonCodeDefinition(
        code="TLS_CERTIFICATE_SUMMARY",
        source=EvidenceSourceType.TLS,
        category="tls_check",
        default_direction=EvidenceDirection.NEUTRAL,
        default_strength=None,
        plain_summary="Live TLS certificate inspection summary.",
        limitations=("Valid TLS never proves legitimacy.",),
    ),
    "REDIRECT_CHAIN_SUMMARY": ReasonCodeDefinition(
        code="REDIRECT_CHAIN_SUMMARY",
        source=EvidenceSourceType.REDIRECT_ANALYSIS,
        category="redirect_check",
        default_direction=EvidenceDirection.NEUTRAL,
        default_strength=None,
        plain_summary="HTTP redirect-chain inspection summary.",
        limitations=("Cross-domain redirects alone are contextual.",),
    ),
    "LIVE_PAGE_INSPECTION_SUMMARY": ReasonCodeDefinition(
        code="LIVE_PAGE_INSPECTION_SUMMARY",
        source=EvidenceSourceType.LIVE_PAGE_INSPECTION,
        category="live_page_check",
        default_direction=EvidenceDirection.NEUTRAL,
        default_strength=None,
        plain_summary="Bounded static HTML inspection summary.",
        limitations=("Static inspection only; no JavaScript execution.",),
    ),
    "UNKNOWN_REASON_CODE": ReasonCodeDefinition(
        code="UNKNOWN_REASON_CODE",
        source=EvidenceSourceType.URL_STRUCTURE,
        category="unrecognized_evidence",
        default_direction=EvidenceDirection.UNKNOWN,
        default_strength=None,
        plain_summary="An unrecognized evidence code was recorded and excluded from automated risk escalation.",
        limitations=("Unrecognized reason codes never escalate risk or generate speculative explanation text.",),
    ),
}


def is_known_reason_code(code: str) -> bool:
    """Return True when ``code`` is registered in WebKnit's canonical reason catalog."""
    return code.strip().upper() in REASON_CODE_CATALOG


def get_reason_definition(code: str) -> ReasonCodeDefinition:
    """Look up a canonical reason code definition, falling back safely to UNKNOWN_REASON_CODE."""
    return REASON_CODE_CATALOG.get(code.strip().upper(), REASON_CODE_CATALOG["UNKNOWN_REASON_CODE"])
