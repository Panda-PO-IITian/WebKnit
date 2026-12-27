"""URL-component-aware brand mention detector (hostname, path, query, userinfo).

False-positive safeguards:
    * Separates brand mentions strictly by URL component: ``hostname``, ``path``,
      ``query``, and ``userinfo``.
    * Uses strict non-alphanumeric token boundaries rather than raw substring
      searches, preventing false matches inside unrelated words such as
      ``pineapple`` (contains ``apple``) or ``purchase`` (contains ``chase``).
    * Ultra-short aliases (length <= 2, e.g. ``x``, ``vi``) never trigger on bare
      tokens in paths or queries — only explicit verified-domain references
      (e.g., ``x.com``, ``myvi.in``) count as mentions.
    * Brand mentions in ``path`` or ``query`` NEVER independently generate a
      possible brand impersonation or lookalike finding.
"""

from __future__ import annotations

import re
from urllib.parse import unquote

from backend.app.services.domain_intelligence.brand_registry import LoadedBrandRegistry
from backend.app.services.domain_intelligence.domain_parser import ParsedUrlContext
from backend.app.services.domain_intelligence.hostname_normalizer import NormalizedHostname
from backend.app.services.domain_intelligence.schemas import (
    AnalysisStatus,
    BrandMentionEvidence,
    HostingAnalysisResult,
    HostingClassification,
    OfficialDomainResult,
)

_TOKEN_SPLIT_RE = re.compile(r"[^a-z0-9]+")
_DOMAIN_BOUNDARY_RE = re.compile(r"(?<![a-z0-9-])([a-z0-9-]+(?:\.[a-z0-9-]+)+)(?![a-z0-9-])")


def _safe_decode_lower(text: str) -> str:
    if not text:
        return ""
    try:
        return unquote(text).lower()
    except Exception:
        return text.lower()


def _extract_tokens(text: str) -> set[str]:
    if not text:
        return set()
    return {tok for tok in _TOKEN_SPLIT_RE.split(text.lower()) if tok}


def _extract_embedded_domains(text: str) -> set[str]:
    if not text:
        return set()
    return {m.group(1).lower() for m in _DOMAIN_BOUNDARY_RE.finditer(text.lower())}


def _scan_component(
    component_text: str,
    location: str,
    reason_code: str,
    brand_registry: LoadedBrandRegistry,
    *,
    exclude_brand_id: str | None = None,
    triggers_impersonation: bool = False,
) -> list[BrandMentionEvidence]:
    if not component_text:
        return []

    decoded = _safe_decode_lower(component_text)
    tokens = _extract_tokens(decoded)
    embedded_domains = _extract_embedded_domains(decoded)

    mentions: list[BrandMentionEvidence] = []
    seen_brands: set[str] = set()

    # 1. Explicit official domain string mentions (e.g. "paypal.com", "x.com", "myvi.in")
    for official_dom, brand_id, display_name in brand_registry.official_domain_strings:
        if brand_id == exclude_brand_id or brand_id in seen_brands:
            continue
        if official_dom in embedded_domains:
            seen_brands.add(brand_id)
            mentions.append(
                BrandMentionEvidence(
                    brand_id=brand_id,
                    display_name=display_name,
                    location=location,
                    matched_token=official_dom,
                    reason_code=reason_code,
                    triggers_impersonation=triggers_impersonation,
                    detail=(
                        f"Official domain string '{official_dom}' ({display_name}) appears in the "
                        f"URL {location} component."
                    ),
                )
            )

    # 2. Whole-token brand mentions with strict short-alias & generic-word rules
    for entry in brand_registry.brand_tokens:
        if entry.brand_id == exclude_brand_id or entry.brand_id in seen_brands:
            continue
        tok = entry.token

        # Never match 1-2 char aliases (e.g., 'x', 'vi') as standalone words in path/query/hostname
        if len(tok) <= 2:
            continue

        # In path/query, skip generic everyday English words (e.g., 'apple', 'chase', 'visa',
        # 'meta', 'zoom', 'uber', 'cred', 'snap', 'steam', 'booking', 'axis', 'threads') when
        # standing alone to avoid noisy mentions on unrelated articles/recipes/searches.
        if location in {"path", "query"} and entry.is_generic_english:
            continue

        # For 3-char acronyms ('sbi', 'pnb', 'jio', 'dhl', 'ups') in path/query, require exact token match
        if tok in tokens:
            seen_brands.add(entry.brand_id)
            mentions.append(
                BrandMentionEvidence(
                    brand_id=entry.brand_id,
                    display_name=entry.display_name,
                    location=location,
                    matched_token=tok,
                    reason_code=reason_code,
                    triggers_impersonation=triggers_impersonation,
                    detail=(
                        f"Brand token '{tok}' ({entry.display_name}) appears in the URL {location} "
                        "component; mentions outside the destination hostname do not independently "
                        "indicate hostname impersonation."
                        if location in {"path", "query"}
                        else f"Brand token '{tok}' ({entry.display_name}) appears in the URL {location} component."
                    ),
                )
            )

    return mentions


def detect_brand_mentions(
    parsed: ParsedUrlContext,
    normalized_host: NormalizedHostname,
    brand_registry: LoadedBrandRegistry,
    official_domain_result: OfficialDomainResult,
    hosting_result: HostingAnalysisResult | None = None,
) -> list[BrandMentionEvidence]:
    """Detect brand mentions separately across userinfo, hostname, path, and query."""
    if not normalized_host.is_valid:
        return []

    matched_brand_id = (
        official_domain_result.brand_id
        if official_domain_result.status == AnalysisStatus.VERIFIED
        else None
    )

    all_mentions: list[BrandMentionEvidence] = []

    # 1. Userinfo (before '@') — deceptive when containing a brand/domain on an unrelated host
    if parsed.has_userinfo and parsed.userinfo:
        all_mentions.extend(
            _scan_component(
                parsed.userinfo,
                location="userinfo",
                reason_code="BRAND_MENTION_IN_USERINFO",
                brand_registry=brand_registry,
                exclude_brand_id=matched_brand_id,
                triggers_impersonation=True,
            )
        )

    # 2. Hostname mentions (strictly when hostname is NOT already an official verified match of that brand)
    if not normalized_host.is_ip and official_domain_result.status != AnalysisStatus.VERIFIED:
        hostname_scope = normalized_host.ascii_hostname
        # On shared-hosting tenants (e.g., alice.github.io), inspect ONLY the user-controlled
        # tenant labels rather than the platform suffix (github.io) to avoid false brand mentions.
        if (
            hosting_result is not None
            and hosting_result.hosting_classification == HostingClassification.USER_CONTROLLED_TENANT
        ):
            tenant_parts = [
                part
                for part in (hosting_result.sub_tenant_prefix, hosting_result.tenant_identifier)
                if part
            ]
            hostname_scope = ".".join(tenant_parts)
        elif (
            hosting_result is not None
            and hosting_result.hosting_classification == HostingClassification.OFFICIAL_PROVIDER_ROOT
        ):
            hostname_scope = ""

        if hostname_scope:
            all_mentions.extend(
                _scan_component(
                    hostname_scope,
                    location="hostname",
                    reason_code="BRAND_MENTION_IN_HOSTNAME",
                    brand_registry=brand_registry,
                    exclude_brand_id=matched_brand_id,
                    triggers_impersonation=False,
                )
            )

    # 3. Path mentions — NEVER trigger standalone impersonation
    if parsed.normalized.path and parsed.normalized.path != "/":
        all_mentions.extend(
            _scan_component(
                parsed.normalized.path,
                location="path",
                reason_code="BRAND_MENTION_IN_PATH",
                brand_registry=brand_registry,
                exclude_brand_id=matched_brand_id,
                triggers_impersonation=False,
            )
        )

    # 4. Query mentions — NEVER trigger standalone impersonation
    if parsed.normalized.query:
        all_mentions.extend(
            _scan_component(
                parsed.normalized.query,
                location="query",
                reason_code="BRAND_MENTION_IN_QUERY",
                brand_registry=brand_registry,
                exclude_brand_id=matched_brand_id,
                triggers_impersonation=False,
            )
        )

    return all_mentions
