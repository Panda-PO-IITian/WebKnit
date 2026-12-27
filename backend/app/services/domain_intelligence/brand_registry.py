"""Cached, strictly validated loaders for WebKnit's static domain registries.

Performance & correctness guarantees:
    * Reads and Pydantic-validates ``verified_brands.json`` and
      ``shared_hosting_providers.json`` ONCE per path via ``@lru_cache``.
    * Pre-normalizes official domains, brand aliases, and regex patterns into
      immutable O(1) lookup indexes so per-URL matching never touches disk.
    * Strictly refuses any non-``verified`` entry inside the active brand registry.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from backend.app.services.domain_intelligence.schemas import (
    BrandRegistryDocument,
    MatchPolicy,
    OfficialDomainRecord,
    OrganizationRecord,
    SharedHostingProviderRecord,
    SharedHostingRegistryDocument,
    VerificationStatus,
)

PROJECT_ROOT = Path(__file__).resolve().parents[4]
DEFAULT_REGISTRY_DIR = PROJECT_ROOT / "data" / "registry"
DEFAULT_VERIFIED_BRANDS_PATH = DEFAULT_REGISTRY_DIR / "verified_brands.json"
DEFAULT_SHARED_HOSTING_PATH = DEFAULT_REGISTRY_DIR / "shared_hosting_providers.json"


@dataclass(frozen=True)
class IndexedOfficialDomain:
    """Flattened pre-indexed official domain linked to its owning organisation."""

    organization: OrganizationRecord
    domain: OfficialDomainRecord
    hostname: str
    primary_label: str


@dataclass(frozen=True)
class BrandTokenEntry:
    """Pre-normalized brand/domain token for bounded lookalike & mention checks."""

    token: str
    brand_id: str
    display_name: str
    official_reference_domain: str
    is_generic_english: bool
    is_short_token: bool
    from_official_label: bool


@dataclass(frozen=True)
class LoadedBrandRegistry:
    """Immutable in-memory indexed representation of ``verified_brands.json``."""

    document: BrandRegistryDocument
    registry_version: str
    organizations_by_id: dict[str, OrganizationRecord]
    exact_hostname_map: dict[str, IndexedOfficialDomain]
    subdomain_parent_map: dict[str, IndexedOfficialDomain]
    www_only_map: dict[str, IndexedOfficialDomain]
    brand_tokens: tuple[BrandTokenEntry, ...]
    official_domain_strings: tuple[tuple[str, str, str], ...]  # (hostname, brand_id, display_name)


@dataclass(frozen=True)
class CompiledHostingProvider:
    """Pre-compiled shared-hosting provider entry for fast offline matching."""

    record: SharedHostingProviderRecord
    official_roots: frozenset[str]
    hosted_suffixes: tuple[str, ...]
    compiled_patterns: tuple[re.Pattern[str], ...]


@dataclass(frozen=True)
class LoadedSharedHostingRegistry:
    """Immutable in-memory indexed representation of ``shared_hosting_providers.json``."""

    document: SharedHostingRegistryDocument
    registry_version: str
    providers_by_id: dict[str, CompiledHostingProvider]
    official_root_map: dict[str, CompiledHostingProvider]
    suffix_entries: tuple[tuple[str, CompiledHostingProvider], ...]  # longest suffix first
    regex_entries: tuple[tuple[re.Pattern[str], CompiledHostingProvider], ...]


def _extract_primary_org_label(hostname: str) -> str:
    """Return the meaningful organisation label of an official hostname.

    Handles RBI ``.bank.in`` domains (e.g., ``sbi.bank.in`` -> ``sbi``) and
    multi-part ccSLDs (e.g., ``uidai.gov.in`` -> ``uidai``, ``irctc.co.in`` -> ``irctc``)
    as well as standard domains (e.g., ``paypal.com`` -> ``paypal``).
    """
    labels = hostname.lower().split(".")
    if len(labels) >= 3 and labels[-2] in {"bank", "gov", "co", "org", "nic", "ac", "edu", "com"} and len(labels[-1]) == 2:
        return labels[-3]
    if len(labels) >= 2:
        return labels[0] if labels[0] not in {"www", "aws", "about", "mail", "login"} else labels[-2]
    return labels[0]


def load_brand_registry(path: Path | str = DEFAULT_VERIFIED_BRANDS_PATH) -> LoadedBrandRegistry:
    """Load, Pydantic-validate, and index the active verified brand registry (cached)."""
    resolved = Path(path).resolve()
    return _load_brand_registry_cached(str(resolved))


@lru_cache(maxsize=8)
def _load_brand_registry_cached(resolved_path: str) -> LoadedBrandRegistry:
    raw_data = json.loads(Path(resolved_path).read_text(encoding="utf-8"))
    doc = BrandRegistryDocument.model_validate(raw_data)

    orgs_by_id: dict[str, OrganizationRecord] = {}
    exact_map: dict[str, IndexedOfficialDomain] = {}
    subdomain_map: dict[str, IndexedOfficialDomain] = {}
    www_map: dict[str, IndexedOfficialDomain] = {}
    token_dedup: dict[tuple[str, str], BrandTokenEntry] = {}
    domain_strings: list[tuple[str, str, str]] = []

    for org in doc.organizations:
        orgs_by_id[org.brand_id] = org
        generic_set = set(org.generic_english_terms)
        primary_ref_domain = org.official_domains[0].hostname

        for dom_rec in org.official_domains:
            # Defense-in-depth: never allow non-verified records into active lookup maps
            if dom_rec.verification_status != VerificationStatus.VERIFIED:
                continue
            host = dom_rec.hostname.lower()
            primary_lbl = _extract_primary_org_label(host)
            indexed = IndexedOfficialDomain(
                organization=org,
                domain=dom_rec,
                hostname=host,
                primary_label=primary_lbl,
            )
            exact_map[host] = indexed
            if dom_rec.match_policy == MatchPolicy.EXACT_AND_VERIFIED_SUBDOMAINS:
                subdomain_map[host] = indexed
            elif dom_rec.match_policy == MatchPolicy.EXACT_AND_WWW:
                www_map[host] = indexed

            domain_strings.append((host, org.brand_id, org.display_name))

            if primary_lbl and len(primary_lbl) >= 2:
                key = (primary_lbl, org.brand_id)
                if key not in token_dedup:
                    token_dedup[key] = BrandTokenEntry(
                        token=primary_lbl,
                        brand_id=org.brand_id,
                        display_name=org.display_name,
                        official_reference_domain=host,
                        is_generic_english=primary_lbl in generic_set,
                        is_short_token=len(primary_lbl) <= 4,
                        from_official_label=True,
                    )

        for alias in org.aliases:
            clean_alias = alias.strip().lower()
            if not clean_alias:
                continue
            key = (clean_alias, org.brand_id)
            if key not in token_dedup:
                token_dedup[key] = BrandTokenEntry(
                    token=clean_alias,
                    brand_id=org.brand_id,
                    display_name=org.display_name,
                    official_reference_domain=primary_ref_domain,
                    is_generic_english=clean_alias in generic_set,
                    is_short_token=len(clean_alias) <= 4,
                    from_official_label=False,
                )

    # Sort tokens deterministically (longest first for clean priority)
    sorted_tokens = tuple(
        sorted(token_dedup.values(), key=lambda t: (-len(t.token), t.brand_id, t.token))
    )
    sorted_domain_strings = tuple(sorted(domain_strings, key=lambda item: (-len(item[0]), item[0])))

    return LoadedBrandRegistry(
        document=doc,
        registry_version=doc.registry_version,
        organizations_by_id=orgs_by_id,
        exact_hostname_map=exact_map,
        subdomain_parent_map=subdomain_map,
        www_only_map=www_map,
        brand_tokens=sorted_tokens,
        official_domain_strings=sorted_domain_strings,
    )


def load_shared_hosting_registry(
    path: Path | str = DEFAULT_SHARED_HOSTING_PATH,
) -> LoadedSharedHostingRegistry:
    """Load, Pydantic-validate, and index the shared-hosting providers registry (cached)."""
    resolved = Path(path).resolve()
    return _load_shared_hosting_registry_cached(str(resolved))


@lru_cache(maxsize=8)
def _load_shared_hosting_registry_cached(resolved_path: str) -> LoadedSharedHostingRegistry:
    raw_data = json.loads(Path(resolved_path).read_text(encoding="utf-8"))
    doc = SharedHostingRegistryDocument.model_validate(raw_data)

    providers_by_id: dict[str, CompiledHostingProvider] = {}
    root_map: dict[str, CompiledHostingProvider] = {}
    suffix_pairs: list[tuple[str, CompiledHostingProvider]] = []
    regex_pairs: list[tuple[re.Pattern[str], CompiledHostingProvider]] = []

    for prov in doc.providers:
        compiled_pats = tuple(re.compile(pat, re.IGNORECASE) for pat in prov.hosted_regex_patterns)
        roots = frozenset(h.lower() for h in prov.official_root_hostnames)
        compiled = CompiledHostingProvider(
            record=prov,
            official_roots=roots,
            hosted_suffixes=tuple(s.lower() for s in prov.hosted_suffixes),
            compiled_patterns=compiled_pats,
        )
        providers_by_id[prov.provider_id] = compiled
        for root_host in roots:
            # Prefer first provider when multiple services share a corporate root (e.g. cloudflare.com / aws.amazon.com)
            root_map.setdefault(root_host, compiled)
        for suf in compiled.hosted_suffixes:
            suffix_pairs.append((suf, compiled))
        for pat in compiled_pats:
            regex_pairs.append((pat, compiled))

    # Match longest suffixes first (e.g., up.railway.app before railway.app, s3.amazonaws.com before amazonaws.com)
    suffix_pairs.sort(key=lambda item: (-len(item[0]), item[0]))

    return LoadedSharedHostingRegistry(
        document=doc,
        registry_version=doc.registry_version,
        providers_by_id=providers_by_id,
        official_root_map=root_map,
        suffix_entries=tuple(suffix_pairs),
        regex_entries=tuple(regex_pairs),
    )


def clear_registry_caches() -> None:
    """Clear in-memory registry caches (useful for isolated unit tests)."""
    _load_brand_registry_cached.cache_clear()
    _load_shared_hosting_registry_cached.cache_clear()
