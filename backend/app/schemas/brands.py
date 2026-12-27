"""Pydantic v2 schemas for public read-only verified brand registry endpoints."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict


class PublicOfficialDomainItem(BaseModel):
    """Publicly safe verified official domain metadata (excludes internal review notes)."""

    model_config = ConfigDict(extra="forbid")

    hostname: str
    official_url: str
    domain_role: str
    region_scope: str
    match_policy: str
    source_url: str
    source_title: str
    verified_at: str
    last_reviewed_at: str
    ownership_scope: str


class BrandSummaryItem(BaseModel):
    """Paginated summary item for an active verified organisation."""

    model_config = ConfigDict(extra="forbid")

    brand_id: str
    display_name: str
    legal_entity: str
    category: str
    region: str
    primary_domain: str
    official_domain_count: int
    hosts_user_generated_content: bool
    verified_domain_does_not_imply_page_safety: bool = True


class BrandListResponse(BaseModel):
    """Paginated response for ``GET /api/v1/brands`` (verified active organisations only)."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = "1.0"
    registry_version: str
    last_updated: str
    total_verified_organizations: int
    filtered_count: int
    page: int
    page_size: int
    total_pages: int
    categories_available: list[str]
    items: list[BrandSummaryItem]


class BrandDetailResponse(BaseModel):
    """Detailed verified organisation record for ``GET /api/v1/brands/{brand_id}``."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = "1.0"
    registry_version: str
    last_updated: str
    brand_id: str
    display_name: str
    legal_entity: str
    category: str
    region: str
    hosts_user_generated_content: bool
    verified_domain_does_not_imply_page_safety: bool = True
    official_domains: list[PublicOfficialDomainItem]
    product_domains: list[PublicOfficialDomainItem]
