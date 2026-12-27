"""Read-only endpoints exposing active verified brand registry organisations."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Query

from backend.app.dependencies.services import get_domain_service
from backend.app.schemas.brands import BrandDetailResponse, BrandListResponse
from backend.app.schemas.common import ErrorEnvelope
from backend.app.services.domain_service import DomainService

router = APIRouter(tags=["Verified Brand Registry"])


@router.get(
    "/brands",
    response_model=BrandListResponse,
    responses={
        503: {"model": ErrorEnvelope, "description": "Verified brand registry unavailable."},
    },
    summary="List active verified organisations",
    description=(
        "Returns paginated active verified organisations from WebKnit's canonical "
        "verified_brands.json registry with optional name search and category filter. "
        "Never exposes pending, unverified, or rejected review-queue candidates."
    ),
)
def list_brands(
    domain_service: Annotated[DomainService, Depends(get_domain_service)],
    search: Annotated[
        str | None,
        Query(
            max_length=100,
            description="Optional case-insensitive substring filter matching brand name, ID, alias, or domain.",
        ),
    ] = None,
    category: Annotated[
        str | None,
        Query(
            max_length=64,
            description="Optional exact category filter (e.g., indian_banking, financial_services).",
        ),
    ] = None,
    page: Annotated[int, Query(ge=1, description="1-based page index.")] = 1,
    page_size: Annotated[int, Query(ge=1, le=100, description="Items per page (1–100).")] = 20,
) -> BrandListResponse:
    return domain_service.list_verified_brands(
        search=search,
        category=category,
        page=page,
        page_size=page_size,
    )


@router.get(
    "/brands/{brand_id}",
    response_model=BrandDetailResponse,
    responses={
        404: {"model": ErrorEnvelope, "description": "Verified brand ID not found."},
        503: {"model": ErrorEnvelope, "description": "Verified brand registry unavailable."},
    },
    summary="Get verified official domains for one organisation",
    description=(
        "Returns primary-source verification metadata, official domains, and product domains "
        "for one active verified organisation without exposing internal review notes."
    ),
)
def get_brand_by_id(
    brand_id: str,
    domain_service: Annotated[DomainService, Depends(get_domain_service)],
) -> BrandDetailResponse:
    return domain_service.get_brand_detail(brand_id)
