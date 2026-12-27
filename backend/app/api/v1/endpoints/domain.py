"""Standalone domain-only intelligence endpoint independent of the ML classifier."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends

from backend.app.core.config import Settings
from backend.app.dependencies.services import get_app_settings, get_domain_service
from backend.app.dependencies.validation import validate_domain_analyze_input
from backend.app.schemas.common import ErrorEnvelope
from backend.app.schemas.domain import DomainAnalyzeRequest, DomainAnalyzeResponse
from backend.app.services.domain_service import DomainService

router = APIRouter(tags=["Domain Intelligence"])


@router.post(
    "/domain/analyze",
    response_model=DomainAnalyzeResponse,
    responses={
        400: {"model": ErrorEnvelope, "description": "Empty URL, unsupported scheme, or URL too long."},
        422: {"model": ErrorEnvelope, "description": "Request JSON failed schema validation."},
        503: {"model": ErrorEnvelope, "description": "Domain intelligence registries unavailable."},
    },
    summary="Offline domain-only intelligence analysis",
    description=(
        "Executes Block 5 Domain Intelligence (official-domain verification, brand impersonation "
        "and lookalike analysis, UTS #39 IDN/Punycode confusable checks, shared-hosting "
        "classification, and component-separated brand mentions) completely independently of "
        "the ML classifier. Remains available even if the ML model artifact is unavailable."
    ),
)
def analyze_domain(
    payload: DomainAnalyzeRequest,
    domain_service: Annotated[DomainService, Depends(get_domain_service)],
    settings: Annotated[Settings, Depends(get_app_settings)],
) -> DomainAnalyzeResponse:
    validated_url = validate_domain_analyze_input(
        payload.url, max_url_length=settings.max_url_length
    )
    return domain_service.analyze_standalone(validated_url)
