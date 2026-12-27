"""Health (liveness) and readiness probe endpoints."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, status
from fastapi.responses import JSONResponse

from backend.app.core.lifespan import AppRuntimeContainer
from backend.app.dependencies.services import get_runtime_container
from backend.app.schemas.common import (
    ComponentReadinessItem,
    HealthResponse,
    ReadinessResponse,
)

router = APIRouter(tags=["Health & Readiness"])


@router.get(
    "/health",
    response_model=HealthResponse,
    summary="Application liveness check",
    description=(
        "Reports whether the WebKnit FastAPI process is running. Does not expose "
        "internal filesystem paths, secrets, stack traces, or machine configuration."
    ),
)
def get_health(
    container: Annotated[AppRuntimeContainer, Depends(get_runtime_container)],
) -> HealthResponse:
    settings = container.settings
    return HealthResponse(
        application_name=settings.app_name,
        api_version=settings.api_version,
        app_version=settings.app_version,
        status="healthy",
    )


@router.get(
    "/ready",
    response_model=ReadinessResponse,
    responses={
        200: {"model": ReadinessResponse, "description": "All required backend services are ready."},
        503: {
            "model": ReadinessResponse,
            "description": "One or more required backend components failed initialization.",
        },
    },
    summary="Application readiness check",
    description=(
        "Verifies readiness of the provisional ML model (SHA-256 and schema verified), "
        "verified brand registry, shared-hosting registry, and precomputed research service. "
        "Returns HTTP 503 if any required component is not ready."
    ),
)
def get_readiness(
    container: Annotated[AppRuntimeContainer, Depends(get_runtime_container)],
) -> JSONResponse:
    inf = container.inference_service
    dom = container.domain_service
    res = container.research_service

    ml_status = "ready" if inf.is_ready else (
        "integrity_error"
        if inf.integrity_status in {"sha256_mismatch", "schema_mismatch", "role_mismatch"}
        else "unavailable"
    )
    components = {
        "ml_model": ComponentReadinessItem(
            status=ml_status,
            ready=inf.is_ready,
            version=inf.model_version,
            detail=(
                "Provisional random_forest loaded and SHA-256 verified."
                if inf.is_ready
                else (inf.error_message or "ML model unavailable.")
            ),
        ),
        "domain_registry": ComponentReadinessItem(
            status="ready" if dom.brand_registry_ready else "unavailable",
            ready=dom.brand_registry_ready,
            version=dom.registry_version,
            detail=(
                f"Active verified brand registry loaded ({dom.verified_brand_count} organisations)."
                if dom.brand_registry_ready
                else (dom.brand_error or "Brand registry unavailable.")
            ),
        ),
        "shared_hosting_registry": ComponentReadinessItem(
            status="ready" if dom.shared_hosting_ready else "unavailable",
            ready=dom.shared_hosting_ready,
            version=dom.shared_hosting_version,
            detail=(
                f"Shared-hosting registry loaded ({dom.shared_hosting_provider_count} providers)."
                if dom.shared_hosting_ready
                else (dom.hosting_error or "Shared-hosting registry unavailable.")
            ),
        ),
        "research_service": ComponentReadinessItem(
            status="ready" if res.is_ready else "unavailable",
            ready=res.is_ready,
            version="1.0",
            detail=(
                f"Precomputed research artifacts available ({res.available_count}/{res.total_count})."
                if res.is_ready
                else f"Required research artifacts missing ({res.available_count}/{res.total_count} available)."
            ),
        ),
    }

    overall_ready = all(item.ready for item in components.values())
    payload = ReadinessResponse(
        application_name=container.settings.app_name,
        api_version=container.settings.api_version,
        ready=overall_ready,
        status="ready" if overall_ready else "not_ready",
        components=components,
        checked_at_utc=datetime.now(UTC).isoformat(),
    )
    http_code = status.HTTP_200_OK if overall_ready else status.HTTP_503_SERVICE_UNAVAILABLE
    return JSONResponse(status_code=http_code, content=payload.model_dump(mode="json"))
