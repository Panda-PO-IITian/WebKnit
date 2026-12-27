"""API v1 router assembling all WebKnit Block 6 endpoints."""

from __future__ import annotations

from fastapi import APIRouter

from backend.app.api.v1.endpoints import (
    brands,
    capabilities,
    domain,
    health,
    models,
    research,
    scan,
)

api_v1_router = APIRouter(prefix="/api/v1")
api_v1_router.include_router(health.router)
api_v1_router.include_router(capabilities.router)
api_v1_router.include_router(scan.router)
api_v1_router.include_router(domain.router)
api_v1_router.include_router(brands.router)
api_v1_router.include_router(models.router)
api_v1_router.include_router(research.router)
