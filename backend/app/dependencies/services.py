"""FastAPI dependency injectors resolving initialized runtime services from ``app.state``."""

from __future__ import annotations

from fastapi import Request

from backend.app.core.config import Settings
from backend.app.core.exceptions import ErrorCode, WebKnitAPIError
from backend.app.core.lifespan import AppRuntimeContainer
from backend.app.services.domain_service import DomainService
from backend.app.services.explanation_engine.service import ExplanationEngineService
from backend.app.services.inference_service import InferenceService
from backend.app.services.live_security.orchestrator import LiveSecurityOrchestrator
from backend.app.services.research_service import ResearchService
from backend.app.services.scan_service import ScanService


def get_runtime_container(request: Request) -> AppRuntimeContainer:
    """Return the lifespan-initialized runtime service container."""
    container = getattr(request.app.state, "container", None)
    if container is None:
        raise WebKnitAPIError(
            ErrorCode.INTERNAL_SERVER_ERROR,
            "Application runtime services have not been initialized.",
            status_code=503,
        )
    return container


def get_app_settings(request: Request) -> Settings:
    return get_runtime_container(request).settings


def get_inference_service(request: Request) -> InferenceService:
    return get_runtime_container(request).inference_service


def get_domain_service(request: Request) -> DomainService:
    return get_runtime_container(request).domain_service


def get_research_service(request: Request) -> ResearchService:
    return get_runtime_container(request).research_service


def get_explanation_engine(request: Request) -> ExplanationEngineService:
    return get_runtime_container(request).explanation_engine


def get_live_orchestrator(request: Request) -> LiveSecurityOrchestrator:
    return get_runtime_container(request).live_orchestrator


def get_scan_service(request: Request) -> ScanService:
    return get_runtime_container(request).scan_service
