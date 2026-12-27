"""FastAPI lifespan management for deterministic single-load startup and shutdown."""

from __future__ import annotations

import logging
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from fastapi import FastAPI

from backend.app.core.config import Settings
from backend.app.core.logging import configure_logging
from backend.app.services.domain_service import DomainService
from backend.app.services.explanation_engine.service import ExplanationEngineService
from backend.app.services.inference_service import InferenceService
from backend.app.services.live_security.orchestrator import LiveSecurityOrchestrator
from backend.app.services.research_service import ResearchService
from backend.app.services.scan_service import ScanService

_logger = logging.getLogger("webknit.lifespan")


@dataclass
class AppRuntimeContainer:
    """Process-scoped initialized services attached to ``app.state.container``."""

    settings: Settings
    inference_service: InferenceService
    domain_service: DomainService
    research_service: ResearchService
    explanation_engine: ExplanationEngineService
    live_orchestrator: LiveSecurityOrchestrator
    scan_service: ScanService
    started_at_utc: str
    startup_timings_ms: dict[str, float] = field(default_factory=dict)

    @property
    def is_ready(self) -> bool:
        return (
            self.inference_service.is_ready
            and self.domain_service.is_ready
            and self.research_service.is_ready
        )


def build_lifespan(settings: Settings, project_root: Path | None = None):
    """Create a FastAPI lifespan context manager bound to ``settings``."""

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        configure_logging(settings.log_level)
        t0 = time.perf_counter()

        inference_service = InferenceService(settings=settings, project_root=project_root)
        inference_service.initialize()

        domain_service = DomainService(settings=settings)
        domain_service.initialize()

        research_service = ResearchService(settings=settings)
        research_service.initialize()

        explanation_engine = ExplanationEngineService()
        live_orchestrator = LiveSecurityOrchestrator(settings=settings)

        scan_service = ScanService(
            settings=settings,
            inference_service=inference_service,
            domain_service=domain_service,
            explanation_engine=explanation_engine,
            live_orchestrator=live_orchestrator,
        )

        total_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        timings = {
            "total_cold_startup_ms": total_ms,
            "model_load_ms": inference_service.load_ms,
            "domain_service_load_ms": domain_service.load_ms,
            "research_service_init_ms": research_service.init_ms,
        }
        container = AppRuntimeContainer(
            settings=settings,
            inference_service=inference_service,
            domain_service=domain_service,
            research_service=research_service,
            explanation_engine=explanation_engine,
            live_orchestrator=live_orchestrator,
            scan_service=scan_service,
            started_at_utc=datetime.now(UTC).isoformat(),
            startup_timings_ms=timings,
        )
        app.state.container = container

        _logger.info(
            "app_startup_complete ready=%s total_ms=%.2f model_ms=%.2f domain_ms=%.2f research_ms=%.2f",
            container.is_ready,
            total_ms,
            inference_service.load_ms,
            domain_service.load_ms,
            research_service.init_ms,
        )
        try:
            yield
        finally:
            _logger.info("app_shutdown_complete")

    return lifespan
