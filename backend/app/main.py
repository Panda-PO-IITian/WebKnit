"""FastAPI application factory and ASGI entry point for the WebKnit backend.

Run locally inside the project virtual environment:
    .\\.venv\\Scripts\\python.exe -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000 --reload
"""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware

from backend.app.api.v1.router import api_v1_router
from backend.app.core.config import Settings, get_settings
from backend.app.core.exceptions import register_exception_handlers
from backend.app.core.lifespan import build_lifespan
from backend.app.core.logging import RequestLoggingMiddleware
from backend.app.core.security import (
    InMemoryRateLimitMiddleware,
    MaxBodySizeMiddleware,
    SecurityHeadersMiddleware,
)

_OPENAPI_DESCRIPTION = (
    "**WebKnit** phishing URL analysis, evidence-synthesis, SSRF-hardened live security "
    "intelligence, and Statistical Machine Learning research API (Blocks 6–8).\n\n"
    "### Key Architectural & Security Boundaries\n"
    "- **Independent Evidence Sources**: Statistical ML inference (provisional Random Forest, "
    "`url_features_v1`), Domain Intelligence (Block 5), and opt-in Block 8 live checks execute "
    "independently and are synthesized downstream under `risk_policy_v2` into one final verdict "
    "and one evidence-backed natural-English explanation.\n"
    "- **Strictly Offline by Default**: Every live security check (`dns`, `rdap`, `tls`, "
    "`redirect_analysis`, `live_page_inspection`, `threat_intelligence`) defaults to `false` "
    "both per-request and in backend configuration.\n"
    "- **SSRF-Hardened Live Boundary**: Active checks enforce strict global-IPv4/IPv6 rules, "
    "IP-pinned TCP transport (preventing DNS rebinding), proxy bypass (`proxy=None`), manual "
    "hop-by-hop redirects (max 5), bounded wire/decompression streaming limits, static XXE-immune "
    "HTML parsing (zero JS/sub-resources), and explicit third-party URL-sharing consent.\n"
    "- **Read-Only Research APIs**: Researcher endpoints serve validated, precomputed Blocks 2–5 "
    "results without executing notebooks or accepting dataset/model uploads."
)


def create_app(
    settings: Settings | None = None,
    project_root: Path | None = None,
) -> FastAPI:
    """Create and configure a WebKnit FastAPI application instance."""
    resolved_settings = settings or get_settings()

    app = FastAPI(
        title=f"{resolved_settings.app_name} API",
        version=resolved_settings.app_version,
        description=_OPENAPI_DESCRIPTION,
        debug=resolved_settings.debug,
        lifespan=build_lifespan(resolved_settings, project_root=project_root),
        docs_url="/docs",
        redoc_url="/redoc",
        openapi_url="/openapi.json",
    )

    # Centralized safe error handlers (no stack traces or filesystem paths leaked)
    register_exception_handlers(app)

    # Hardening middlewares (added in reverse execution order: last added runs outermost)
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(
        InMemoryRateLimitMiddleware,
        enabled=resolved_settings.rate_limit_enabled,
        max_requests=resolved_settings.rate_limit_requests,
        window_seconds=resolved_settings.rate_limit_window_seconds,
    )
    app.add_middleware(
        MaxBodySizeMiddleware,
        max_body_bytes=resolved_settings.max_request_body_bytes,
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=resolved_settings.cors_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Content-Type", "X-Request-ID"],
    )
    app.add_middleware(
        TrustedHostMiddleware,
        allowed_hosts=resolved_settings.allowed_hosts,
    )
    app.add_middleware(RequestLoggingMiddleware)

    app.include_router(api_v1_router)
    return app


app = create_app()
