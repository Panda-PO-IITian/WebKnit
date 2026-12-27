"""Privacy-safe structured logging and HTTP request context middleware.

Privacy invariant:
    Submitted URLs may contain session tokens, password-reset keys, emails, or
    query PII. Log helpers NEVER write raw URLs, query strings, fragments, or
    userinfo by default; only sanitized destination hostnames and generated
    request/scan identifiers are recorded.
"""

from __future__ import annotations

import logging
import time
import uuid

from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import Response

from ml.data.url_normalization import normalize_url

_LOG_FORMAT = "%(asctime)s | %(levelname)s | %(name)s | %(message)s"


def configure_logging(log_level: str = "INFO") -> None:
    """Configure deterministic structured logging for the ``webknit`` namespace."""
    level = getattr(logging, log_level.upper(), logging.INFO)
    logger = logging.getLogger("webknit")
    logger.setLevel(level)
    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(logging.Formatter(_LOG_FORMAT, datefmt="%Y-%m-%dT%H:%M:%S"))
        logger.addHandler(handler)
    else:
        for handler in logger.handlers:
            handler.setLevel(level)
    logger.propagate = False


def sanitize_hostname_for_log(raw_url: str | None) -> str:
    """Extract only a sanitized destination hostname (no userinfo, path, query, or fragment)."""
    if not raw_url or not isinstance(raw_url, str):
        return "<empty>"
    parsed = normalize_url(raw_url)
    host = parsed.hostname.strip()
    if not host:
        return "<unparseable-host>"
    return host[:128]


class RequestLoggingMiddleware(BaseHTTPMiddleware):
    """Attach ``X-Request-ID`` and log privacy-safe request completion telemetry."""

    def __init__(self, app: object) -> None:
        super().__init__(app)  # type: ignore[arg-type]
        self._logger = logging.getLogger("webknit.http")

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        request_id = request.headers.get("X-Request-ID") or str(uuid.uuid4())
        request.state.request_id = request_id
        t0 = time.perf_counter()
        response = await call_next(request)
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        response.headers["X-Request-ID"] = request_id
        # Log route path ONLY — never log query strings or request bodies
        self._logger.info(
            "http_request request_id=%s method=%s path=%s status=%s latency_ms=%.2f",
            request_id,
            request.method,
            request.url.path,
            response.status_code,
            latency_ms,
        )
        return response
