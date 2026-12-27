"""API security hardening middlewares: body size cap, security headers, and local rate limiting.

Rate-limiter scope notice:
    ``InMemoryRateLimitMiddleware`` uses a lightweight, thread-safe, process-local
    sliding window. It protects a single local/development Uvicorn worker against
    accidental bursts without introducing Redis or an external database. It does
    NOT provide distributed rate limiting across multiple processes or nodes.
"""

from __future__ import annotations

import threading
import time
from collections import deque

from fastapi import status
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import Response

from backend.app.core.exceptions import ErrorCode, build_error_payload

_RATE_LIMIT_EXEMPT_PATHS = frozenset(
    {
        "/api/v1/health",
        "/api/v1/ready",
        "/docs",
        "/redoc",
        "/openapi.json",
    }
)


class MaxBodySizeMiddleware(BaseHTTPMiddleware):
    """Reject HTTP request payloads exceeding ``max_body_bytes`` with HTTP 413."""

    def __init__(self, app: object, max_body_bytes: int) -> None:
        super().__init__(app)  # type: ignore[arg-type]
        self._max_body_bytes = max_body_bytes

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        content_length = request.headers.get("content-length")
        if content_length is not None:
            try:
                declared = int(content_length)
            except ValueError:
                return JSONResponse(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    content=build_error_payload(
                        error_code=ErrorCode.INVALID_REQUEST,
                        message="Invalid Content-Length header.",
                        request_id=getattr(request.state, "request_id", None),
                    ),
                )
            if declared > self._max_body_bytes:
                return JSONResponse(
                    status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                    content=build_error_payload(
                        error_code=ErrorCode.RESOURCE_LIMIT_EXCEEDED,
                        message=(
                            f"Request body exceeds maximum allowed size of "
                            f"{self._max_body_bytes} bytes."
                        ),
                        request_id=getattr(request.state, "request_id", None),
                        details={"max_request_body_bytes": self._max_body_bytes},
                    ),
                )

        # Also enforce actual streamed body size when Content-Length is absent or chunked
        if request.method in {"POST", "PUT", "PATCH"}:
            body = await request.body()
            if len(body) > self._max_body_bytes:
                return JSONResponse(
                    status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                    content=build_error_payload(
                        error_code=ErrorCode.RESOURCE_LIMIT_EXCEEDED,
                        message=(
                            f"Request body exceeds maximum allowed size of "
                            f"{self._max_body_bytes} bytes."
                        ),
                        request_id=getattr(request.state, "request_id", None),
                        details={"max_request_body_bytes": self._max_body_bytes},
                    ),
                )

        return await call_next(request)


class InMemoryRateLimitMiddleware(BaseHTTPMiddleware):
    """Lightweight, configurable process-local sliding-window request limiter."""

    def __init__(
        self,
        app: object,
        *,
        enabled: bool = True,
        max_requests: int = 120,
        window_seconds: int = 60,
    ) -> None:
        super().__init__(app)  # type: ignore[arg-type]
        self._enabled = enabled
        self._max_requests = max_requests
        self._window_seconds = window_seconds
        self._buckets: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        if not self._enabled or request.url.path in _RATE_LIMIT_EXEMPT_PATHS:
            return await call_next(request)

        client_key = request.client.host if request.client and request.client.host else "local"
        now = time.monotonic()
        cutoff = now - self._window_seconds

        with self._lock:
            bucket = self._buckets.setdefault(client_key, deque())
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= self._max_requests:
                retry_after = max(1, int(self._window_seconds - (now - bucket[0])))
                return JSONResponse(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    headers={"Retry-After": str(retry_after)},
                    content=build_error_payload(
                        error_code=ErrorCode.RESOURCE_LIMIT_EXCEEDED,
                        message=(
                            f"Process-local rate limit exceeded ({self._max_requests} requests "
                            f"per {self._window_seconds}s). Retry later."
                        ),
                        request_id=getattr(request.state, "request_id", None),
                        details={
                            "limit": self._max_requests,
                            "window_seconds": self._window_seconds,
                            "scope": "process_local_in_memory",
                        },
                    ),
                )
            bucket.append(now)

        return await call_next(request)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Apply baseline HTTP security headers across all responses."""

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        if request.url.path.startswith(("/api/v1/scan", "/api/v1/domain")):
            response.headers["Cache-Control"] = "no-store"
        return response
