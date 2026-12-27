"""Centralized API error codes, domain exceptions, and FastAPI exception handlers.

Security invariant:
    Client-facing JSON error payloads never expose Python stack traces, secret
    environment variables, or local filesystem paths. Detailed diagnostics are
    logged strictly to protected server logs.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

_logger = logging.getLogger("webknit.errors")


class ErrorCode(StrEnum):
    """Canonical Block 6 API error code enumeration."""

    INVALID_URL = "INVALID_URL"
    UNSUPPORTED_SCHEME = "UNSUPPORTED_SCHEME"
    URL_TOO_LONG = "URL_TOO_LONG"
    INVALID_REQUEST = "INVALID_REQUEST"
    NOT_FOUND = "NOT_FOUND"
    MODEL_UNAVAILABLE = "MODEL_UNAVAILABLE"
    MODEL_INTEGRITY_ERROR = "MODEL_INTEGRITY_ERROR"
    FEATURE_EXTRACTION_ERROR = "FEATURE_EXTRACTION_ERROR"
    DOMAIN_ANALYSIS_ERROR = "DOMAIN_ANALYSIS_ERROR"
    RESEARCH_DATA_UNAVAILABLE = "RESEARCH_DATA_UNAVAILABLE"
    RESOURCE_LIMIT_EXCEEDED = "RESOURCE_LIMIT_EXCEEDED"
    INTERNAL_SERVER_ERROR = "INTERNAL_SERVER_ERROR"


class WebKnitAPIError(Exception):
    """Structured API error carrying stable error code, HTTP status, and safe message."""

    def __init__(
        self,
        error_code: ErrorCode,
        message: str,
        *,
        status_code: int = status.HTTP_400_BAD_REQUEST,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message
        self.status_code = status_code
        self.details = details or {}


def build_error_payload(
    *,
    error_code: ErrorCode,
    message: str,
    request_id: str | None = None,
    details: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Construct a consistent, JSON-serializable, safe API error envelope."""
    return {
        "error": {
            "code": str(error_code),
            "message": message,
            "request_id": request_id,
            "timestamp_utc": datetime.now(UTC).isoformat(),
            "details": details or {},
        }
    }


def _extract_request_id(request: Request) -> str | None:
    return getattr(request.state, "request_id", None)


def register_exception_handlers(app: FastAPI) -> None:
    """Attach centralized, leak-proof exception handlers to the FastAPI app."""

    @app.exception_handler(WebKnitAPIError)
    async def _handle_webknit_error(request: Request, exc: WebKnitAPIError) -> JSONResponse:
        req_id = _extract_request_id(request)
        _logger.warning(
            "api_error request_id=%s code=%s status=%s path=%s",
            req_id,
            exc.error_code,
            exc.status_code,
            request.url.path,
        )
        return JSONResponse(
            status_code=exc.status_code,
            content=build_error_payload(
                error_code=exc.error_code,
                message=exc.message,
                request_id=req_id,
                details=exc.details,
            ),
        )

    @app.exception_handler(RequestValidationError)
    async def _handle_validation_error(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        req_id = _extract_request_id(request)
        sanitized_errors = [
            {
                "field": ".".join(str(part) for part in err.get("loc", ())),
                "type": str(err.get("type", "validation_error")),
                "message": str(err.get("msg", "Invalid input value.")),
            }
            for err in exc.errors()
        ]
        _logger.warning(
            "validation_error request_id=%s path=%s count=%d",
            req_id,
            request.url.path,
            len(sanitized_errors),
        )
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            content=build_error_payload(
                error_code=ErrorCode.INVALID_REQUEST,
                message="Request payload failed schema validation.",
                request_id=req_id,
                details={"validation_errors": sanitized_errors},
            ),
        )

    @app.exception_handler(StarletteHTTPException)
    async def _handle_http_exception(
        request: Request, exc: StarletteHTTPException
    ) -> JSONResponse:
        req_id = _extract_request_id(request)
        code = ErrorCode.NOT_FOUND if exc.status_code == 404 else ErrorCode.INVALID_REQUEST
        if exc.status_code == 413:
            code = ErrorCode.RESOURCE_LIMIT_EXCEEDED
        elif exc.status_code >= 500:
            code = ErrorCode.INTERNAL_SERVER_ERROR
        return JSONResponse(
            status_code=exc.status_code,
            content=build_error_payload(
                error_code=code,
                message=str(exc.detail) if exc.detail else "HTTP request error.",
                request_id=req_id,
            ),
        )

    @app.exception_handler(Exception)
    async def _handle_unexpected_error(request: Request, exc: Exception) -> JSONResponse:
        req_id = _extract_request_id(request)
        # Log diagnostic detail internally, NEVER return tracebacks to clients
        _logger.exception(
            "unhandled_server_error request_id=%s path=%s exc_type=%s",
            req_id,
            request.url.path,
            type(exc).__name__,
        )
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content=build_error_payload(
                error_code=ErrorCode.INTERNAL_SERVER_ERROR,
                message="An unexpected internal server error occurred.",
                request_id=req_id,
            ),
        )
