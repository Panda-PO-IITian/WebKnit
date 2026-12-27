"""Common API status enums, health/readiness schemas, and error envelopes."""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class ComponentStatus(StrEnum):
    """Component-level execution state in scan and readiness responses."""

    SUCCESS = "success"
    UNAVAILABLE = "unavailable"
    INVALID_INPUT = "invalid_input"
    ERROR = "error"


class ScanExecutionStatus(StrEnum):
    """Overall orchestration state for single or per-item URL scans."""

    SUCCESS = "success"
    PARTIAL_SUCCESS = "partial_success"
    INVALID_INPUT = "invalid_input"
    UNAVAILABLE = "unavailable"
    ERROR = "error"


class HealthResponse(BaseModel):
    """Minimal liveness response without internal paths, secrets, or machine config."""

    model_config = ConfigDict(extra="forbid")

    application_name: str
    api_version: str
    app_version: str
    status: str = "healthy"


class ComponentReadinessItem(BaseModel):
    """Readiness state for one backend subsystem."""

    model_config = ConfigDict(extra="forbid")

    status: str  # "ready", "degraded", "unavailable", "integrity_error"
    ready: bool
    version: str | None = None
    detail: str


class ReadinessResponse(BaseModel):
    """Readiness probe aggregating ML model, registries, and research service health."""

    model_config = ConfigDict(extra="forbid")

    application_name: str
    api_version: str
    ready: bool
    status: str  # "ready" | "not_ready"
    components: dict[str, ComponentReadinessItem]
    checked_at_utc: str


class ErrorBody(BaseModel):
    """Structured error detail returned in API error responses."""

    model_config = ConfigDict(extra="forbid")

    code: str
    message: str
    request_id: str | None = None
    timestamp_utc: str
    details: dict[str, Any] = Field(default_factory=dict)


class ErrorEnvelope(BaseModel):
    """Top-level error response model for OpenAPI documentation."""

    model_config = ConfigDict(extra="forbid")

    error: ErrorBody
