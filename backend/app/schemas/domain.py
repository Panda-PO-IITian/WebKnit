"""Pydantic v2 schemas for the independent domain-only analysis endpoint."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from backend.app.services.domain_intelligence.schemas import DomainIntelligenceResponse


class DomainAnalyzeRequest(BaseModel):
    """Request schema for ``POST /api/v1/domain/analyze``."""

    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={"examples": [{"url": "https://www.paypal.com/login"}]},
    )

    url: str = Field(
        ...,
        description="URL string to analyze strictly offline using Block 5 Domain Intelligence.",
    )


class DomainAnalyzeResponse(BaseModel):
    """Structured response for ``POST /api/v1/domain/analyze`` (independent of ML model)."""

    model_config = ConfigDict(extra="forbid")

    analysis_id: str
    schema_version: str = "1.0"
    checked_at_utc: str
    latency_ms: float
    offline_analysis: bool = True
    contains_final_verdict: bool = False
    checks_performed: list[str]
    checks_not_performed: list[str]
    result: DomainIntelligenceResponse
