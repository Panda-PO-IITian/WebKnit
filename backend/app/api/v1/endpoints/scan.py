"""Single and bounded-batch URL scanning endpoints (offline by default; opt-in Block 8 live checks)."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends

from backend.app.dependencies.services import get_scan_service
from backend.app.schemas.common import ErrorEnvelope
from backend.app.schemas.scan import (
    BatchURLScanRequest,
    BatchURLScanResponse,
    URLScanRequest,
    URLScanResponse,
)
from backend.app.services.scan_service import ScanService

router = APIRouter(tags=["URL Scanning"])


@router.post(
    "/scan",
    response_model=URLScanResponse,
    responses={
        400: {"model": ErrorEnvelope, "description": "Malformed URL, unsupported scheme, or URL too long."},
        413: {"model": ErrorEnvelope, "description": "Request payload exceeded maximum allowed byte size."},
        422: {"model": ErrorEnvelope, "description": "Request JSON failed schema validation."},
        429: {"model": ErrorEnvelope, "description": "Process-local rate limit exceeded."},
    },
    summary="Single-URL scan with final verdict, explanation, and opt-in SSRF-safe live checks",
    description=(
        "Analyzes one submitted URL using the Block 3 provisional Random Forest (36-feature "
        "url_features_v1 pipeline) and Block 5 Domain Intelligence independently, plus any "
        "explicitly requested Block 8 SSRF-safe live security checks (DNS, RDAP, TLS, "
        "redirects, bounded static HTML inspection, and consent-gated threat intelligence). "
        "All live checks default to false so default requests remain strictly offline. "
        "Synthesizes all evidence under risk_policy_v2 into one final verdict, one "
        "evidence-backed natural-English explanation, and a safe recommended action."
    ),
)
def scan_single_url(
    payload: URLScanRequest,
    scan_service: Annotated[ScanService, Depends(get_scan_service)],
) -> URLScanResponse:
    return scan_service.scan_url(
        payload.url,
        live_checks=payload.live_checks,
        third_party_url_sharing_consent=payload.third_party_url_sharing_consent,
    )


@router.post(
    "/scan/batch",
    response_model=BatchURLScanResponse,
    responses={
        400: {"model": ErrorEnvelope, "description": "Batch size exceeded configured maximum."},
        413: {"model": ErrorEnvelope, "description": "Request payload exceeded maximum allowed byte size."},
        422: {"model": ErrorEnvelope, "description": "Request JSON failed schema validation."},
        429: {"model": ErrorEnvelope, "description": "Process-local rate limit exceeded."},
    },
    summary="Bounded-batch URL scan (max 20 offline; max 5 when live checks enabled)",
    description=(
        "Scans a bounded list of URLs in input order (max 20 strictly offline; stricter max 5 "
        "when any opt-in live security check is requested). Each item receives an independent "
        "scan_id, verdict, and explanation so one malformed URL never aborts valid siblings. "
        "No scan history is retained on the server."
    ),
)
def scan_batch_urls(
    payload: BatchURLScanRequest,
    scan_service: Annotated[ScanService, Depends(get_scan_service)],
) -> BatchURLScanResponse:
    return scan_service.scan_batch(
        payload.urls,
        live_checks=payload.live_checks,
        third_party_url_sharing_consent=payload.third_party_url_sharing_consent,
    )
