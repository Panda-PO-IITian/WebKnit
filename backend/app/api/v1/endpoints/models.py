"""Read-only current provisional production model metadata endpoint."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, status
from fastapi.responses import JSONResponse

from backend.app.dependencies.services import get_inference_service
from backend.app.schemas.models import CurrentModelResponse
from backend.app.services.inference_service import InferenceService

router = APIRouter(tags=["Model Metadata"])


@router.get(
    "/models/current",
    response_model=CurrentModelResponse,
    responses={
        200: {"model": CurrentModelResponse, "description": "Provisional production model verified and ready."},
        503: {
            "model": CurrentModelResponse,
            "description": "Provisional production model missing or failed SHA-256 integrity verification.",
        },
    },
    summary="Get active provisional production model metadata",
    description=(
        "Returns safe public provenance, locked threshold, calibration status, and known "
        "limitations (including the 30.35% external URL-Phish V2 benchmark FPR) for WebKnit's "
        "provisional Random Forest candidate. Never exposes local filesystem paths or permits "
        "model modification."
    ),
)
def get_current_model(
    inference_service: Annotated[InferenceService, Depends(get_inference_service)],
) -> JSONResponse:
    metadata = inference_service.get_current_model_metadata()
    http_code = status.HTTP_200_OK if metadata.status == "ready" else status.HTTP_503_SERVICE_UNAVAILABLE
    return JSONResponse(status_code=http_code, content=metadata.model_dump(mode="json"))
