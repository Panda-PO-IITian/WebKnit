"""Read-only Researcher Dashboard API endpoints serving precomputed Blocks 2–5 outputs."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Query

from backend.app.dependencies.services import get_research_service
from backend.app.schemas.common import ErrorEnvelope
from backend.app.schemas.research import (
    ResearchClusteringResponse,
    ResearchDatasetResponse,
    ResearchExplainabilityResponse,
    ResearchMetricsResponse,
    ResearchModelsResponse,
    ResearchOverviewResponse,
    ResearchPCAResponse,
    ResearchRegressionResponse,
)
from backend.app.services.research_service import ResearchService

router = APIRouter(prefix="/research", tags=["Researcher Dashboard (Read-Only)"])

_UNAVAILABLE_RESPONSE = {
    503: {
        "model": ErrorEnvelope,
        "description": "One or more required precomputed research artifacts are missing or invalid.",
    }
}


@router.get(
    "/overview",
    response_model=ResearchOverviewResponse,
    responses=_UNAVAILABLE_RESPONSE,
    summary="Overall WebKnit research summary",
    description=(
        "Serves precomputed high-level counts and key benchmark metrics across Blocks 2–5 "
        "(datasets, six trained classifiers, provisional champion performance, and domain registries)."
    ),
)
def get_research_overview(
    research_service: Annotated[ResearchService, Depends(get_research_service)],
) -> ResearchOverviewResponse:
    return research_service.get_overview()


@router.get(
    "/dataset",
    response_model=ResearchDatasetResponse,
    responses=_UNAVAILABLE_RESPONSE,
    summary="Dataset catalog, quality audit, and source lineage",
    description=(
        "Serves precomputed Block 2 dataset provenance, quality audit findings, conflict "
        "summaries, and cross-source lineage without loading raw Parquet corpora."
    ),
)
def get_research_dataset(
    research_service: Annotated[ResearchService, Depends(get_research_service)],
) -> ResearchDatasetResponse:
    return research_service.get_dataset_summary()


@router.get(
    "/models",
    response_model=ResearchModelsResponse,
    responses=_UNAVAILABLE_RESPONSE,
    summary="Six-model classification comparison and tuning metadata",
    description=(
        "Serves precomputed Block 3 validation, held-out test, external URL-Phish V2 benchmark, "
        "baseline, and hyperparameter-tuning summaries for all six traditional ML classifiers."
    ),
)
def get_research_models(
    research_service: Annotated[ResearchService, Depends(get_research_service)],
) -> ResearchModelsResponse:
    return research_service.get_models_comparison()


@router.get(
    "/metrics",
    response_model=ResearchMetricsResponse,
    responses={
        400: {"model": ErrorEnvelope, "description": "Unsupported model name filter."},
        **_UNAVAILABLE_RESPONSE,
    },
    summary="Detailed classification evaluation metrics (calibration, thresholds, subgroups)",
    description=(
        "Serves precomputed calibration diagnostics, threshold sweep tables, subgroup metrics, "
        "and external unseen-domain benchmark evaluations, optionally filtered to one classifier."
    ),
)
def get_research_metrics(
    research_service: Annotated[ResearchService, Depends(get_research_service)],
    model: Annotated[
        str | None,
        Query(
            description=(
                "Optional classifier filter: logistic_regression, decision_tree, random_forest, "
                "knn, naive_bayes, or svm."
            ),
        ),
    ] = None,
) -> ResearchMetricsResponse:
    return research_service.get_metrics(model_filter=model)


@router.get(
    "/pca",
    response_model=ResearchPCAResponse,
    responses=_UNAVAILABLE_RESPONSE,
    summary="PCA dimensionality-reduction research results (research-only)",
    description=(
        "Serves precomputed Block 4 training-only PCA variance spectra, top component loadings, "
        "and original-vs-PCA classifier comparisons. Never connected to live URL inference."
    ),
)
def get_research_pca(
    research_service: Annotated[ResearchService, Depends(get_research_service)],
) -> ResearchPCAResponse:
    return research_service.get_pca()


@router.get(
    "/clustering",
    response_model=ResearchClusteringResponse,
    responses=_UNAVAILABLE_RESPONSE,
    summary="Unsupervised K-Means and DBSCAN clustering results (research-only)",
    description=(
        "Serves precomputed Block 4 unsupervised domain-aware K-Means and resource-bounded "
        "DBSCAN cluster diagnostics. Never connected to live URL inference."
    ),
)
def get_research_clustering(
    research_service: Annotated[ResearchService, Depends(get_research_service)],
) -> ResearchClusteringResponse:
    return research_service.get_clustering()


@router.get(
    "/regression",
    response_model=ResearchRegressionResponse,
    responses=_UNAVAILABLE_RESPONSE,
    summary="Supplementary UCI RT-IoT2022 regression study results (separate from phishing)",
    description=(
        "Serves precomputed Block 4 supplementary network-flow duration regression outputs "
        "on UCI RT-IoT2022 (ID 942), explicitly preserving its separation from phishing detection "
        "and its id.orig_p port-grouping heuristic limitation."
    ),
)
def get_research_regression(
    research_service: Annotated[ResearchService, Depends(get_research_service)],
) -> ResearchRegressionResponse:
    return research_service.get_regression()


@router.get(
    "/explainability",
    response_model=ResearchExplainabilityResponse,
    responses={
        400: {"model": ErrorEnvelope, "description": "Invalid split or error_type filter."},
        **_UNAVAILABLE_RESPONSE,
    },
    summary="Feature importance, feature quality summary, and bounded error-analysis samples",
    description=(
        "Serves precomputed Block 3 feature importances, feature-quality audit highlights, "
        "error category breakdowns, and bounded paginated defanged error samples."
    ),
)
def get_research_explainability(
    research_service: Annotated[ResearchService, Depends(get_research_service)],
    split: Annotated[
        str,
        Query(description="Error sample split ('test' or 'validation')."),
    ] = "test",
    error_type: Annotated[
        str | None,
        Query(description="Optional filter ('fp', 'fn', 'false_positive', or 'false_negative')."),
    ] = None,
    page: Annotated[int, Query(ge=1, description="1-based pagination index.")] = 1,
    page_size: Annotated[
        int,
        Query(ge=1, le=50, description="Bounded page size (1–50 rows max per request)."),
    ] = 10,
) -> ResearchExplainabilityResponse:
    return research_service.get_explainability(
        split=split,
        error_type=error_type,
        page=page,
        page_size=page_size,
    )
