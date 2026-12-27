/**
 * Read-only Researcher Dashboard API service reusing WebKnit's central apiClient.ts.
 * Never mutates backend state, starts training jobs, or triggers external checks.
 */

import { apiRequest } from "../../../services/apiClient";
import type {
  BrandListResponse,
  CurrentModelResponse,
  ResearchClusteringResponse,
  ResearchDatasetResponse,
  ResearchExplainabilityResponse,
  ResearchMetricsResponse,
  ResearchModelsResponse,
  ResearchOverviewResponse,
  ResearchPCAResponse,
  ResearchRegressionResponse,
} from "../schemas/researchTypes";

export function fetchResearchOverview(signal?: AbortSignal): Promise<ResearchOverviewResponse> {
  return apiRequest<ResearchOverviewResponse>("/api/v1/research/overview", { signal });
}

export function fetchResearchDataset(signal?: AbortSignal): Promise<ResearchDatasetResponse> {
  return apiRequest<ResearchDatasetResponse>("/api/v1/research/dataset", { signal });
}

export function fetchResearchModels(signal?: AbortSignal): Promise<ResearchModelsResponse> {
  return apiRequest<ResearchModelsResponse>("/api/v1/research/models", { signal });
}

export function fetchResearchMetrics(
  model?: string | null,
  signal?: AbortSignal,
): Promise<ResearchMetricsResponse> {
  const qs = model ? `?model=${encodeURIComponent(model)}` : "";
  return apiRequest<ResearchMetricsResponse>(`/api/v1/research/metrics${qs}`, { signal });
}

export function fetchResearchPca(signal?: AbortSignal): Promise<ResearchPCAResponse> {
  return apiRequest<ResearchPCAResponse>("/api/v1/research/pca", { signal });
}

export function fetchResearchClustering(signal?: AbortSignal): Promise<ResearchClusteringResponse> {
  return apiRequest<ResearchClusteringResponse>("/api/v1/research/clustering", { signal });
}

export function fetchResearchRegression(signal?: AbortSignal): Promise<ResearchRegressionResponse> {
  return apiRequest<ResearchRegressionResponse>("/api/v1/research/regression", { signal });
}

export interface ExplainabilityQueryParams {
  split?: "test" | "validation";
  error_type?: "fp" | "fn" | "false_positive" | "false_negative" | null;
  page?: number;
  page_size?: number;
}

export function fetchResearchExplainability(
  params: ExplainabilityQueryParams = {},
  signal?: AbortSignal,
): Promise<ResearchExplainabilityResponse> {
  const query = new URLSearchParams();
  query.set("split", params.split ?? "test");
  if (params.error_type) {
    query.set("error_type", params.error_type);
  }
  query.set("page", String(params.page ?? 1));
  query.set("page_size", String(params.page_size ?? 10));
  return apiRequest<ResearchExplainabilityResponse>(
    `/api/v1/research/explainability?${query.toString()}`,
    { signal },
  );
}

export function fetchVerifiedBrands(
  page = 1,
  pageSize = 100,
  signal?: AbortSignal,
): Promise<BrandListResponse> {
  return apiRequest<BrandListResponse>(
    `/api/v1/brands?page=${page}&page_size=${pageSize}`,
    { signal },
  );
}

export function fetchCurrentModel(signal?: AbortSignal): Promise<CurrentModelResponse> {
  return apiRequest<CurrentModelResponse>("/api/v1/models/current", { signal });
}
