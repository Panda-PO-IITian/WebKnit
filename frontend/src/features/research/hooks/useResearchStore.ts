/**
 * Cached per-endpoint state hook for the WebKnit Researcher Dashboard.
 *
 * Guarantees:
 *  - Avoids redundant re-fetching when switching between dashboard sections.
 *  - Isolates endpoint failures so one unavailable/503 section never breaks the rest.
 *  - Supports manual retry per endpoint and paginated error-sample querying.
 */

import { useCallback, useRef, useState } from "react";
import { isAbortError, WebKnitApiError } from "../../../services/apiErrors";
import {
  fetchCurrentModel,
  fetchResearchClustering,
  fetchResearchDataset,
  fetchResearchExplainability,
  fetchResearchMetrics,
  fetchResearchModels,
  fetchResearchOverview,
  fetchResearchPca,
  fetchResearchRegression,
  fetchVerifiedBrands,
  type ExplainabilityQueryParams,
} from "../api/researchApi";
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

export type LoadStatus = "idle" | "loading" | "success" | "error";

export interface ResourceSlice<T> {
  status: LoadStatus;
  data: T | null;
  error: WebKnitApiError | null;
}

export interface ResearchStoreState {
  overview: ResourceSlice<ResearchOverviewResponse>;
  dataset: ResourceSlice<ResearchDatasetResponse>;
  models: ResourceSlice<ResearchModelsResponse>;
  metrics: ResourceSlice<ResearchMetricsResponse>;
  pca: ResourceSlice<ResearchPCAResponse>;
  clustering: ResourceSlice<ResearchClusteringResponse>;
  regression: ResourceSlice<ResearchRegressionResponse>;
  explainability: ResourceSlice<ResearchExplainabilityResponse>;
  brands: ResourceSlice<BrandListResponse>;
  currentModel: ResourceSlice<CurrentModelResponse>;
}

export type ResearchResourceKey = keyof ResearchStoreState;

function idleSlice<T>(): ResourceSlice<T> {
  return { status: "idle", data: null, error: null };
}

function normalizeError(err: unknown, fallbackMsg: string): WebKnitApiError {
  if (err instanceof WebKnitApiError) return err;
  return new WebKnitApiError({
    message: fallbackMsg,
    kind: "unknown",
  });
}

export function useResearchStore() {
  const [state, setState] = useState<ResearchStoreState>(() => ({
    overview: idleSlice(),
    dataset: idleSlice(),
    models: idleSlice(),
    metrics: idleSlice(),
    pca: idleSlice(),
    clustering: idleSlice(),
    regression: idleSlice(),
    explainability: idleSlice(),
    brands: idleSlice(),
    currentModel: idleSlice(),
  }));

  // Track in-flight or completed resources without stale closure races
  const statusRef = useRef<Record<ResearchResourceKey, LoadStatus>>({
    overview: "idle",
    dataset: "idle",
    models: "idle",
    metrics: "idle",
    pca: "idle",
    clustering: "idle",
    regression: "idle",
    explainability: "idle",
    brands: "idle",
    currentModel: "idle",
  });

  const loadResource = useCallback(
    async (key: ResearchResourceKey, force = false) => {
      const current = statusRef.current[key];
      if (!force && (current === "loading" || current === "success")) {
        return;
      }

      statusRef.current[key] = "loading";
      setState((prev) => ({
        ...prev,
        [key]: { ...prev[key], status: "loading", error: null },
      }));

      try {
        let result: unknown;
        switch (key) {
          case "overview":
            result = await fetchResearchOverview();
            break;
          case "dataset":
            result = await fetchResearchDataset();
            break;
          case "models":
            result = await fetchResearchModels();
            break;
          case "metrics":
            result = await fetchResearchMetrics();
            break;
          case "pca":
            result = await fetchResearchPca();
            break;
          case "clustering":
            result = await fetchResearchClustering();
            break;
          case "regression":
            result = await fetchResearchRegression();
            break;
          case "explainability":
            result = await fetchResearchExplainability({ split: "test", page: 1, page_size: 10 });
            break;
          case "brands":
            result = await fetchVerifiedBrands(1, 100);
            break;
          case "currentModel":
            result = await fetchCurrentModel();
            break;
        }

        statusRef.current[key] = "success";
        setState((prev) => ({
          ...prev,
          [key]: { status: "success", data: result, error: null },
        }));
      } catch (err) {
        if (isAbortError(err)) return;
        statusRef.current[key] = "error";
        const normalized = normalizeError(
          err,
          `Could not load ${key} research data from the WebKnit API.`,
        );
        setState((prev) => ({
          ...prev,
          [key]: { status: "error", data: prev[key].data, error: normalized },
        }));
      }
    },
    [],
  );

  const ensureLoaded = useCallback(
    (keys: ResearchResourceKey[]) => {
      for (const k of keys) {
        void loadResource(k, false);
      }
    },
    [loadResource],
  );

  const retry = useCallback(
    (key: ResearchResourceKey) => {
      void loadResource(key, true);
    },
    [loadResource],
  );

  const loadExplainabilityPage = useCallback(async (params: ExplainabilityQueryParams) => {
    setState((prev) => ({
      ...prev,
      explainability: { ...prev.explainability, status: "loading", error: null },
    }));
    statusRef.current.explainability = "loading";
    try {
      const data = await fetchResearchExplainability(params);
      statusRef.current.explainability = "success";
      setState((prev) => ({
        ...prev,
        explainability: { status: "success", data, error: null },
      }));
    } catch (err) {
      if (isAbortError(err)) return;
      statusRef.current.explainability = "error";
      setState((prev) => ({
        ...prev,
        explainability: {
          status: "error",
          data: prev.explainability.data,
          error: normalizeError(err, "Could not load error samples."),
        },
      }));
    }
  }, []);

  return {
    state,
    ensureLoaded,
    retry,
    loadExplainabilityPage,
  };
}
