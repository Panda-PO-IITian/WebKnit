/**
 * Typed API calls for WebKnit single scan, batch scan, health, and capabilities endpoints.
 */

import { env } from "../../../config/environment";
import { apiRequest } from "../../../services/apiClient";
import type {
  BatchURLScanRequest,
  BatchURLScanResponse,
  CapabilitiesResponse,
  HealthResponse,
  URLScanRequest,
  URLScanResponse,
} from "../schemas/scanTypes";

export function scanSingleUrl(
  payload: URLScanRequest,
  signal?: AbortSignal,
): Promise<URLScanResponse> {
  return apiRequest<URLScanResponse>("/api/v1/scan", {
    method: "POST",
    body: payload,
    signal,
    timeoutMs: env.requestTimeoutMs,
  });
}

export function scanBatchUrls(
  payload: BatchURLScanRequest,
  signal?: AbortSignal,
): Promise<BatchURLScanResponse> {
  return apiRequest<BatchURLScanResponse>("/api/v1/scan/batch", {
    method: "POST",
    body: payload,
    signal,
    timeoutMs: env.batchRequestTimeoutMs,
  });
}

export function fetchCapabilities(signal?: AbortSignal): Promise<CapabilitiesResponse> {
  return apiRequest<CapabilitiesResponse>("/api/v1/capabilities", {
    method: "GET",
    signal,
    timeoutMs: 20_000,
  });
}

export function fetchHealth(signal?: AbortSignal): Promise<HealthResponse> {
  return apiRequest<HealthResponse>("/api/v1/health", {
    method: "GET",
    signal,
    timeoutMs: 5_000,
  });
}
