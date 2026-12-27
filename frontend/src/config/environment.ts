/**
 * Runtime frontend environment configuration driven by Vite env variables.
 * Never hardcode API secrets, credentials, or machine-specific paths here.
 */

export interface FrontendEnvironment {
  readonly apiBaseUrl: string;
  readonly requestTimeoutMs: number;
  readonly batchRequestTimeoutMs: number;
}

function resolveApiBaseUrl(): string {
  const configured = import.meta.env.VITE_API_BASE_URL;
  if (typeof configured === "string" && configured.trim().length > 0) {
    return configured.trim().replace(/\/+$/, "");
  }
  // When running locally on Vite dev/preview without a reverse proxy, default to local FastAPI.
  if (typeof window !== "undefined") {
    const { hostname, port } = window.location;
    const isLocalHost = hostname === "127.0.0.1" || hostname === "localhost";
    if (isLocalHost && (port === "5173" || port === "4173")) {
      return "http://127.0.0.1:8000";
    }
  }
  // Behind a reverse proxy in production, fall back to same-origin relative /api paths.
  return "";
}

function resolveTimeoutMs(fallbackMs: number): number {
  const raw = import.meta.env.VITE_REQUEST_TIMEOUT_MS;
  if (typeof raw === "string" && raw.trim().length > 0) {
    const parsed = Number(raw);
    if (Number.isFinite(parsed) && parsed >= 5_000 && parsed <= 120_000) {
      return parsed;
    }
  }
  return fallbackMs;
}

export const env: FrontendEnvironment = {
  apiBaseUrl: resolveApiBaseUrl(),
  requestTimeoutMs: resolveTimeoutMs(20_000),
  batchRequestTimeoutMs: resolveTimeoutMs(60_000),
};
