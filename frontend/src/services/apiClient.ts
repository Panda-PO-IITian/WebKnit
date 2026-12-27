/**
 * Central typed HTTP client for the WebKnit FastAPI backend.
 * Supports safe AbortSignal cancellation, request timeouts, and structured error mapping.
 */

import { env } from "../config/environment";
import { parseApiErrorResponse, WebKnitApiError } from "./apiErrors";

export interface RequestOptions {
  method?: "GET" | "POST";
  body?: unknown;
  signal?: AbortSignal;
  timeoutMs?: number;
}

function buildUrl(path: string): string {
  const normalizedPath = path.startsWith("/") ? path : `/${path}`;
  return `${env.apiBaseUrl}${normalizedPath}`;
}

export async function apiRequest<TResponse>(
  path: string,
  options: RequestOptions = {},
): Promise<TResponse> {
  const { method = "GET", body, signal, timeoutMs = env.requestTimeoutMs } = options;

  const controller = new AbortController();
  let timedOut = false;

  const handleExternalAbort = (): void => {
    controller.abort();
  };

  if (signal) {
    if (signal.aborted) {
      throw new WebKnitApiError({
        message: "Scan cancelled.",
        kind: "aborted",
        code: "REQUEST_ABORTED",
      });
    }
    signal.addEventListener("abort", handleExternalAbort, { once: true });
  }

  const timer = window.setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, timeoutMs);

  try {
    const headers: Record<string, string> = {
      Accept: "application/json",
    };
    if (body !== undefined) {
      headers["Content-Type"] = "application/json";
    }

    const response = await fetch(buildUrl(path), {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
      signal: controller.signal,
      credentials: "omit",
    });

    if (!response.ok) {
      throw await parseApiErrorResponse(response);
    }

    return (await response.json()) as TResponse;
  } catch (error) {
    if (error instanceof WebKnitApiError) {
      throw error;
    }

    if (error instanceof DOMException && error.name === "TimeoutError") {
      throw new WebKnitApiError({
        message:
          "The scan took longer than expected and timed out. Check your connection or retry with fewer live checks.",
        kind: "timeout",
        code: "CLIENT_TIMEOUT",
      });
    }

    if (error instanceof DOMException && error.name === "AbortError") {
      if (timedOut) {
        throw new WebKnitApiError({
          message:
            "The scan took longer than expected and timed out. Check your connection or retry with fewer live checks.",
          kind: "timeout",
          code: "CLIENT_TIMEOUT",
        });
      }
      throw new WebKnitApiError({
        message: "Scan cancelled.",
        kind: "aborted",
        code: "REQUEST_ABORTED",
      });
    }

    throw new WebKnitApiError({
      message:
        "Could not reach the WebKnit scanning service. Make sure the backend API is running and accessible.",
      kind: "network",
      code: "NETWORK_ERROR",
    });
  } finally {
    window.clearTimeout(timer);
    if (signal) {
      signal.removeEventListener("abort", handleExternalAbort);
    }
  }
}
