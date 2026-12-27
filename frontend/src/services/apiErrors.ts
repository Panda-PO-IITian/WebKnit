/**
 * Structured error normalization matching WebKnit FastAPI ErrorEnvelope responses.
 */

export interface BackendErrorBody {
  code: string;
  message: string;
  request_id?: string | null;
  timestamp_utc?: string;
  details?: Record<string, unknown>;
}

export interface BackendErrorEnvelope {
  error: BackendErrorBody;
}

export type ApiErrorKind =
  | "validation"
  | "payload_too_large"
  | "rate_limited"
  | "service_unavailable"
  | "server_error"
  | "network"
  | "timeout"
  | "aborted"
  | "unknown";

export class WebKnitApiError extends Error {
  readonly kind: ApiErrorKind;
  readonly statusCode: number | null;
  readonly code: string;
  readonly requestId: string | null;
  readonly retryAfterSeconds: number | null;
  readonly details: Record<string, unknown>;

  constructor(params: {
    message: string;
    kind: ApiErrorKind;
    statusCode?: number | null;
    code?: string;
    requestId?: string | null;
    retryAfterSeconds?: number | null;
    details?: Record<string, unknown>;
  }) {
    super(params.message);
    this.name = "WebKnitApiError";
    this.kind = params.kind;
    this.statusCode = params.statusCode ?? null;
    this.code = params.code ?? "API_ERROR";
    this.requestId = params.requestId ?? null;
    this.retryAfterSeconds = params.retryAfterSeconds ?? null;
    this.details = params.details ?? {};
  }
}

export function isAbortError(error: unknown): boolean {
  if (error instanceof WebKnitApiError) {
    return error.kind === "aborted";
  }
  return error instanceof DOMException && error.name === "AbortError";
}

function classifyHttpStatus(status: number): ApiErrorKind {
  if (status === 400 || status === 422) return "validation";
  if (status === 413) return "payload_too_large";
  if (status === 429) return "rate_limited";
  if (status === 503) return "service_unavailable";
  if (status >= 500) return "server_error";
  return "unknown";
}

function fallbackStatusMessage(status: number, retryAfter: number | null): string {
  switch (status) {
    case 400:
    case 422:
      return "WebKnit could not accept this request. Check the web address format and try again.";
    case 413:
      return "The request payload exceeded WebKnit's maximum allowed size.";
    case 429:
      return retryAfter
        ? `Too many scan requests were sent in a short time. Please wait about ${retryAfter} seconds and try again.`
        : "Too many scan requests were sent in a short time. Please wait a moment and try again.";
    case 503:
      return "A required WebKnit backend service is temporarily unavailable. Please retry shortly.";
    default:
      return status >= 500
        ? "WebKnit encountered an unexpected server issue while processing your request."
        : `Request could not be completed (HTTP ${status}).`;
  }
}

export async function parseApiErrorResponse(response: Response): Promise<WebKnitApiError> {
  const retryHeader = response.headers.get("retry-after");
  const parsedRetry = retryHeader ? Number.parseInt(retryHeader, 10) : NaN;
  const retryAfter = Number.isFinite(parsedRetry) && parsedRetry > 0 ? parsedRetry : null;
  const kind = classifyHttpStatus(response.status);

  try {
    const data = (await response.json()) as Partial<BackendErrorEnvelope>;
    if (data && typeof data === "object" && data.error && typeof data.error.message === "string") {
      // Never leak raw server tracebacks into UI copy
      const safeMessage = data.error.message.includes("Traceback")
        ? fallbackStatusMessage(response.status, retryAfter)
        : data.error.message;

      return new WebKnitApiError({
        message: safeMessage,
        kind,
        statusCode: response.status,
        code: data.error.code || `HTTP_${response.status}`,
        requestId: data.error.request_id ?? null,
        retryAfterSeconds: retryAfter,
        details: data.error.details ?? {},
      });
    }
  } catch {
    // Response body was not JSON; use safe generic message below.
  }

  return new WebKnitApiError({
    message: fallbackStatusMessage(response.status, retryAfter),
    kind,
    statusCode: response.status,
    code: `HTTP_${response.status}`,
    retryAfterSeconds: retryAfter,
  });
}

export function toFriendlyErrorMessage(error: unknown): string {
  if (error instanceof WebKnitApiError) {
    return error.message;
  }
  if (error instanceof Error && error.message) {
    return error.message;
  }
  return "An unexpected issue prevented WebKnit from completing this scan.";
}
