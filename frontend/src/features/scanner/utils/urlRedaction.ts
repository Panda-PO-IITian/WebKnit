/**
 * Privacy-preserving sensitive URL detection and redaction for browser-local history.
 *
 * Rules:
 *  - Mirrors the backend privacy gate parameter list so the UI can warn users BEFORE
 *    submitting an external threat-intelligence lookup.
 *  - Never persists credentials, tokens, session IDs, reset codes, JWTs, or emails in
 *    localStorage scan history.
 *  - Marks sanitized history entries so the UI never silently rescans an altered URL
 *    as if it were identical to the original input.
 */

const SENSITIVE_PARAM_EXACT = new Set([
  "token",
  "access_token",
  "refresh_token",
  "id_token",
  "auth_token",
  "csrf",
  "csrf_token",
  "xsrf",
  "session",
  "sessionid",
  "session_id",
  "sid",
  "phpsessid",
  "jsessionid",
  "password",
  "passwd",
  "pwd",
  "pass",
  "secret",
  "client_secret",
  "api_key",
  "apikey",
  "key",
  "auth",
  "authorization",
  "bearer",
  "jwt",
  "email",
  "mail",
  "user_email",
  "reset",
  "reset_token",
  "recovery_token",
  "otp",
  "pin",
  "ssn",
  "code",
  "oauth_token",
  "signature",
  "sig",
  "x-amz-security-token",
  "x-amz-signature",
  "x-amz-credential",
]);

const SENSITIVE_PARAM_SUBSTRINGS = [
  "token",
  "secret",
  "passwd",
  "password",
  "session",
  "apikey",
  "api_key",
  "credential",
  "auth",
  "reset",
  "email",
  "private_key",
  "jwt",
];

const JWT_VALUE_RE = /^eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{3,}$/;
const EMAIL_VALUE_RE = /^[^@\s]+@[^@\s]+\.[^@\s]+$/;

function parseBestEffortUrl(rawUrl: string): URL | null {
  const trimmed = rawUrl.trim();
  if (!trimmed) return null;
  try {
    return new URL(trimmed);
  } catch {
    if (!trimmed.includes("://") && !/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed)) {
      try {
        return new URL(`https://${trimmed}`);
      } catch {
        return null;
      }
    }
    return null;
  }
}

function isSensitiveParam(name: string, value: string): boolean {
  const norm = name.trim().toLowerCase();
  if (!norm) return false;
  if (SENSITIVE_PARAM_EXACT.has(norm)) return true;
  if (SENSITIVE_PARAM_SUBSTRINGS.some((sub) => norm.includes(sub))) return true;
  const trimmedVal = value.trim();
  if (trimmedVal && (JWT_VALUE_RE.test(trimmedVal) || EMAIL_VALUE_RE.test(trimmedVal))) {
    return true;
  }
  return false;
}

export function detectSensitiveUrlParameters(rawUrl: string): string[] {
  const parsed = parseBestEffortUrl(rawUrl);
  if (!parsed) return [];

  const found = new Set<string>();
  if (parsed.username || parsed.password) {
    found.add("url_userinfo_credentials");
  }

  for (const [key, value] of parsed.searchParams.entries()) {
    if (isSensitiveParam(key, value)) {
      found.add(key.trim().toLowerCase());
    }
  }

  return Array.from(found).sort();
}

export interface RedactedUrlResult {
  displayUrl: string;
  hostname: string;
  isSanitized: boolean;
  redactedParameters: string[];
}

/**
 * Produce a safe, redacted URL string suitable for browser localStorage history.
 * Removes embedded userinfo credentials and replaces sensitive query values with [REDACTED].
 */
export function redactUrlForHistory(rawUrl: string): RedactedUrlResult {
  const trimmed = rawUrl.trim();
  const parsed = parseBestEffortUrl(trimmed);
  if (!parsed) {
    return {
      displayUrl: trimmed.slice(0, 120),
      hostname: "unknown",
      isSanitized: false,
      redactedParameters: [],
    };
  }

  const hadExplicitScheme = trimmed.includes("://");
  const redactedParams: string[] = [];
  let sanitized = false;

  if (parsed.username || parsed.password) {
    sanitized = true;
    redactedParams.push("url_userinfo_credentials");
    parsed.username = "";
    parsed.password = "";
  }

  const rebuiltParams: string[] = [];
  for (const [key, value] of parsed.searchParams.entries()) {
    if (isSensitiveParam(key, value)) {
      sanitized = true;
      const lowerKey = key.trim().toLowerCase();
      if (!redactedParams.includes(lowerKey)) {
        redactedParams.push(lowerKey);
      }
      rebuiltParams.push(`${encodeURIComponent(key)}=[REDACTED]`);
    } else {
      rebuiltParams.push(`${encodeURIComponent(key)}=${encodeURIComponent(value)}`);
    }
  }

  // Strip fragment from stored display URL for hygiene
  const schemePrefix = hadExplicitScheme ? `${parsed.protocol}//` : "";
  const hostPort = parsed.port ? `${parsed.hostname}:${parsed.port}` : parsed.hostname;
  const querySuffix = rebuiltParams.length > 0 ? `?${rebuiltParams.join("&")}` : "";
  const pathPart = parsed.pathname === "/" && !trimmed.endsWith("/") && !querySuffix ? "" : parsed.pathname;

  return {
    displayUrl: `${schemePrefix}${hostPort}${pathPart}${querySuffix}`,
    hostname: parsed.hostname || "unknown",
    isSanitized: sanitized,
    redactedParameters: redactedParams.sort(),
  };
}

/**
 * Strip sensitive query values from a saved URLScanResponse snapshot before localStorage persistence.
 */
export function sanitizeScanSnapshotForStorage<
  T extends { submitted_url: string; normalized_url: string | null },
>(snapshot: T): T {
  const redSub = redactUrlForHistory(snapshot.submitted_url);
  const redNorm = snapshot.normalized_url ? redactUrlForHistory(snapshot.normalized_url) : null;
  if (!redSub.isSanitized && (!redNorm || !redNorm.isSanitized)) {
    return snapshot;
  }
  return {
    ...snapshot,
    submitted_url: redSub.displayUrl,
    normalized_url: redNorm ? redNorm.displayUrl : snapshot.normalized_url,
  };
}
