/**
 * Presentation formatters and client-side URL pre-validation aligned with backend rules.
 *
 * Invariants:
 *  - NEVER alters or prepends schemes onto user input before sending to backend.
 *  - NEVER invents or overrides backend verdicts.
 *  - Preserves distinct provider threat categories (malware_distribution != phishing).
 *  - Distinguishes negative, unavailable, not_requested, inconclusive, and error states.
 */

import type {
  EvidenceDirection,
  EvidenceSourceType,
  EvidenceStatus,
  FinalVerdictCode,
  LiveCheckOptions,
  URLScanResponse,
} from "../schemas/scanTypes";

const FORBIDDEN_SCHEMES = new Set([
  "javascript",
  "data",
  "file",
  "vbscript",
  "blob",
  "about",
  "mailto",
  "tel",
  "ftp",
  "ftps",
  "gopher",
  "ws",
  "wss",
  "ssh",
  "chrome",
  "view-source",
]);

const EXPLICIT_SCHEME_RE = /^([a-zA-Z][a-zA-Z0-9+.-]*):(.*)$/s;
const CTRL_OR_WS_RE = /[\s\x00-\x1f\x7f]/;

/**
 * Lightweight pre-submission validation strictly aligned with backend `validate_submitted_url`.
 * Backend remains the final authority. Returns an error message or `null` if valid to send.
 */
export function validateUrlClientSide(rawUrl: string, maxLength = 2048): string | null {
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    return "Enter a web address to scan (for example, https://example.com).";
  }
  if (trimmed.length > maxLength) {
    return `This web address is too long (maximum ${maxLength.toLocaleString()} characters).`;
  }
  if (CTRL_OR_WS_RE.test(trimmed)) {
    return "Web addresses cannot contain spaces or control characters.";
  }

  if (trimmed.includes("://")) {
    const scheme = trimmed.split("://", 1)[0].toLowerCase();
    if (scheme !== "http" && scheme !== "https") {
      return `Unsupported scheme "${scheme}://". WebKnit only scans HTTP and HTTPS web addresses.`;
    }
  } else {
    const match = EXPLICIT_SCHEME_RE.exec(trimmed);
    if (match) {
      const prefix = match[1].toLowerCase();
      const remainder = match[2];
      const looksLikeHostPort = prefix.includes(".") && /^\d{1,5}(?:[/?#]|$)/.test(remainder);
      if (FORBIDDEN_SCHEMES.has(prefix) || (!looksLikeHostPort && !prefix.includes("."))) {
        return `Unsupported scheme "${prefix}:". WebKnit only scans HTTP and HTTPS web addresses.`;
      }
    }
  }
  return null;
}

export function anyLiveCheckEnabled(options: LiveCheckOptions): boolean {
  return (
    options.dns ||
    options.rdap ||
    options.tls ||
    options.redirect_analysis ||
    options.live_page_inspection ||
    options.threat_intelligence
  );
}

export interface VerdictVisualMeta {
  shortBadge: string;
  tone: "danger" | "suspicious" | "warning" | "success" | "neutral";
  ariaLabel: string;
}

export const VERDICT_META: Record<FinalVerdictCode, VerdictVisualMeta> = {
  likely_malicious: {
    shortBadge: "Likely Malicious",
    tone: "danger",
    ariaLabel: "Verdict: Likely malicious",
  },
  suspicious: {
    shortBadge: "Suspicious",
    tone: "suspicious",
    ariaLabel: "Verdict: Suspicious signs detected",
  },
  mixed_signals: {
    shortBadge: "Mixed Signals",
    tone: "warning",
    ariaLabel: "Verdict: Mixed concerning and reassuring signals",
  },
  no_strong_indicators: {
    shortBadge: "No Strong Indicators",
    tone: "success",
    ariaLabel: "Verdict: No strong threat indicators found",
  },
  insufficient_information: {
    shortBadge: "Insufficient Information",
    tone: "neutral",
    ariaLabel: "Verdict: Insufficient information to assess",
  },
  invalid_input: {
    shortBadge: "Invalid Address",
    tone: "neutral",
    ariaLabel: "Verdict: Invalid or unsupported web address",
  },
};

export function formatEvidenceSourceLabel(source: EvidenceSourceType): string {
  switch (source) {
    case "ml_classifier":
      return "URL-Pattern Model";
    case "domain_intelligence":
      return "Domain & Brand Check";
    case "url_structure":
      return "Address Structure";
    case "dns":
      return "DNS Analysis";
    case "rdap":
      return "Domain Registration (RDAP)";
    case "tls":
      return "TLS Certificate";
    case "redirect_analysis":
      return "Redirect Analysis";
    case "live_page_inspection":
      return "Static Page Inspection";
    case "threat_intelligence":
      return "External Threat Intelligence";
  }
}

export interface EvidenceStatusDisplay {
  label: string;
  meaning: string;
  tone: "danger" | "suspicious" | "warning" | "success" | "neutral" | "info";
}

export function formatEvidenceStatus(
  status: EvidenceStatus,
  direction?: EvidenceDirection,
): EvidenceStatusDisplay {
  switch (status) {
    case "positive":
      if (direction === "concerning") {
        return { label: "Warning found", meaning: "A concerning finding was detected", tone: "suspicious" };
      }
      if (direction === "reassuring") {
        return { label: "Verified / Reassuring", meaning: "A reassuring signal was observed", tone: "success" };
      }
      return { label: "Observed", meaning: "A neutral factual observation was recorded", tone: "info" };
    case "negative":
      return {
        label: "No issue found",
        meaning: "The check completed without finding the specified issue",
        tone: direction === "reassuring" ? "success" : "neutral",
      };
    case "inconclusive":
      return {
        label: "Inconclusive",
        meaning: "The check result was not conclusive",
        tone: "warning",
      };
    case "unavailable":
      return {
        label: "Unavailable",
        meaning: "The check could not be completed or is disabled on this server",
        tone: "neutral",
      };
    case "not_requested":
      return {
        label: "Not selected",
        meaning: "This optional check was not selected for this scan",
        tone: "neutral",
      };
    case "error":
      return {
        label: "Check error",
        meaning: "The check encountered an error and produced no evidence",
        tone: "warning",
      };
  }
}

export function formatThreatCategory(category: string | null | undefined): string {
  if (!category) return "Reported threat";
  switch (category.toLowerCase()) {
    case "malware_distribution":
      return "Malware distribution";
    case "malware":
      return "Malware";
    case "phishing":
      return "Phishing";
    case "social_engineering":
      return "Social engineering / phishing";
    case "unwanted_software":
      return "Unwanted software";
    default:
      return category.replace(/_/g, " ");
  }
}

export function formatReasonCodeTitle(reasonCode: string): string {
  const known: Record<string, string> = {
    ML_PHISHING_PATTERN_FLAG: "URL structure resembles phishing patterns",
    ML_LEGITIMATE_PATTERN_RESULT: "URL structure did not raise strong warning signs",
    ML_MODEL_UNAVAILABLE: "URL-pattern model unavailable",
    ML_MODEL_INTEGRITY_FAILED: "URL-pattern model disabled (integrity check)",
    ML_INFERENCE_ERROR: "URL-pattern analysis error",
    OFFICIAL_DOMAIN_EXACT_MATCH: "Main domain matches a verified organisation",
    OFFICIAL_DOMAIN_SUBDOMAIN_MATCH: "Subdomain belongs to a verified organisation",
    NO_VERIFIED_OFFICIAL_DOMAIN_MATCH: "Domain is not in WebKnit's verified brand registry",
    BRAND_WITH_SECURITY_KEYWORDS: "Possible brand imitation with account/security wording",
    DECEPTIVE_USERINFO_BRAND_SPOOF: "Deceptive '@' brand spoofing in address",
    OFFICIAL_DOMAIN_EMBEDDED_IN_HOSTNAME: "Official brand domain embedded inside unverified host",
    IDN_HOMOGLYPH_CONFUSABLE: "Lookalike non-Latin characters mimicking a known brand",
    HYPHENATED_BRAND_IMITATION: "Hyphenated brand imitation on unverified domain",
    BRAND_IN_DECEPTIVE_SUBDOMAIN: "Known brand placed in an unverified subdomain",
    BRAND_EMBEDDED_IN_REGISTRABLE_DOMAIN: "Brand name embedded in unverified domain",
    BRAND_EMBEDDED_IN_HOSTNAME: "Brand name embedded in unverified hostname",
    LOOKALIKE_CHAR_SUBSTITUTION: "Possible lookalike character substitution",
    LOOKALIKE_MISSING_CHAR: "Possible lookalike omitted letter",
    LOOKALIKE_REPEATED_CHAR: "Possible lookalike repeated letter",
    LOOKALIKE_TRANSPOSITION: "Possible lookalike swapped letters",
    LOOKALIKE_EDIT_DISTANCE: "Possible lookalike domain spelling",
    IDN_MIXED_SCRIPT_LABEL: "Mixed-alphabet characters inside domain label",
    BRAND_MENTION_IN_PATH: "Brand mentioned in page path (not impersonation)",
    BRAND_MENTION_IN_QUERY: "Brand mentioned in query parameters (not impersonation)",
    SHARED_HOSTING_USER_TENANT: "Hosted on a shared multi-tenant platform",
    OFFICIAL_SHARED_HOSTING_PROVIDER_ROOT: "Official shared-hosting provider domain",
    IP_ADDRESS_LITERAL_HOST: "Direct numeric IP address instead of domain name",
    URL_OBSERVED_AUTH_WORDING: "Sign-in or account wording observed in URL",
    TLS_CERTIFICATE_VALID: "Valid HTTPS certificate observed (not proof of safety)",
    TLS_HOSTNAME_MISMATCH: "HTTPS certificate does not match hostname",
    TLS_CERTIFICATE_EXPIRED: "HTTPS certificate has expired",
    TLS_SELF_SIGNED: "Self-signed HTTPS certificate",
    TLS_UNTRUSTED_CHAIN: "Untrusted HTTPS certificate chain",
    TLS_NOT_APPLICABLE: "Plain HTTP connection (no HTTPS certificate)",
    TLS_UNAVAILABLE: "TLS certificate check unavailable",
    TLS_ERROR: "TLS certificate check error",
    REDIRECT_CROSS_DOMAIN: "Redirects to a different domain",
    REDIRECT_HTTPS_DOWNGRADE: "Redirect downgrades HTTPS to unencrypted HTTP",
    REDIRECT_BLOCKED_RESTRICTED_TARGET: "Redirect to private/restricted target blocked",
    REDIRECT_LOOP_DETECTED: "Redirect loop detected",
    REDIRECT_UNAVAILABLE: "Redirect analysis unavailable",
    REDIRECT_ERROR: "Redirect analysis error",
    HTML_SUSPICIOUS_EXTERNAL_CREDENTIAL_FORM: "Password form submits to external domain",
    HTML_LOGIN_FORM_PRESENT: "Login/password form observed on same domain",
    HTML_STATIC_INSPECTED: "Bounded static HTML inspection completed",
    HTML_UNAVAILABLE: "Static HTML inspection unavailable",
    HTML_ERROR: "Static HTML inspection error",
    DNS_RECORDS_RESOLVED: "Public DNS records resolved",
    DNS_NXDOMAIN: "No active DNS records found (NXDOMAIN)",
    DNS_RESTRICTED_IP_BLOCKED: "Private/restricted IP blocked for safety",
    DNS_UNAVAILABLE: "DNS check unavailable",
    DNS_ERROR: "DNS check error",
    RDAP_RECENTLY_REGISTERED: "Domain registered recently (within 30 days)",
    RDAP_LONG_ESTABLISHED_DOMAIN: "Long-established domain registration",
    RDAP_ESTABLISHED_DOMAIN: "Domain registration age retrieved",
    RDAP_UNAVAILABLE: "RDAP domain registration unavailable",
    RDAP_ERROR: "RDAP domain registration error",
    THREAT_INTEL_PHISHING_MATCH: "Verified phishing match reported by external provider",
    THREAT_INTEL_MALWARE_MATCH: "Malware distribution reported by external provider",
    THREAT_INTEL_WEBRISK_MATCH: "Threat reported by Google Cloud Web Risk",
    THREAT_INTEL_NO_MATCH: "No known match found in checked provider",
    THREAT_INTEL_STALE_MATCH: "Older or unverified provider listing (not active confirmation)",
    THREAT_INTEL_CONSENT_REQUIRED: "External lookup skipped (third-party consent not granted)",
    THREAT_INTEL_PRIVACY_SKIPPED_SENSITIVE_URL: "External lookup skipped (sensitive URL parameters)",
    THREAT_INTEL_UNAVAILABLE: "External threat-intelligence lookup unavailable",
    THREAT_INTEL_ERROR: "External threat-intelligence lookup error",
  };
  if (known[reasonCode]) return known[reasonCode];
  return reasonCode
    .toLowerCase()
    .split("_")
    .map((word) => (word ? word[0].toUpperCase() + word.slice(1) : ""))
    .join(" ");
}

export function formatTimestamp(isoString: string | null | undefined): string {
  if (!isoString) return "—";
  const date = new Date(isoString);
  if (Number.isNaN(date.getTime())) return isoString;
  return new Intl.DateTimeFormat(undefined, {
    dateStyle: "medium",
    timeStyle: "short",
  }).format(date);
}

export function formatLatencyMs(ms: number | null | undefined): string {
  if (ms === null || ms === undefined || !Number.isFinite(ms)) return "—";
  if (ms < 1) return "< 1 ms";
  if (ms < 1000) return `${Math.round(ms)} ms`;
  return `${(ms / 1000).toFixed(2)} s`;
}

export function extractPrimaryHostname(response: URLScanResponse): string {
  const host =
    response.domain_evidence.domain_analysis?.unicode_hostname ||
    response.domain_evidence.domain_analysis?.ascii_hostname ||
    response.domain_evidence.domain_analysis?.cleaned_hostname;
  if (host) return host;
  try {
    return new URL(response.normalized_url || response.submitted_url).hostname;
  } catch {
    return response.submitted_url;
  }
}

export function buildCopyableSummary(response: URLScanResponse): string {
  const host = extractPrimaryHostname(response);
  return [
    `WebKnit Scan Summary`,
    `Host: ${host}`,
    `Assessment: ${response.final_assessment.verdict_label} (${response.final_assessment.verdict})`,
    `Mode: ${response.metadata.offline_analysis ? "Offline analysis" : "Offline + opt-in live checks"}`,
    `Checked at: ${response.checked_at_utc}`,
    ``,
    `Explanation:`,
    response.explanation.text,
    ``,
    `Recommended action:`,
    response.recommended_action.text,
  ].join("\n");
}
