/**
 * Formatting helpers, human-readable labels, and canonical Block 3 feature descriptions
 * (sourced strictly from docs/FEATURE_DICTIONARY.md — url_features_v1).
 */

import type { ResearchSourceMeta } from "../schemas/researchTypes";

export const CLASSIFIER_ORDER = [
  "logistic_regression",
  "decision_tree",
  "random_forest",
  "knn",
  "naive_bayes",
  "svm",
] as const;

export const CLASSIFIER_LABELS: Record<string, string> = {
  logistic_regression: "Logistic Regression",
  decision_tree: "Decision Tree",
  random_forest: "Random Forest",
  knn: "K-Nearest Neighbours (KNN)",
  naive_bayes: "Naive Bayes",
  svm: "Support Vector Machine (SVM)",
  dummy_most_frequent: "Dummy Baseline (Most Frequent)",
  dummy_stratified: "Dummy Baseline (Stratified)",
  random_forest_validation_permutation: "Random Forest (Validation Permutation)",
};

export const REGRESSION_MODEL_ORDER = [
  "dummy_mean",
  "dummy_median",
  "simple_linear_regression",
  "multiple_linear_regression",
  "ridge_regression",
  "lasso_regression",
] as const;

export const REGRESSION_MODEL_LABELS: Record<string, string> = {
  dummy_mean: "Dummy Baseline (Mean)",
  dummy_median: "Dummy Baseline (Median)",
  simple_linear_regression: "Simple Linear Regression (1 feature)",
  multiple_linear_regression: "Ordinary Least Squares (OLS)",
  ridge_regression: "Ridge Regression (L2)",
  lasso_regression: "Lasso Regression (L1)",
};

export const PCA_VARIANT_LABELS: Record<string, string> = {
  standard_scaled: "StandardScaler",
  robust_scaled: "RobustScaler",
  distribution_aware: "Distribution-Aware Selective Log Transform",
};

export const SCORE_DISCLAIMER =
  "Benchmark-relative model score — not a calibrated probability.";

export function formatClassifierName(key: string | null | undefined): string {
  if (!key) return "Unavailable";
  return CLASSIFIER_LABELS[key] ?? formatSnakeLabel(key);
}

export function formatSnakeLabel(raw: string | null | undefined): string {
  if (!raw) return "Unavailable";
  const SPECIAL: Record<string, string> = {
    not_applicable_single_class_or_empty: "Single-Class (Not Split)",
    ecommerce_retail: "E-Commerce & Retail",
    enterprise_saas: "Enterprise SaaS",
    government_public_service: "Government & Public Service",
    social_communication: "Social & Communication",
    travel_hospitality: "Travel & Hospitality",
    technology_cloud: "Technology & Cloud",
    logistics_delivery: "Logistics & Delivery",
    media_entertainment: "Media & Entertainment",
    us: "US",
    short_phishing_url_lt35: "Short Phishing URL (<35 chars)",
    https_phishing_url: "HTTPS Phishing URL",
    http_legitimate_url: "HTTP Legitimate URL",
    deep_path_3plus_segments: "Deep Path (3+ segments)",
  };
  if (SPECIAL[raw]) return SPECIAL[raw];
  return raw
    .replace(/_/g, " ")
    .replace(/\b\w/g, (ch) => ch.toUpperCase())
    .replace(/\bUrl\b/g, "URL")
    .replace(/\bUrls\b/g, "URLs")
    .replace(/\bHttps\b/g, "HTTPS")
    .replace(/\bHttp\b/g, "HTTP")
    .replace(/\bSaas\b/g, "SaaS");
}

export function formatShortDate(raw: string | null | undefined): string {
  if (!raw) return "—";
  const isoMatch = /^(\d{4}-\d{2}-\d{2})T/.exec(raw);
  if (isoMatch) return isoMatch[1];
  return raw;
}

export function formatImportanceMethod(method: string | null | undefined): string {
  if (!method) return "Selected method";
  const MAP: Record<string, string> = {
    mean_decrease_in_impurity_gini: "Gini Impurity (MDI)",
    permutation_pr_auc_drop_val: "Validation Permutation PR-AUC Drop",
    abs_standardized_coefficient: "|Standardized Coefficient|",
    abs_linear_svm_weight: "|Linear SVM Weight|",
  };
  return MAP[method] ?? formatSnakeLabel(method);
}

export function formatInt(value: number | null | undefined): string {
  if (value === null || value === undefined || !Number.isFinite(value)) return "Unavailable";
  return Math.round(value).toLocaleString();
}

export function formatDecimal(value: number | null | undefined, digits = 4): string {
  if (value === null || value === undefined || !Number.isFinite(value)) return "Unavailable";
  return value.toFixed(digits);
}

/** Format a [0, 1] proportion as percentage (e.g., 0.9187 -> "91.87%"). */
export function formatRatioAsPct(value: number | null | undefined, digits = 2): string {
  if (value === null || value === undefined || !Number.isFinite(value)) return "Unavailable";
  return `${(value * 100).toFixed(digits)}%`;
}

/** Format a value ALREADY scaled 0..100 as percentage (e.g., 30.35 -> "30.35%"). */
export function formatPctValue(value: number | null | undefined, digits = 2): string {
  if (value === null || value === undefined || !Number.isFinite(value)) return "Unavailable";
  return `${value.toFixed(digits)}%`;
}

export function formatLatestSourceTimestamp(sources: ResearchSourceMeta[] | undefined): string | null {
  if (!sources || sources.length === 0) return null;
  const timestamps = sources
    .map((s) => s.generated_at_utc)
    .filter((t): t is string => Boolean(t))
    .sort();
  if (timestamps.length === 0) return null;
  const latest = timestamps[timestamps.length - 1];
  const parsed = new Date(latest);
  if (Number.isNaN(parsed.getTime())) return latest;
  return new Intl.DateTimeFormat(undefined, {
    dateStyle: "medium",
    timeStyle: "short",
  }).format(parsed);
}

/**
 * Reliable canonical definitions for url_features_v1 (36 features)
 * taken strictly from docs/FEATURE_DICTIONARY.md.
 */
export const URL_FEATURE_DESCRIPTIONS: Record<string, { group: string; description: string }> = {
  url_length: {
    group: "Length & Structure",
    description: "Character length of the scheme-stripped URL body (excluding http:// or https://).",
  },
  hostname_length: {
    group: "Length & Structure",
    description: "Character length of the lowercase IDNA-normalized hostname.",
  },
  path_length: {
    group: "Length & Structure",
    description: "Character length of the raw URL path excluding query string and fragment.",
  },
  query_length: {
    group: "Length & Structure",
    description: "Character length of the raw query string.",
  },
  fragment_length: {
    group: "Length & Structure",
    description: "Character length of the raw #fragment section.",
  },
  path_segment_count: {
    group: "Length & Structure",
    description: "Count of non-empty '/'-separated segments in the path.",
  },
  hostname_label_count: {
    group: "Length & Structure",
    description: "Count of dot-separated DNS labels in the hostname (0 for IP literals).",
  },
  subdomain_count: {
    group: "Length & Structure",
    description: "PSL-aware count of subdomain labels preceding the registrable domain.",
  },
  query_param_count: {
    group: "Length & Structure",
    description: "Count of '&' or ';'-delimited query parameters.",
  },
  path_to_url_ratio: {
    group: "Length & Structure",
    description: "Ratio of path length to total scheme-stripped URL body length [0, 1].",
  },
  url_digit_count: {
    group: "Character Composition",
    description: "Total ASCII digits (0–9) in the scheme-stripped URL body.",
  },
  hostname_digit_count: {
    group: "Character Composition",
    description: "Total ASCII digits (0–9) inside the normalized hostname.",
  },
  url_digit_ratio: {
    group: "Character Composition",
    description: "Proportion of characters in the URL body that are ASCII digits [0, 1].",
  },
  hostname_digit_ratio: {
    group: "Character Composition",
    description: "Proportion of hostname characters that are ASCII digits [0, 1].",
  },
  url_hyphen_count: {
    group: "Character Composition",
    description: "Count of hyphen ('-') characters in the scheme-stripped URL body.",
  },
  url_dot_count: {
    group: "Character Composition",
    description: "Count of dot ('.') characters in the scheme-stripped URL body.",
  },
  special_char_count: {
    group: "Character Composition",
    description: "Count of special characters (@, -, _, ?, =, &, %, ~, +) in the URL body.",
  },
  at_symbol_count: {
    group: "Character Composition",
    description: "Count of '@' characters in the scheme-stripped URL body.",
  },
  double_slash_in_path: {
    group: "Character Composition",
    description: "Binary indicator (1/0) of whether '//' appears inside the path or query.",
  },
  percent_encoded_count: {
    group: "Character Composition",
    description: "Count of valid percent-encoded '%XX' hex sequences in the URL body.",
  },
  is_ip_host: {
    group: "Hostname & Domain",
    description: "Binary indicator (1/0) of whether the hostname is a direct IPv4 or IPv6 literal.",
  },
  is_punycode: {
    group: "Hostname & Domain",
    description: "Binary indicator (1/0) of whether the hostname contains IDNA xn-- or non-ASCII text.",
  },
  hostname_hyphen_count: {
    group: "Hostname & Domain",
    description: "Count of hyphen ('-') characters inside the normalized hostname.",
  },
  max_hostname_label_length: {
    group: "Hostname & Domain",
    description: "Maximum character length among all dot-separated DNS labels in the hostname.",
  },
  avg_hostname_label_length: {
    group: "Hostname & Domain",
    description: "Mean character length across dot-separated DNS labels in the hostname.",
  },
  hostname_entropy: {
    group: "Hostname & Domain",
    description: "Shannon character entropy (bits) of the normalized hostname.",
  },
  url_entropy: {
    group: "Hostname & Domain",
    description: "Shannon character entropy (bits) of the scheme-stripped URL body.",
  },
  has_explicit_port: {
    group: "Hostname & Domain",
    description: "Binary indicator (1/0) of whether an explicit ':port' is specified in the authority.",
  },
  public_suffix_length: {
    group: "Hostname & Domain",
    description: "Character length of the offline PSL public suffix (0 for IP literals).",
  },
  registrable_domain_length: {
    group: "Hostname & Domain",
    description: "Character length of the PSL registrable domain (eTLD+1 or IP string).",
  },
  suspicious_keyword_count: {
    group: "URL-Pattern Indicators",
    description: "Distinct matches from WebKnit's 19-token account/security keyword list across the URL.",
  },
  suspicious_keyword_in_host: {
    group: "URL-Pattern Indicators",
    description: "Distinct matches from the 19-token account/security keyword list inside the hostname.",
  },
  is_known_shortener: {
    group: "URL-Pattern Indicators",
    description: "Binary indicator (1/0) of whether the registrable domain is in the 30-domain shortener list.",
  },
  has_hex_or_long_encoded_run: {
    group: "URL-Pattern Indicators",
    description: "Binary indicator (1/0) for >= 3 percent-encoded sequences or a >= 16-char hex run.",
  },
  subdomain_to_host_ratio: {
    group: "URL-Pattern Indicators",
    description: "Ratio of subdomain string length to total hostname length [0, 1].",
  },
  has_brand_like_subdomain_depth: {
    group: "URL-Pattern Indicators",
    description: "Binary indicator (1/0) for >= 2 subdomains, hostname >= 25 chars, and >= 1 hostname hyphen.",
  },
};
