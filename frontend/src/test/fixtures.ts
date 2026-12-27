import type {
  BatchURLScanResponse,
  CapabilitiesResponse,
  FinalVerdictCode,
  LiveSecurityResultBundle,
  URLScanResponse,
} from "../features/scanner/schemas/scanTypes";

export const MOCK_CAPABILITIES_DEFAULT: CapabilitiesResponse = {
  application_name: "WebKnit",
  api_version: "v1",
  app_version: "0.8.0",
  policy_version: "risk_policy_v2",
  explanation_generator_version: "explanation_v2",
  offline_default: true,
  active_checks_enabled: false,
  html_inspection_enabled: false,
  threat_intel_enabled: false,
  max_url_length: 2048,
  max_batch_size_offline: 20,
  max_batch_size_live: 5,
  live_checks: [
    {
      check_name: "dns",
      display_name: "DNS analysis",
      enabled_in_config: false,
      available: false,
      requires_active_network: true,
      requires_third_party_consent: false,
      unavailable_reason: "Disabled by server configuration (WEBKNIT_ENABLE_ACTIVE_CHECKS=false).",
    },
    {
      check_name: "rdap",
      display_name: "Domain registration",
      enabled_in_config: false,
      available: false,
      requires_active_network: true,
      requires_third_party_consent: false,
      unavailable_reason: "Disabled by server configuration (WEBKNIT_ENABLE_ACTIVE_CHECKS=false).",
    },
    {
      check_name: "tls",
      display_name: "TLS certificate",
      enabled_in_config: false,
      available: false,
      requires_active_network: true,
      requires_third_party_consent: false,
      unavailable_reason: "Disabled by server configuration (WEBKNIT_ENABLE_ACTIVE_CHECKS=false).",
    },
    {
      check_name: "redirect_analysis",
      display_name: "Redirect analysis",
      enabled_in_config: false,
      available: false,
      requires_active_network: true,
      requires_third_party_consent: false,
      unavailable_reason: "Disabled by server configuration (WEBKNIT_ENABLE_ACTIVE_CHECKS=false).",
    },
    {
      check_name: "live_page_inspection",
      display_name: "Live page inspection",
      enabled_in_config: false,
      available: false,
      requires_active_network: true,
      requires_third_party_consent: false,
      unavailable_reason: "Disabled by server configuration (WEBKNIT_ENABLE_HTML_INSPECTION=false).",
    },
    {
      check_name: "threat_intelligence",
      display_name: "Threat-intelligence lookup",
      enabled_in_config: false,
      available: false,
      requires_active_network: true,
      requires_third_party_consent: true,
      unavailable_reason: "Disabled by server configuration (WEBKNIT_ENABLE_THREAT_INTEL=false).",
    },
  ],
  threat_intel_providers: [
    {
      provider_id: "urlhaus",
      provider_name: "URLhaus (abuse.ch)",
      threat_categories: ["malware_distribution"],
      adapter_implemented: true,
      enabled_in_config: false,
      credentials_configured: false,
      available: false,
      status_note: "Requires WEBKNIT_ENABLE_THREAT_INTEL=true and URLHAUS_AUTH_KEY.",
    },
    {
      provider_id: "google_web_risk",
      provider_name: "Google Cloud Web Risk",
      threat_categories: ["phishing", "malware_distribution", "unwanted_software"],
      adapter_implemented: true,
      enabled_in_config: false,
      credentials_configured: false,
      available: false,
      status_note: "Requires WEBKNIT_ENABLE_THREAT_INTEL=true and GOOGLE_WEB_RISK_API_KEY.",
    },
  ],
};

export const MOCK_CAPABILITIES_LIVE_ENABLED: CapabilitiesResponse = {
  ...MOCK_CAPABILITIES_DEFAULT,
  active_checks_enabled: true,
  html_inspection_enabled: true,
  threat_intel_enabled: true,
  live_checks: MOCK_CAPABILITIES_DEFAULT.live_checks.map((item) => ({
    ...item,
    enabled_in_config: true,
    available: true,
    unavailable_reason: null,
  })),
  threat_intel_providers: [
    {
      provider_id: "urlhaus",
      provider_name: "URLhaus (abuse.ch)",
      threat_categories: ["malware_distribution"],
      adapter_implemented: true,
      enabled_in_config: true,
      credentials_configured: true,
      available: true,
      status_note: "Configured and ready (requires explicit third-party consent).",
    },
    {
      provider_id: "google_web_risk",
      provider_name: "Google Cloud Web Risk",
      threat_categories: ["phishing", "malware_distribution", "unwanted_software"],
      adapter_implemented: true,
      enabled_in_config: true,
      credentials_configured: false,
      available: false,
      status_note: "API key not configured on server.",
    },
  ],
};

export function makeUrlhausMalwareLiveBundle(): LiveSecurityResultBundle {
  return {
    active_checks_enabled_in_config: true,
    requested_checks: ["dns", "threat_intelligence"],
    executed_checks: ["dns", "threat_intelligence"],
    third_party_url_sharing_consent: true,
    external_providers_contacted: ["urlhaus"],
    dns: {
      status: "ok",
      queried_hostname: "dropper-files.example",
      records: [{ record_type: "A", values: ["93.184.216.34"], ttl_seconds: 300 }],
      validated_public_ips: ["93.184.216.34"],
      restricted_ips_detected: false,
      restricted_ip_reasons: [],
      from_cache: false,
      checked_at_utc: "2026-11-20T10:30:00Z",
      latency_ms: 18.2,
      error_code: null,
      error_message: null,
      limitations: [],
    },
    rdap: {
      status: "not_requested",
      queried_domain: null,
      rdap_endpoint_host: null,
      creation_date_utc: null,
      last_updated_utc: null,
      expiration_date_utc: null,
      domain_age_days: null,
      age_category: "unknown",
      registrar: null,
      registration_statuses: [],
      nameservers: [],
      privacy_redacted: false,
      from_cache: false,
      checked_at_utc: null,
      latency_ms: null,
      error_code: null,
      error_message: null,
      limitations: [],
    },
    tls: {
      status: "not_requested",
      hostname: null,
      pinned_ip: null,
      tls_version: null,
      subject_common_name: null,
      issuer_organization: null,
      issuer_common_name: null,
      subject_alt_names: [],
      valid_from_utc: null,
      valid_until_utc: null,
      days_remaining: null,
      hostname_matched: null,
      chain_verified: null,
      from_cache: false,
      checked_at_utc: null,
      latency_ms: null,
      error_code: null,
      error_message: null,
      limitations: [],
    },
    redirect_analysis: {
      status: "not_requested",
      original_hostname: null,
      final_hostname: null,
      final_scheme: null,
      final_status_code: null,
      redirect_count: 0,
      crossed_registrable_domain: false,
      https_downgrade_detected: false,
      redirect_loop_detected: false,
      redirect_limit_exceeded: false,
      blocked_destination: false,
      hops: [],
      checked_at_utc: null,
      latency_ms: null,
      error_code: null,
      error_message: null,
      limitations: [],
    },
    live_page_inspection: {
      status: "not_requested",
      inspected_hostname: null,
      content_type: null,
      wire_bytes_read: 0,
      decompressed_bytes: 0,
      page_title: null,
      form_count: 0,
      password_input_count: 0,
      hidden_input_count: 0,
      external_form_action_count: 0,
      external_form_hostnames: [],
      external_iframe_hostnames: [],
      external_script_hostnames: [],
      forms: [],
      raw_html_retained: false,
      javascript_executed: false,
      external_resources_fetched: false,
      checked_at_utc: null,
      latency_ms: null,
      error_code: null,
      error_message: null,
      limitations: [],
    },
    threat_intelligence: {
      status: "match",
      consent_granted: true,
      sensitive_parameters_detected: [],
      providers_contacted: ["urlhaus"],
      provider_results: [
        {
          provider_id: "urlhaus",
          provider_name: "URLhaus (abuse.ch)",
          status: "match",
          match_scope: "exact_url",
          threat_category: "malware_distribution",
          verified: true,
          fresh: true,
          authoritative_eligible: true,
          provider_timestamp_utc: "2026-11-20T09:00:00Z",
          expires_at_utc: null,
          from_cache: false,
          latency_ms: 110.5,
          error_code: null,
          error_message: null,
          limitations: [],
        },
      ],
      checked_at_utc: "2026-11-20T10:30:00Z",
      latency_ms: 111.0,
      notice: "URLhaus matched this address for malware distribution.",
    },
    total_live_checks_ms: 130.0,
  };
}

export function makeScanResponse(overrides: {
  scan_id?: string;
  submitted_url?: string;
  normalized_url?: string | null;
  status?: URLScanResponse["status"];
  verdict?: FinalVerdictCode;
  verdict_label?: string;
  explanation_text?: string;
  has_conflicting_signals?: boolean;
  offline_analysis?: boolean;
  live_security?: URLScanResponse["live_security"];
  supporting_evidence?: URLScanResponse["supporting_evidence"];
  reassuring_evidence?: URLScanResponse["reassuring_evidence"];
  contextual_evidence?: URLScanResponse["contextual_evidence"];
  future_security_checks?: URLScanResponse["future_security_checks"];
  domain_hostname?: string;
  recommended_action_text?: string;
} = {}): URLScanResponse {
  const verdict = overrides.verdict ?? "suspicious";
  const labelMap: Record<FinalVerdictCode, string> = {
    likely_malicious: "Likely Malicious",
    suspicious: "Suspicious",
    mixed_signals: "Mixed Signals",
    no_strong_indicators: "No Strong Indicators",
    insufficient_information: "Insufficient Information",
    invalid_input: "Invalid Input",
  };
  const submittedUrl = overrides.submitted_url ?? "https://paypal-secure-login.example/verify";
  const hostname = overrides.domain_hostname ?? "paypal-secure-login.example";

  return {
    scan_id: overrides.scan_id ?? "scan-001",
    schema_version: "1.0.0",
    status: overrides.status ?? "success",
    submitted_url: submittedUrl,
    normalized_url: overrides.normalized_url !== undefined ? overrides.normalized_url : submittedUrl,
    checked_at_utc: "2026-11-20T10:30:00Z",
    model_evidence: {
      status: verdict === "invalid_input" ? "invalid_input" : "success",
      model_name: "random_forest",
      model_version: "v1.0.0-block3",
      feature_schema_version: "url_features_v1",
      feature_count: 36,
      predicted_class: verdict === "no_strong_indicators" ? 0 : 1,
      predicted_label: verdict === "no_strong_indicators" ? "benign" : "phishing",
      raw_score: verdict === "no_strong_indicators" ? 0.14 : 0.87,
      score_semantics:
        "Benchmark-relative model score — not a calibrated probability.",
      calibrated_probability: false,
      operating_threshold: 0.4,
      artifact_integrity_verified: true,
      latency_ms: 34.1,
      error_code: null,
      error_message: null,
      limitations: [],
    },
    domain_evidence: {
      status: verdict === "invalid_input" ? "invalid_input" : "success",
      analysis_status:
        verdict === "invalid_input"
          ? "invalid_input"
          : verdict === "no_strong_indicators"
            ? "verified"
            : "not_verified",
      primary_evidence_category:
        verdict === "invalid_input"
          ? null
          : verdict === "no_strong_indicators"
            ? "brand_exact_match"
            : "possible_brand_impersonation",
      domain_analysis:
        verdict === "invalid_input"
          ? null
          : {
              original_hostname: hostname,
              cleaned_hostname: hostname,
              ascii_hostname: hostname,
              unicode_hostname: hostname,
              registrable_domain: hostname,
              public_suffix: "example",
              subdomain: "",
              host_type: "domain",
              port: null,
              has_explicit_port: false,
              has_userinfo: false,
              userinfo: null,
              is_ip: false,
              is_valid_host: true,
              parse_error: null,
            },
      official_domain:
        verdict === "invalid_input"
          ? null
          : {
              status: verdict === "no_strong_indicators" ? "verified" : "not_verified",
              evidence_category:
                verdict === "no_strong_indicators"
                  ? "brand_exact_match"
                  : "possible_brand_impersonation",
              brand_id: verdict === "no_strong_indicators" ? "sbi" : null,
              display_name: verdict === "no_strong_indicators" ? "State Bank of India" : null,
              category: verdict === "no_strong_indicators" ? "banking" : null,
              matched_domain: verdict === "no_strong_indicators" ? hostname : null,
              domain_role: verdict === "no_strong_indicators" ? "official_login" : null,
              match_type: verdict === "no_strong_indicators" ? "exact" : null,
              source_url: null,
              verified_at: null,
              hosts_user_generated_content: false,
              verified_domain_does_not_imply_page_safety: true,
              ownership_scope: null,
              reason_code:
                verdict === "no_strong_indicators"
                  ? "BRAND_EXACT_MATCH"
                  : "NO_OFFICIAL_BRAND_MATCH",
              explanation:
                verdict === "no_strong_indicators"
                  ? "Matches verified official domain."
                  : "Does not match an official domain.",
            },
      brand_analysis:
        verdict === "invalid_input"
          ? null
          : {
              status: verdict === "no_strong_indicators" ? "verified" : "not_verified",
              evidence_category:
                verdict === "no_strong_indicators"
                  ? "brand_exact_match"
                  : "possible_brand_impersonation",
              possible_impersonations:
                verdict === "no_strong_indicators"
                  ? []
                  : [
                      {
                        brand_id: "paypal",
                        display_name: "PayPal",
                        evidence_category: "possible_brand_impersonation",
                        matched_hostname_label: "paypal-secure-login",
                        target_brand_token: "paypal",
                        official_reference_domain: "paypal.com",
                        reason_code: "BRAND_IMPERSONATION_CANDIDATE",
                        edit_distance: null,
                        normalized_similarity: null,
                        detail: "Hostname references PayPal outside official domains.",
                      },
                    ],
              possible_lookalikes: [],
              brand_mentions: [],
              summary_reason_codes:
                verdict === "no_strong_indicators"
                  ? ["BRAND_EXACT_MATCH"]
                  : ["BRAND_IMPERSONATION_CANDIDATE"],
            },
      idn_analysis:
        verdict === "invalid_input"
          ? null
          : {
              status: "not_applicable",
              original_hostname: hostname,
              ascii_hostname: hostname,
              unicode_hostname: hostname,
              is_idn: false,
              is_punycode: false,
              has_normalization_inconsistency: false,
              scripts_detected: ["Latin"],
              has_mixed_scripts: false,
              is_confusable_with_verified_brand: false,
              possible_confusables: [],
              idna_error: null,
              unicode_version: "15.1.0",
              limitations: [],
            },
      hosting_analysis:
        verdict === "invalid_input"
          ? null
          : {
              status: "not_applicable",
              is_shared_hosting: false,
              hosting_classification: "unknown_or_custom_domain",
              provider_id: null,
              provider_name: null,
              official_platform_domain: null,
              matched_suffix: null,
              hosting_type: null,
              tenant_identifier: null,
              tenant_domain: null,
              user_controlled_content: null,
              content_trust: "unknown",
              trust_handling_policy: null,
              reason_code: "CUSTOM_DOMAIN",
              limitations: [],
            },
      metadata: {
        registry_version: "1.0.0",
        shared_hosting_registry_version: "1.0.0",
        analyzer_version: "1.0.0",
        unicode_version: "15.1.0",
        idna_library_version: "3.10",
        psl_library_version: "5.1.3",
        offline_only: true,
        contains_final_verdict: false,
      },
      latency_ms: 6.2,
      error_code: null,
      error_message: null,
    },
    live_security: overrides.live_security ?? null,
    future_security_checks: overrides.future_security_checks ?? [
      {
        source_name: "dns",
        check_status: "not_requested",
        checked: false,
        direction: "unknown",
        strength: null,
        provider_version: null,
        timestamp_utc: null,
        summary: "Not requested for this offline scan.",
        error_state: null,
        limitations: [],
      },
      {
        source_name: "rdap",
        check_status: "not_requested",
        checked: false,
        direction: "unknown",
        strength: null,
        provider_version: null,
        timestamp_utc: null,
        summary: "Not requested for this offline scan.",
        error_state: null,
        limitations: [],
      },
      {
        source_name: "tls",
        check_status: "not_requested",
        checked: false,
        direction: "unknown",
        strength: null,
        provider_version: null,
        timestamp_utc: null,
        summary: "Not requested for this offline scan.",
        error_state: null,
        limitations: [],
      },
      {
        source_name: "redirect_analysis",
        check_status: "not_requested",
        checked: false,
        direction: "unknown",
        strength: null,
        provider_version: null,
        timestamp_utc: null,
        summary: "Not requested for this offline scan.",
        error_state: null,
        limitations: [],
      },
      {
        source_name: "live_page_inspection",
        check_status: "not_requested",
        checked: false,
        direction: "unknown",
        strength: null,
        provider_version: null,
        timestamp_utc: null,
        summary: "Not requested for this offline scan.",
        error_state: null,
        limitations: [],
      },
      {
        source_name: "threat_intelligence",
        check_status: "not_requested",
        checked: false,
        direction: "unknown",
        strength: null,
        provider_version: null,
        timestamp_utc: null,
        summary: "Not requested for this offline scan.",
        error_state: null,
        limitations: [],
      },
    ],
    final_assessment: {
      verdict,
      verdict_label: overrides.verdict_label ?? labelMap[verdict],
      policy_version: "risk_policy_v2",
      applied_rule_id: `rule_${verdict}`,
      has_conflicting_signals:
        overrides.has_conflicting_signals ?? verdict === "mixed_signals",
    },
    explanation: {
      text:
        overrides.explanation_text ??
        "WebKnit flagged paypal-secure-login.example as suspicious because both URL pattern analysis and domain verification raised concerns. The address references PayPal in a domain that does not belong to PayPal's official domains. Live security checks were not requested for this scan.",
      language: "en",
      generator_version: "explanation_v2",
      evidence_references: ["ev-1", "ev-2"],
    },
    supporting_evidence: overrides.supporting_evidence ?? [
      {
        evidence_id: "ev-1",
        source: "ml_classifier",
        category: "ml_url_pattern",
        reason_code: "ML_PHISHING_SIGNAL",
        status: "positive",
        direction: "concerning",
        strength: "moderate",
        summary: "URL pattern classifier flagged lexical structure consistent with phishing.",
        limitations: [],
      },
      {
        evidence_id: "ev-2",
        source: "domain_intelligence",
        category: "brand_impersonation",
        reason_code: "BRAND_IMPERSONATION_CANDIDATE",
        status: "positive",
        direction: "concerning",
        strength: "strong",
        summary: "Hostname references PayPal outside official PayPal domains.",
        limitations: [],
      },
    ],
    reassuring_evidence: overrides.reassuring_evidence ?? [],
    contextual_evidence: overrides.contextual_evidence ?? [
      {
        evidence_id: "ev-ctx-1",
        source: "dns",
        category: "dns_resolution",
        reason_code: "LIVE_CHECK_NOT_REQUESTED",
        status: "not_requested",
        direction: "unknown",
        strength: null,
        summary: "DNS check was not requested.",
        limitations: [],
      },
    ],
    recommended_action: {
      action_type:
        verdict === "likely_malicious" || verdict === "suspicious"
          ? "avoid_and_use_official_site"
          : verdict === "no_strong_indicators"
            ? "proceed_with_standard_caution"
            : "verify_independently",
      text:
        overrides.recommended_action_text ??
        (verdict === "no_strong_indicators"
          ? "No strong phishing signs were detected in the available checks, though automated tools cannot guarantee a page is safe."
          : "Avoid signing in or entering personal details at paypal-secure-login.example. Navigate directly to the official organisation website instead."),
    },
    timings: {
      total_ms: 42.3,
      normalization_ms: 0.4,
      ml_inference_ms: 34.1,
      domain_intelligence_ms: 6.2,
      live_security_total_ms: null,
      evidence_normalization_ms: 0.3,
      decision_policy_ms: 0.4,
      explanation_generation_ms: 0.9,
      synthesis_total_ms: 1.6,
    },
    checks_performed: ["url_pattern_ml", "domain_intelligence"],
    checks_not_performed: [
      "dns",
      "rdap",
      "tls",
      "redirect_analysis",
      "live_page_inspection",
      "threat_intelligence",
    ],
    metadata: {
      model_version: "v1.0.0-block3",
      registry_version: "1.0.0",
      shared_hosting_registry_version: "1.0.0",
      analyzer_version: "1.0.0",
      feature_schema_version: "url_features_v1",
      policy_version: "risk_policy_v2",
      explanation_generator_version: "explanation_v2",
      score_semantics:
        "Benchmark-relative model score — not a calibrated probability.",
      offline_analysis: overrides.offline_analysis ?? true,
      contains_final_verdict: true,
      external_providers_contacted: [],
      verdict_notice:
        "Evidence-based assessment only; does not represent a safety guarantee.",
    },
  };
}

export function makeBatchResponse(): BatchURLScanResponse {
  const suspicious = makeScanResponse({
    scan_id: "batch-item-1",
    submitted_url: "https://paypal-secure-login.example/verify",
    verdict: "suspicious",
    explanation_text: "Suspicious explanation for item 1.",
  });
  const benign = makeScanResponse({
    scan_id: "batch-item-3",
    submitted_url: "https://onlinesbi.sbi.bank.in/retail",
    domain_hostname: "onlinesbi.sbi.bank.in",
    verdict: "no_strong_indicators",
    explanation_text: "No strong indicators explanation for item 3.",
  });

  return {
    batch_id: "batch-001",
    schema_version: "1.0.0",
    checked_at_utc: "2026-11-20T10:35:00Z",
    total_submitted: 3,
    succeeded_count: 2,
    partial_count: 0,
    failed_count: 1,
    aggregate_processing_ms: 95.4,
    max_batch_size: 20,
    policy_version: "risk_policy_v2",
    history_retained: false,
    offline_analysis: true,
    contains_final_verdict: true,
    items: [
      {
        index: 0,
        scan_id: "batch-item-1",
        submitted_url: suspicious.submitted_url,
        status: "success",
        error_code: null,
        error_message: null,
        final_assessment: suspicious.final_assessment,
        explanation: suspicious.explanation,
        recommended_action: suspicious.recommended_action,
        result: suspicious,
      },
      {
        index: 1,
        scan_id: "batch-item-2",
        submitted_url: "javascript:alert(1)",
        status: "invalid_input",
        error_code: "UNSUPPORTED_URL_SCHEME",
        error_message: "Only HTTP and HTTPS web addresses are supported.",
        final_assessment: {
          verdict: "invalid_input",
          verdict_label: "Invalid Input",
          policy_version: "risk_policy_v2",
          applied_rule_id: "rule_invalid_input",
          has_conflicting_signals: false,
        },
        explanation: {
          text: "WebKnit could not scan this entry because only HTTP and HTTPS web addresses are supported.",
          language: "en",
          generator_version: "explanation_v2",
          evidence_references: [],
        },
        recommended_action: null,
        result: null,
      },
      {
        index: 2,
        scan_id: "batch-item-3",
        submitted_url: benign.submitted_url,
        status: "success",
        error_code: null,
        error_message: null,
        final_assessment: benign.final_assessment,
        explanation: benign.explanation,
        recommended_action: benign.recommended_action,
        result: benign,
      },
    ],
  };
}
