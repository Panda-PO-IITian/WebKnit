/**
 * Exact TypeScript API contracts matching WebKnit FastAPI OpenAPI v0.8.0 Pydantic schemas.
 * Never invent response fields or duplicate backend risk-policy formulas here.
 */

export type ComponentStatus = "success" | "unavailable" | "invalid_input" | "error";

export type ScanExecutionStatus =
  | "success"
  | "partial_success"
  | "invalid_input"
  | "unavailable"
  | "error";

export type FinalVerdictCode =
  | "likely_malicious"
  | "suspicious"
  | "mixed_signals"
  | "no_strong_indicators"
  | "insufficient_information"
  | "invalid_input";

export type EvidenceSourceType =
  | "ml_classifier"
  | "domain_intelligence"
  | "url_structure"
  | "dns"
  | "rdap"
  | "tls"
  | "redirect_analysis"
  | "live_page_inspection"
  | "threat_intelligence";

export type EvidenceStatus =
  | "positive"
  | "negative"
  | "inconclusive"
  | "unavailable"
  | "not_requested"
  | "error";

export type EvidenceDirection = "concerning" | "reassuring" | "neutral" | "unknown";

export type EvidenceStrength = "low" | "moderate" | "strong";

export type AnalysisStatus =
  | "verified"
  | "not_verified"
  | "inconclusive"
  | "unavailable"
  | "invalid_input"
  | "not_applicable";

export type EvidenceCategory =
  | "brand_exact_match"
  | "brand_official_subdomain_match"
  | "possible_brand_lookalike"
  | "possible_brand_impersonation"
  | "brand_mention_only"
  | "no_verified_brand_match";

export type HostingClassification =
  | "official_provider_root"
  | "user_controlled_tenant"
  | "verified_organization_domain"
  | "unknown_or_custom_domain"
  | "not_applicable";

export type RecommendedActionType =
  | "avoid_and_use_official_site"
  | "do_not_enter_sensitive_info"
  | "verify_before_sensitive_action"
  | "proceed_with_standard_caution"
  | "verify_independently"
  | "verify_hosted_page_owner"
  | "retry_or_verify_officially"
  | "check_address_format";

// ---------------------------------------------------------------------------
// Requests
// ---------------------------------------------------------------------------

export interface LiveCheckOptions {
  dns: boolean;
  rdap: boolean;
  tls: boolean;
  redirect_analysis: boolean;
  live_page_inspection: boolean;
  threat_intelligence: boolean;
}

export const DEFAULT_LIVE_CHECK_OPTIONS: LiveCheckOptions = {
  dns: false,
  rdap: false,
  tls: false,
  redirect_analysis: false,
  live_page_inspection: false,
  threat_intelligence: false,
};

export interface URLScanRequest {
  url: string;
  live_checks: LiveCheckOptions;
  third_party_url_sharing_consent: boolean;
}

export interface BatchURLScanRequest {
  urls: string[];
  live_checks: LiveCheckOptions;
  third_party_url_sharing_consent: boolean;
}

// ---------------------------------------------------------------------------
// Capabilities & Health
// ---------------------------------------------------------------------------

export interface HealthResponse {
  application_name: string;
  api_version: string;
  app_version: string;
  status: string;
}

export interface LiveCheckCapabilityItem {
  check_name: keyof LiveCheckOptions;
  display_name: string;
  enabled_in_config: boolean;
  available: boolean;
  requires_active_network: boolean;
  requires_third_party_consent: boolean;
  unavailable_reason: string | null;
}

export interface ThreatIntelProviderCapability {
  provider_id: string;
  provider_name: string;
  threat_categories: string[];
  adapter_implemented: boolean;
  enabled_in_config: boolean;
  credentials_configured: boolean;
  available: boolean;
  status_note: string;
}

export interface CapabilitiesResponse {
  application_name: string;
  api_version: string;
  app_version: string;
  policy_version: string;
  explanation_generator_version: string;
  offline_default: boolean;
  active_checks_enabled: boolean;
  html_inspection_enabled: boolean;
  threat_intel_enabled: boolean;
  max_url_length: number;
  max_batch_size_offline: number;
  max_batch_size_live: number;
  live_checks: LiveCheckCapabilityItem[];
  threat_intel_providers: ThreatIntelProviderCapability[];
}

// ---------------------------------------------------------------------------
// Model & Domain Evidence Blocks
// ---------------------------------------------------------------------------

export interface ModelEvidenceResponse {
  status: ComponentStatus;
  model_name: string;
  model_version: string | null;
  feature_schema_version: string | null;
  feature_count: number | null;
  predicted_class: number | null;
  predicted_label: string | null;
  raw_score: number | null;
  score_semantics: string;
  calibrated_probability: boolean;
  operating_threshold: number | null;
  artifact_integrity_verified: boolean;
  latency_ms: number | null;
  error_code: string | null;
  error_message: string | null;
  limitations: string[];
}

export interface DomainAnalysisResult {
  original_hostname: string;
  cleaned_hostname: string;
  ascii_hostname: string;
  unicode_hostname: string;
  registrable_domain: string;
  public_suffix: string;
  subdomain: string;
  host_type: string;
  port: number | null;
  has_explicit_port: boolean;
  has_userinfo: boolean;
  userinfo: string | null;
  is_ip: boolean;
  is_valid_host: boolean;
  parse_error: string | null;
}

export interface OfficialDomainResult {
  status: AnalysisStatus;
  evidence_category: EvidenceCategory;
  brand_id: string | null;
  display_name: string | null;
  category: string | null;
  matched_domain: string | null;
  domain_role: string | null;
  match_type: string | null;
  source_url: string | null;
  verified_at: string | null;
  hosts_user_generated_content: boolean | null;
  verified_domain_does_not_imply_page_safety: boolean;
  ownership_scope: string | null;
  reason_code: string;
  explanation: string;
}

export interface BrandImpersonationCandidate {
  brand_id: string;
  display_name: string;
  evidence_category: EvidenceCategory;
  matched_hostname_label: string;
  target_brand_token: string;
  official_reference_domain: string;
  reason_code: string;
  edit_distance: number | null;
  normalized_similarity: number | null;
  detail: string;
}

export interface BrandMentionEvidence {
  brand_id: string;
  display_name: string;
  location: string;
  matched_token: string;
  reason_code: string;
  triggers_impersonation: boolean;
  detail: string;
}

export interface BrandAnalysisResult {
  status: AnalysisStatus;
  evidence_category: EvidenceCategory;
  possible_impersonations: BrandImpersonationCandidate[];
  possible_lookalikes: BrandImpersonationCandidate[];
  brand_mentions: BrandMentionEvidence[];
  summary_reason_codes: string[];
}

export interface ConfusableMatchEvidence {
  brand_id: string;
  display_name: string;
  official_domain: string;
  hostname_label_unicode: string;
  hostname_label_ascii: string;
  target_label: string;
  reason_code: string;
  detail: string;
}

export interface IdnAnalysisResult {
  status: AnalysisStatus;
  original_hostname: string;
  ascii_hostname: string;
  unicode_hostname: string;
  is_idn: boolean;
  is_punycode: boolean;
  has_normalization_inconsistency: boolean;
  scripts_detected: string[];
  has_mixed_scripts: boolean;
  is_confusable_with_verified_brand: boolean;
  possible_confusables: ConfusableMatchEvidence[];
  idna_error: string | null;
  unicode_version: string;
  limitations: string[];
}

export interface HostingAnalysisResult {
  status: AnalysisStatus;
  is_shared_hosting: boolean;
  hosting_classification: HostingClassification;
  provider_id: string | null;
  provider_name: string | null;
  official_platform_domain: string | null;
  matched_suffix: string | null;
  hosting_type: string | null;
  tenant_identifier: string | null;
  tenant_domain: string | null;
  user_controlled_content: boolean | null;
  content_trust: string;
  trust_handling_policy: string | null;
  reason_code: string;
  limitations: string[];
}

export interface DomainAnalysisMetadata {
  registry_version: string;
  shared_hosting_registry_version: string;
  analyzer_version: string;
  unicode_version: string;
  idna_library_version: string;
  psl_library_version: string;
  offline_only: boolean;
  contains_final_verdict: boolean;
}

export interface DomainEvidenceBlock {
  status: ComponentStatus;
  analysis_status: AnalysisStatus | null;
  primary_evidence_category: EvidenceCategory | null;
  domain_analysis: DomainAnalysisResult | null;
  official_domain: OfficialDomainResult | null;
  brand_analysis: BrandAnalysisResult | null;
  idn_analysis: IdnAnalysisResult | null;
  hosting_analysis: HostingAnalysisResult | null;
  metadata: DomainAnalysisMetadata | null;
  latency_ms: number | null;
  error_code: string | null;
  error_message: string | null;
}

// ---------------------------------------------------------------------------
// Block 8 Live Security Result Bundle
// ---------------------------------------------------------------------------

export interface DNSRecordSet {
  record_type: string;
  values: string[];
  ttl_seconds: number | null;
}

export interface DNSCheckResult {
  status: string;
  queried_hostname: string | null;
  records: DNSRecordSet[];
  validated_public_ips: string[];
  restricted_ips_detected: boolean;
  restricted_ip_reasons: string[];
  from_cache: boolean;
  checked_at_utc: string | null;
  latency_ms: number | null;
  error_code: string | null;
  error_message: string | null;
  limitations: string[];
}

export interface RDAPCheckResult {
  status: string;
  queried_domain: string | null;
  rdap_endpoint_host: string | null;
  creation_date_utc: string | null;
  last_updated_utc: string | null;
  expiration_date_utc: string | null;
  domain_age_days: number | null;
  age_category: string;
  registrar: string | null;
  registration_statuses: string[];
  nameservers: string[];
  privacy_redacted: boolean;
  from_cache: boolean;
  checked_at_utc: string | null;
  latency_ms: number | null;
  error_code: string | null;
  error_message: string | null;
  limitations: string[];
}

export interface TLSCheckResult {
  status: string;
  hostname: string | null;
  pinned_ip: string | null;
  tls_version: string | null;
  subject_common_name: string | null;
  issuer_organization: string | null;
  issuer_common_name: string | null;
  subject_alt_names: string[];
  valid_from_utc: string | null;
  valid_until_utc: string | null;
  days_remaining: number | null;
  hostname_matched: boolean | null;
  chain_verified: boolean | null;
  from_cache: boolean;
  checked_at_utc: string | null;
  latency_ms: number | null;
  error_code: string | null;
  error_message: string | null;
  limitations: string[];
}

export interface RedirectHopSummary {
  hop_index: number;
  source_hostname: string;
  source_scheme: string;
  status_code: number | null;
  destination_hostname: string | null;
  destination_scheme: string | null;
  crossed_registrable_domain: boolean;
  https_downgrade: boolean;
  blocked: boolean;
  block_reason: string | null;
  latency_ms: number;
}

export interface RedirectCheckResult {
  status: string;
  original_hostname: string | null;
  final_hostname: string | null;
  final_scheme: string | null;
  final_status_code: number | null;
  redirect_count: number;
  crossed_registrable_domain: boolean;
  https_downgrade_detected: boolean;
  redirect_loop_detected: boolean;
  redirect_limit_exceeded: boolean;
  blocked_destination: boolean;
  hops: RedirectHopSummary[];
  checked_at_utc: string | null;
  latency_ms: number | null;
  error_code: string | null;
  error_message: string | null;
  limitations: string[];
}

export interface HTMLFormIndicator {
  method: string;
  has_password_input: boolean;
  hidden_input_count: number;
  resolved_action_hostname: string | null;
  posts_to_external_domain: boolean;
  action_scheme: string | null;
}

export interface HTMLInspectionResult {
  status: string;
  inspected_hostname: string | null;
  content_type: string | null;
  wire_bytes_read: number;
  decompressed_bytes: number;
  page_title: string | null;
  form_count: number;
  password_input_count: number;
  hidden_input_count: number;
  external_form_action_count: number;
  external_form_hostnames: string[];
  external_iframe_hostnames: string[];
  external_script_hostnames: string[];
  forms: HTMLFormIndicator[];
  raw_html_retained: boolean;
  javascript_executed: boolean;
  external_resources_fetched: boolean;
  checked_at_utc: string | null;
  latency_ms: number | null;
  error_code: string | null;
  error_message: string | null;
  limitations: string[];
}

export interface ThreatIntelSummaryItem {
  provider_id: string;
  provider_name: string;
  status: string;
  match_scope: string | null;
  threat_category: string | null;
  verified: boolean | null;
  fresh: boolean | null;
  authoritative_eligible: boolean;
  provider_timestamp_utc: string | null;
  expires_at_utc: string | null;
  from_cache: boolean;
  latency_ms: number | null;
  error_code: string | null;
  error_message: string | null;
  limitations: string[];
}

export interface ThreatIntelCheckResult {
  status: string;
  consent_granted: boolean;
  sensitive_parameters_detected: string[];
  providers_contacted: string[];
  provider_results: ThreatIntelSummaryItem[];
  checked_at_utc: string | null;
  latency_ms: number | null;
  notice: string | null;
}

export interface LiveSecurityResultBundle {
  active_checks_enabled_in_config: boolean;
  requested_checks: string[];
  executed_checks: string[];
  third_party_url_sharing_consent: boolean;
  external_providers_contacted: string[];
  dns: DNSCheckResult;
  rdap: RDAPCheckResult;
  tls: TLSCheckResult;
  redirect_analysis: RedirectCheckResult;
  live_page_inspection: HTMLInspectionResult;
  threat_intelligence: ThreatIntelCheckResult;
  total_live_checks_ms: number;
}

// ---------------------------------------------------------------------------
// Final Assessment, Explanation, Evidence & Scan Responses
// ---------------------------------------------------------------------------

export interface FutureSecurityCheckSlot {
  source_name: EvidenceSourceType;
  check_status: EvidenceStatus;
  checked: boolean;
  direction: EvidenceDirection;
  strength: EvidenceStrength | null;
  provider_version: string | null;
  timestamp_utc: string | null;
  summary: string | null;
  error_state: string | null;
  limitations: string[];
}

export interface FinalAssessment {
  verdict: FinalVerdictCode;
  verdict_label: string;
  policy_version: string;
  applied_rule_id: string;
  has_conflicting_signals: boolean;
}

export interface ExplanationOutput {
  text: string;
  language: string;
  generator_version: string;
  evidence_references: string[];
}

export interface PublicEvidenceSummaryItem {
  evidence_id: string;
  source: EvidenceSourceType;
  category: string;
  reason_code: string;
  status: EvidenceStatus;
  direction: EvidenceDirection;
  strength: EvidenceStrength | null;
  summary: string;
  limitations: string[];
}

export interface RecommendedAction {
  text: string;
  action_type: RecommendedActionType;
}

export interface ScanTimings {
  total_ms: number;
  normalization_ms: number;
  ml_inference_ms: number | null;
  domain_intelligence_ms: number | null;
  live_security_total_ms: number | null;
  evidence_normalization_ms: number | null;
  decision_policy_ms: number | null;
  explanation_generation_ms: number | null;
  synthesis_total_ms: number | null;
}

export interface ScanMetadata {
  model_version: string | null;
  registry_version: string | null;
  shared_hosting_registry_version: string | null;
  analyzer_version: string | null;
  feature_schema_version: string | null;
  policy_version: string;
  explanation_generator_version: string;
  score_semantics: string;
  offline_analysis: boolean;
  contains_final_verdict: boolean;
  external_providers_contacted: string[];
  verdict_notice: string;
}

export interface URLScanResponse {
  scan_id: string;
  schema_version: string;
  status: ScanExecutionStatus;
  submitted_url: string;
  normalized_url: string | null;
  checked_at_utc: string;
  model_evidence: ModelEvidenceResponse;
  domain_evidence: DomainEvidenceBlock;
  live_security: LiveSecurityResultBundle | null;
  future_security_checks: FutureSecurityCheckSlot[];
  final_assessment: FinalAssessment;
  explanation: ExplanationOutput;
  supporting_evidence: PublicEvidenceSummaryItem[];
  reassuring_evidence: PublicEvidenceSummaryItem[];
  contextual_evidence: PublicEvidenceSummaryItem[];
  recommended_action: RecommendedAction;
  timings: ScanTimings;
  checks_performed: string[];
  checks_not_performed: string[];
  metadata: ScanMetadata;
}

export interface BatchScanItemResult {
  index: number;
  scan_id: string;
  submitted_url: string;
  status: ScanExecutionStatus;
  error_code: string | null;
  error_message: string | null;
  final_assessment: FinalAssessment | null;
  explanation: ExplanationOutput | null;
  recommended_action: RecommendedAction | null;
  result: URLScanResponse | null;
}

export interface BatchURLScanResponse {
  batch_id: string;
  schema_version: string;
  checked_at_utc: string;
  total_submitted: number;
  succeeded_count: number;
  partial_count: number;
  failed_count: number;
  aggregate_processing_ms: number;
  max_batch_size: number;
  policy_version: string;
  history_retained: boolean;
  offline_analysis: boolean;
  contains_final_verdict: boolean;
  items: BatchScanItemResult[];
}
