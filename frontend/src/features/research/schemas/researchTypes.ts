/**
 * Exact TypeScript contracts for WebKnit's read-only Researcher Dashboard APIs
 * (8 /api/v1/research/* endpoints + /api/v1/brands + /api/v1/models/current).
 *
 * Strictly aligned with backend/app/schemas/research.py, brands.py, models.py,
 * and precomputed Blocks 2–5 JSON artifacts.
 */

export type ResearchArtifactStatus = "available" | "partial" | "unavailable";

export interface ResearchSourceMeta {
  artifact_id: string;
  status: ResearchArtifactStatus;
  schema_version: string | null;
  generated_at_utc: string | null;
  note: string | null;
}

// ---------------------------------------------------------------------------
// 1. GET /api/v1/research/overview
// ---------------------------------------------------------------------------

export interface ResearchOverviewKeyFindings {
  provisional_champion_test_f1?: number | null;
  provisional_champion_test_pr_auc?: number | null;
  provisional_champion_locked_threshold?: number | null;
  provisional_champion_external_fpr?: number | null;
  provisional_champion_external_recall?: number | null;
  domain_intelligence_false_positive_rate_pct?: number | null;
}

export interface ResearchOverviewResponse {
  schema_version: string;
  status: ResearchArtifactStatus;
  corpus_version: string | null;
  feature_schema_version: string | null;
  feature_count: number | null;
  split_id: string | null;
  provisional_production_candidate: string | null;
  total_audited_dataset_tables: number | null;
  total_trained_classifiers: number | null;
  verified_brand_count: number | null;
  verified_official_domain_count: number | null;
  shared_hosting_provider_count: number | null;
  key_findings: ResearchOverviewKeyFindings;
  sources: ResearchSourceMeta[];
}

// ---------------------------------------------------------------------------
// 2. GET /api/v1/research/dataset
// ---------------------------------------------------------------------------

export interface DatasetCatalogEntry {
  dataset_id: string;
  dataset_name: string;
  official_name?: string;
  official_url?: string;
  doi?: string | null;
  version?: string;
  contributors?: string[];
  licence?: string;
  licence_source?: string;
  publication_date?: string;
  last_updated?: string;
  download_date_utc?: string;
  original_filename?: string;
  downloaded_file_size_bytes?: number;
  sha256_checksum?: string;
  number_of_source_files_in_publication?: number;
  published_record_count?: number;
  actual_downloaded_record_count?: number;
  record_count_discrepancy?: number;
  availability_of_raw_urls?: boolean;
  raw_url_column?: string | null;
  presence_of_timestamps?: boolean;
  reported_collection_sources?: string;
  collection_timeframe?: string;
  known_limitations?: string;
}

export interface DatasetSplitStats {
  rows: number;
  row_share_pct: number;
  target_row_share_pct: number;
  registrable_domains: number;
  domain_share_pct: number;
  legitimate_0: number;
  phishing_1: number;
  phishing_rate_pct: number;
}

export interface DatasetSplitFeasibility {
  feasible: boolean;
  verdict: string;
  eligible_rows: number;
  eligible_registrable_domains?: number;
  ungroupable_rows_missing_registrable_domain?: number;
  overall_phishing_rate_pct?: number;
  largest_single_domain?: string;
  largest_single_domain_rows?: number;
  largest_single_domain_share_pct?: number;
  max_split_row_deviation_pp?: number;
  max_split_class_deviation_pp?: number;
  zero_leakage_verified?: boolean;
  domain_overlaps?: { train_val: number; train_test: number; val_test: number };
  canonical_url_overlaps?: { train_val: number; train_test: number; val_test: number };
  splits?: {
    train: DatasetSplitStats;
    val: DatasetSplitStats;
    test: DatasetSplitStats;
  };
}

export interface PerDatasetAuditEntry {
  dataset_id: string;
  display_name: string;
  has_raw_urls: boolean;
  class_counts?: {
    legitimate_0: number;
    phishing_1: number;
    unmapped_or_missing: number;
  };
  within_dataset_duplicates?: {
    total_rows: number;
    unique_exact_urls: number;
    exact_duplicate_rows: number;
    exact_duplicate_rate_pct: number;
    unique_canonical_urls: number;
    canonical_duplicate_rows: number;
    canonical_duplicate_rate_pct: number;
    within_dataset_conflict_urls: number;
    unique_registrable_domains: number;
    domains_in_both_classes: number;
  };
  url_and_bias_audit?: {
    total_rows: number;
    class_percentages?: { legitimate_0_pct: number; phishing_1_pct: number };
    overall?: {
      https_rate_pct?: number;
      root_only_path_rate_pct?: number;
      unique_registrable_domains?: number;
      domain_diversity_ratio?: number;
    };
    bias_diagnostics?: {
      both_classes_present?: boolean;
      https_rate_gap_legit_minus_phish_pp?: number;
      root_only_rate_gap_legit_minus_phish_pp?: number;
      bias_warning_flags?: string[];
    };
  };
}

export interface LabelConflictSummary {
  total_conflicting_canonical_urls?: number;
  total_conflicting_rows?: number;
  within_source_conflict_urls?: number;
  cross_source_conflict_urls?: number;
  conflicts_by_source_pair?: Record<string, number>;
}

export interface PslProvenance {
  library?: string;
  library_version?: string;
  psl_source?: string;
  psl_snapshot_sha256?: string;
  include_psl_private_domains?: boolean;
  live_network_fetch_disabled?: boolean;
  live_dns_queries_disabled?: boolean;
}

export interface ResearchDatasetResponse {
  schema_version: string;
  status: ResearchArtifactStatus;
  total_dataset_tables: number | null;
  psl_provenance: PslProvenance;
  datasets: DatasetCatalogEntry[];
  quality_audit: {
    per_dataset_audit?: Record<string, PerDatasetAuditEntry>;
    label_conflict_summary?: LabelConflictSummary;
    preliminary_grouped_split_feasibility?: Record<string, DatasetSplitFeasibility>;
  };
  lineage_summary: {
    policy?: string;
    documented_lineage_edges?: Array<Record<string, unknown>>;
    empirically_detected_overlap_edges?: Array<Record<string, unknown>>;
    dataset_unique_counts?: Record<
      string,
      {
        unique_exact_urls: number;
        unique_canonical_urls: number;
        unique_registrable_domains: number;
      }
    >;
  };
  sources: ResearchSourceMeta[];
}

// ---------------------------------------------------------------------------
// 3. GET /api/v1/research/models
// ---------------------------------------------------------------------------

export type ClassifierKey =
  | "logistic_regression"
  | "decision_tree"
  | "random_forest"
  | "knn"
  | "naive_bayes"
  | "svm";

export interface ConfusionMatrixCounts {
  tn: number;
  fp: number;
  fn: number;
  tp: number;
  tn_pct: number;
  fp_pct: number;
  fn_pct: number;
  tp_pct: number;
}

export interface ClassifierMetricsBlock {
  positive_class: number;
  support_total: number;
  support_legitimate_0: number;
  support_phishing_1: number;
  predicted_phishing_1: number;
  accuracy: number;
  precision: number;
  recall: number;
  f1_score: number;
  specificity: number;
  false_positive_rate: number;
  roc_auc: number | null;
  pr_auc: number | null;
  brier_score?: number | null;
  log_loss?: number | null;
  score_type: string;
  confusion_matrix: ConfusionMatrixCounts;
  false_alarms_fp: number;
  missed_phishing_fn: number;
}

export interface BootstrapCIInterval {
  mean: number;
  ci_lower: number;
  ci_upper: number;
}

export interface ModelValidationEntry {
  model_name: string;
  score_type: string;
  selected_hyperparameters?: Record<string, unknown>;
  training_subset_info?: {
    subset_used: boolean;
    actual_rows_selected: number;
    full_training_rows: number;
    subset_share_of_train_pct: number;
    domains_selected: number;
  };
  fit_time_seconds: number;
  latency?: {
    single_url_latency_ms: number;
    batch_latency_ms_per_1000_urls: number;
  };
  default_threshold: number;
  selected_operating_threshold: number;
  default_val_metrics: ClassifierMetricsBlock;
  locked_val_metrics: ClassifierMetricsBlock;
}

export interface ModelTestEntry {
  model_name: string;
  locked_threshold: number;
  score_type: string;
  test_metrics: ClassifierMetricsBlock;
  domain_grouped_bootstrap_ci?: {
    method: string;
    n_bootstrap: number;
    n_domains: number;
    confidence_level: number;
    intervals: Record<string, BootstrapCIInterval>;
  };
}

export interface ExternalModelEntry {
  locked_threshold: number;
  score_type: string;
  metrics: ClassifierMetricsBlock;
}

export interface ExternalBenchmarkBlock {
  dataset_summary?: {
    dataset_id: string;
    total_valid_rows: number;
    filtered_overlapping_domain_or_url_rows: number;
    unseen_rows: number;
    unseen_legitimate_0: number;
    unseen_phishing_1: number;
    unseen_registrable_domains: number;
  };
  models?: Record<string, ExternalModelEntry>;
}

export interface HyperparameterTuningModel {
  model_name: string;
  cv_strategy: string;
  selection_metric: string;
  num_trials: number;
  training_rows_used_in_cv: number;
  selected_params: Record<string, unknown>;
  best_cv_pr_auc_mean: number;
  best_cv_pr_auc_std: number;
  best_cv_roc_auc_mean: number;
  best_cv_f1_default_mean: number;
  best_overfitting_f1_gap: number;
  total_tuning_seconds: number;
}

export interface BaselineEntry {
  strategy: string;
  train_time_seconds?: number;
  metrics: ClassifierMetricsBlock;
}

export interface ResearchModelsResponse {
  schema_version: string;
  status: ResearchArtifactStatus;
  corpus_version: string | null;
  feature_schema_version: string | null;
  split_id: string | null;
  selection_decision: {
    selection_stage?: string;
    provisional_production_candidate?: string;
    best_overall_validation_candidate?: string;
    best_interpretable_baseline?: string;
    selection_policy?: string;
  };
  baselines_validation: Record<string, BaselineEntry>;
  baselines_test: Record<string, BaselineEntry>;
  models_validation: Record<string, ModelValidationEntry>;
  models_test: Record<string, ModelTestEntry>;
  external_benchmark_url_phish_v2: ExternalBenchmarkBlock;
  hyperparameter_tuning: Record<string, HyperparameterTuningModel>;
  sources: ResearchSourceMeta[];
}

// ---------------------------------------------------------------------------
// 4. GET /api/v1/research/metrics
// ---------------------------------------------------------------------------

export interface ReliabilityBin {
  bin_index: number;
  bin_lower: number;
  bin_upper: number;
  count: number;
  mean_predicted_score: number | null;
  empirical_phishing_rate: number | null;
  abs_calibration_gap: number | null;
}

export interface ModelCalibrationEntry {
  applicable: boolean;
  score_type: string;
  calibration_applied: boolean;
  binning_method?: string;
  brier_score?: number | null;
  log_loss?: number | null;
  ece_uniform_10bin?: number | null;
  ece_quantile_10bin?: number | null;
  mean_predicted_score?: number | null;
  empirical_phishing_rate?: number | null;
  reliability_bins?: ReliabilityBin[];
  interpretation_warning?: string;
}

export interface ThresholdSweepRow {
  threshold: number;
  precision: number;
  recall: number;
  f1_score: number;
  specificity: number;
  false_positive_rate: number;
  accuracy: number;
  tn?: number;
  fp?: number;
  fn?: number;
  tp?: number;
}

export interface ModelThresholdAnalysis {
  score_type: string;
  selection_policy?: string;
  selected_threshold: number;
  provisional_operating_point?: ThresholdSweepRow;
  default_threshold_point?: ThresholdSweepRow;
  operating_points?: Record<string, ThresholdSweepRow>;
  sweep_table?: ThresholdSweepRow[];
}

export interface SubgroupRow {
  subgroup_dimension: string;
  subgroup_value: string;
  support_total: number;
  support_legitimate_0: number;
  support_phishing_1: number;
  stability_status: string;
  is_stable_two_class: boolean;
  accuracy: number | null;
  precision: number | null;
  recall: number | null;
  f1_score: number | null;
  specificity: number | null;
  false_positive_rate: number | null;
  roc_auc: number | null;
  pr_auc: number | null;
  false_alarms_fp: number;
  missed_phishing_fn: number;
}

export interface ModelSubgroupEvaluation {
  min_total_rule?: number;
  min_per_class_rule?: number;
  dimensions?: Record<string, SubgroupRow[]>;
}

export interface ResearchMetricsResponse {
  schema_version: string;
  status: ResearchArtifactStatus;
  selected_model_filter: string | null;
  calibration: {
    validation?: Record<string, ModelCalibrationEntry | null>;
    test?: Record<string, ModelCalibrationEntry | null>;
  };
  threshold_analysis: Record<string, ModelThresholdAnalysis | null>;
  subgroup_evaluation: {
    champion_validation?: ModelSubgroupEvaluation;
    all_models_test?: Record<string, ModelSubgroupEvaluation | null>;
  };
  external_benchmark: ExternalBenchmarkBlock;
  sources: ResearchSourceMeta[];
}

// ---------------------------------------------------------------------------
// 5. GET /api/v1/research/pca
// ---------------------------------------------------------------------------

export interface PcaVariantExperiment {
  preprocessing_mode: string;
  random_state: number;
  n_train_rows: number;
  n_original_features: number;
  fit_time_seconds: number;
  explained_variance_ratio: number[];
  cumulative_explained_variance: number[];
  eigenvalues: number[];
  kaiser_eigenvalue_ge_1_count: number;
  components_for_targets: { var_80: number; var_90: number; var_95: number };
  variance_at_targets: { var_80: number; var_90: number; var_95: number };
  n_val_rows: number;
  val_transform_time_seconds: number;
  val_variance_at_targets: { var_80: number; var_90: number; var_95: number };
}

export interface PcaLoadingItem {
  principal_component: string;
  pc_index: number;
  pc_explained_variance_ratio: number;
  pc_eigenvalue: number;
  original_feature: string;
  feature_group: string;
  loading: number;
  abs_loading: number;
  squared_loading_share: number;
}

export interface PcaClassificationRow {
  model_name: string;
  feature_representation: string;
  preprocessing_mode: string;
  n_components: number;
  training_rows: number;
  training_coverage: string;
  val_selected_threshold: number;
  val_accuracy: number;
  val_precision: number;
  val_recall: number;
  val_f1: number;
  val_specificity: number;
  val_fpr: number;
  val_roc_auc: number;
  val_pr_auc: number;
  fit_time_seconds: number;
  single_url_latency_ms: number;
}

export interface ResearchPCAResponse {
  schema_version: string;
  status: ResearchArtifactStatus;
  research_only_boundary_notice: string;
  pca_analysis: {
    generated_at_utc?: string;
    corpus_version?: string;
    feature_schema_version?: string;
    primary_preprocessing_mode?: string;
    experiments?: Record<string, PcaVariantExperiment>;
    top_loadings_by_pc?: Record<string, PcaLoadingItem[]>;
    runtime_seconds?: number;
  };
  pca_classification_comparison: {
    generated_at_utc?: string;
    primary_pca_mode?: string;
    pca_component_targets?: { var_80: number; var_90: number; var_95: number };
    comparisons?: PcaClassificationRow[];
  };
  sources: ResearchSourceMeta[];
}

// ---------------------------------------------------------------------------
// 6. GET /api/v1/research/clustering
// ---------------------------------------------------------------------------

export interface KMeansSweepRow {
  algorithm: string;
  feature_space: string;
  k: number;
  n_rows_fit: number;
  inertia: number;
  n_iter: number;
  fit_time_seconds: number;
  silhouette_score: number;
  davies_bouldin_index: number;
  calinski_harabasz_score: number;
  posthoc_ari_train_sample?: number;
  posthoc_nmi_train_sample?: number;
  posthoc_ari_full_train?: number;
  posthoc_nmi_full_train?: number;
}

export interface ClusterProfileRow {
  cluster_id: number;
  cluster_label: string;
  record_count: number;
  share_pct: number;
  unique_registrable_domains: number;
  legitimate_count: number;
  phishing_count: number;
  legitimate_pct: number;
  phishing_pct: number;
  mean_url_length?: number;
  mean_hostname_length?: number;
  mean_path_length?: number;
  mean_url_entropy?: number;
}

export interface ClusterInternalMetrics {
  metrics_valid: boolean;
  status_note: string;
  n_total: number;
  n_clustered_non_noise: number;
  n_clusters: number;
  n_noise: number;
  noise_pct: number;
  silhouette_score: number;
  davies_bouldin_index: number;
  calinski_harabasz_score: number;
}

export interface PosthocLabelDiagnostics {
  diagnostic_only_warning?: string;
  ari_all: number;
  nmi_all: number;
  ari_non_noise?: number;
  nmi_non_noise?: number;
}

export interface ResearchClusteringResponse {
  schema_version: string;
  status: ResearchArtifactStatus;
  research_only_boundary_notice: string;
  kmeans: {
    feature_space?: string;
    preprocessing_mode?: string;
    exact_sample_info?: {
      total_available_rows: number;
      total_available_domains: number;
      actual_rows_selected: number;
      unique_domains_selected: number;
    };
    k_selection?: {
      selected_k: number;
      max_silhouette_k_overall: number;
      max_silhouette_score_overall: number;
      selection_rationale: string;
    };
    k_sweep_exact?: KMeansSweepRow[];
    k_sweep_minibatch?: KMeansSweepRow[];
    pca_90pct_space_comparison?: {
      pca_components_90pct: number;
      k: number;
      silhouette_score: number;
      davies_bouldin_index: number;
      calinski_harabasz_score: number;
      posthoc_ari_train_sample: number;
      posthoc_nmi_train_sample: number;
    };
    selected_k_validation_summary?: {
      selected_k: number;
      val_rows_projected: number;
      internal_metrics?: ClusterInternalMetrics;
      posthoc_label_diagnostics?: PosthocLabelDiagnostics;
      cluster_profiles?: ClusterProfileRow[];
    };
  };
  dbscan: {
    hard_sample_cap?: number;
    final_stage?: string;
    final_sample_info?: {
      actual_rows_selected: number;
      unique_domains_selected: number;
    };
    selected_parameters?: {
      feature_space: string;
      metric: string;
      min_samples: number;
      eps: number;
      kdist_quantile_from_pilot: number;
    };
    parameter_sweep_5k?: Array<{
      min_samples: number;
      kdist_quantile: number;
      eps: number;
      n_clusters: number;
      n_noise: number;
      noise_pct: number;
      largest_cluster_pct: number;
      silhouette_non_noise: number | null;
      davies_bouldin_non_noise: number | null;
      posthoc_ari_all: number;
      posthoc_nmi_all: number;
    }>;
    final_run_summary?: {
      sample_size: number;
      fit_time_seconds: number;
      internal_metrics?: ClusterInternalMetrics;
      posthoc_label_diagnostics?: PosthocLabelDiagnostics;
      noise_vs_clustered_analysis?: {
        noise_count: number;
        noise_pct: number;
        noise_phishing_pct: number;
        noise_legitimate_pct: number;
        clustered_phishing_pct: number;
        interpretation_note: string;
      };
      cluster_profiles?: ClusterProfileRow[];
    };
  };
  sources: ResearchSourceMeta[];
}

// ---------------------------------------------------------------------------
// 7. GET /api/v1/research/regression
// ---------------------------------------------------------------------------

export interface RegressionMetricBlock {
  n_samples: number;
  mae: number;
  mse: number;
  rmse: number;
  r2: number;
  median_abs_error: number;
  pct_within_0_5_log10?: number;
  pct_within_1_0_log10?: number;
}

export interface RegressionModelEntry {
  model_name: string;
  n_input_columns: number;
  fit_time_seconds: number;
  val_predict_seconds?: number;
  selected_alpha?: number;
  val_metrics: RegressionMetricBlock;
  test_metrics: RegressionMetricBlock;
}

export interface ResearchRegressionResponse {
  schema_version: string;
  status: ResearchArtifactStatus;
  supplementary_study_separation_notice: string;
  port_grouping_limitation_note: string;
  dataset_audit: {
    dataset_id?: string;
    official_source?: string;
    license?: string;
    citation?: string;
    zip_sha256_verified?: boolean;
    raw_rows?: number;
    raw_columns?: number;
    raw_null_values?: number;
    exact_duplicates_removed?: number;
    deduplicated_rows?: number;
    rows_excluded_sub_ms_or_zero?: number;
    eligible_continuous_rows?: number;
    target_raw_column?: string;
    target_model_column?: string;
    target_unique_values?: number;
    numeric_feature_count?: number;
    categorical_feature_count?: number;
    excluded_leakage_columns_count?: number;
    split_strategy?: string;
    group_overlaps?: { train_val: number; train_test: number; val_test: number };
    split_counts?: Record<
      string,
      { rows: number; unique_id_orig_p: number; target_mean: number; target_std: number }
    >;
  };
  regression_results: {
    supplementary_research_notice?: string;
    random_seed?: number;
    best_validation_model?: string;
    simple_linear_selected_feature?: string;
    simple_linear_train_abs_r?: number;
    models?: Record<string, RegressionModelEntry>;
  };
  sources: ResearchSourceMeta[];
}

// ---------------------------------------------------------------------------
// 8. GET /api/v1/research/explainability
// ---------------------------------------------------------------------------

export interface FeatureImportanceItem {
  feature: string;
  importance?: number;
  coefficient?: number;
  abs_coefficient?: number;
  pr_auc_drop_mean?: number;
  pr_auc_drop_std?: number;
  direction?: string;
}

export interface ModelFeatureImportanceBlock {
  model_name: string;
  method: string;
  features: FeatureImportanceItem[];
}

export interface ErrorCategoryStat {
  count: number;
  share_of_fps_pct?: number;
  share_of_fns_pct?: number;
}

export interface SplitErrorSummary {
  total_evaluated: number;
  total_false_positives: number;
  total_false_negatives: number;
  false_positive_rate_pct: number;
  false_negative_rate_pct: number;
  fp_by_source?: Record<string, number>;
  fn_by_source?: Record<string, number>;
  fp_categories?: Record<string, ErrorCategoryStat>;
  fn_categories?: Record<string, ErrorCategoryStat>;
}

export interface ErrorSampleRow {
  dataset_id: string | null;
  registrable_domain: string | null;
  defanged_url: string;
  standard_label: number | null;
  predicted_label: number | null;
  raw_score: number | null;
  error_type: string | null;
}

export interface ErrorSamplePage {
  split: string;
  error_type_filter: string | null;
  total_rows: number;
  page: number;
  page_size: number;
  total_pages: number;
  items: ErrorSampleRow[];
}

export interface ResearchExplainabilityResponse {
  schema_version: string;
  status: ResearchArtifactStatus;
  feature_importance: {
    generated_at_utc?: string;
    models?: Record<string, ModelFeatureImportanceBlock>;
  };
  feature_quality_summary: {
    feature_schema_version?: string;
    rows_audited?: number;
    feature_count?: number;
    constant_features?: string[];
    near_constant_features?: string[];
    high_correlation_pairs?: Array<{
      feature_a: string;
      feature_b: string;
      pearson_r: number;
      spearman_rho: number;
    }>;
    excluded_candidate_is_https_audit?: {
      candidate_feature: string;
      status: string;
      cramers_v_with_target: number;
      cramers_v_with_dataset_source: number;
      legit_https_rate_pct: number;
      phish_https_rate_pct: number;
      justification: string;
    };
  };
  error_analysis: {
    generated_at_utc?: string;
    champion_model?: string;
    champion_threshold?: number;
    validation_errors?: SplitErrorSummary;
    test_errors?: SplitErrorSummary;
  };
  error_samples: ErrorSamplePage | null;
  sources: ResearchSourceMeta[];
}

// ---------------------------------------------------------------------------
// Supporting Existing Read-Only Endpoints (/api/v1/brands, /api/v1/models/current)
// ---------------------------------------------------------------------------

export interface VerifiedBrandSummary {
  brand_id: string;
  display_name: string;
  legal_entity: string;
  category: string;
  region: string;
  primary_domain: string;
  official_domain_count: number;
  hosts_user_generated_content: boolean;
  verified_domain_does_not_imply_page_safety: boolean;
}

export interface BrandListResponse {
  schema_version: string;
  registry_version: string;
  last_updated: string;
  total_verified_organizations: number;
  filtered_count: number;
  page: number;
  page_size: number;
  total_pages: number;
  categories_available: string[];
  items: VerifiedBrandSummary[];
}

export interface CurrentModelResponse {
  schema_version: string;
  status: string;
  model_name: string;
  model_version: string;
  role: string;
  artifact_integrity_status: string;
  artifact_sha256_prefix: string;
  feature_schema_version: string;
  feature_count: number;
  training_dataset_id: string;
  training_split_id: string;
  positive_class_definition: string;
  operating_threshold: number;
  score_type: string;
  score_semantics: string;
  calibrated_probability: boolean;
  training_date_utc: string;
  validation_summary: Record<string, number | null>;
  test_summary: Record<string, number | null>;
  external_benchmark_summary: Record<string, number | null>;
  known_limitations: string[];
  provisional_notice: string;
}
