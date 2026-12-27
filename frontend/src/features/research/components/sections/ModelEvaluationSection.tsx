import { useState } from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { Badge } from "../../../../components/ui/Badge";
import { Card } from "../../../../components/ui/Card";
import type { ResourceSlice } from "../../hooks/useResearchStore";
import type {
  ClassifierKey,
  ClassifierMetricsBlock,
  CurrentModelResponse,
  ResearchMetricsResponse,
  ResearchModelsResponse,
} from "../../schemas/researchTypes";
import {
  CLASSIFIER_ORDER,
  formatClassifierName,
  formatDecimal,
  formatInt,
  formatRatioAsPct,
  SCORE_DISCLAIMER,
} from "../../utils/researchFormatters";
import { CalloutBanner } from "../common/CalloutBanner";
import { ChartCard } from "../common/ChartCard";
import { ConfusionMatrixView } from "../common/ConfusionMatrixView";
import { MetricCard } from "../common/MetricCard";
import { SectionFrame } from "../common/SectionFrame";
import styles from "../common/research.module.css";

type EvaluationSplit = "test" | "validation";

export interface ModelEvaluationSectionProps {
  models: ResourceSlice<ResearchModelsResponse>;
  metrics: ResourceSlice<ResearchMetricsResponse>;
  currentModel: ResourceSlice<CurrentModelResponse>;
  onRetryModels: () => void;
  onRetryMetrics: () => void;
}

const SHORT_MODEL_NAMES: Record<string, string> = {
  logistic_regression: "LogReg",
  decision_tree: "DecTree",
  random_forest: "RF",
  knn: "KNN",
  naive_bayes: "NB",
  svm: "SVM",
};

function getMetricsForSplit(
  modelsData: ResearchModelsResponse,
  modelKey: ClassifierKey,
  split: EvaluationSplit,
): { metrics: ClassifierMetricsBlock | null; threshold: number | null } {
  if (split === "test") {
    const entry = modelsData.models_test[modelKey];
    return { metrics: entry?.test_metrics ?? null, threshold: entry?.locked_threshold ?? null };
  }
  else {
    const entry = modelsData.models_validation[modelKey];
    return {
      metrics: entry?.locked_val_metrics ?? null,
      threshold: entry?.selected_operating_threshold ?? null,
    };
  }
}

export function ModelEvaluationSection({
  models,
  metrics,
  onRetryModels,
  onRetryMetrics,
}: ModelEvaluationSectionProps) {
  const [activeSplit, setActiveSplit] = useState<EvaluationSplit>("test");
  const [selectedModel, setSelectedModel] = useState<ClassifierKey>("random_forest");

  const modelsData = models.data;
  const metricsData = metrics.data;

  const splitLabel =
    activeSplit === "test"
      ? "Held-Out Test Split"
      : "Validation Split (Locked Threshold)";

  const comparisonRows = modelsData
    ? CLASSIFIER_ORDER.map((key) => {
        const current = getMetricsForSplit(modelsData, key, activeSplit);
        const testEntry = modelsData.models_test[key];
        return {
          key,
          label: formatClassifierName(key),
          shortLabel: SHORT_MODEL_NAMES[key] ?? key,
          threshold: current.threshold,
          metrics: current.metrics,
          testF1Pct: testEntry?.test_metrics ? Number((testEntry.test_metrics.f1_score * 100).toFixed(2)) : null,
          testFprPct: testEntry?.test_metrics
            ? Number((testEntry.test_metrics.false_positive_rate * 100).toFixed(2))
            : null,
          precisionPct: current.metrics ? Number((current.metrics.precision * 100).toFixed(2)) : null,
          recallPct: current.metrics ? Number((current.metrics.recall * 100).toFixed(2)) : null,
        };
      })
    : [];

  const baselines =
    activeSplit === "test"
      ? Object.entries(modelsData?.baselines_test ?? {})
      : activeSplit === "validation"
        ? Object.entries(modelsData?.baselines_validation ?? {})
        : [];

  const selectedDetail = modelsData
    ? getMetricsForSplit(modelsData, selectedModel, activeSplit)
    : { metrics: null, threshold: null };
  const selectedValMeta = modelsData?.models_validation?.[selectedModel];
  const selectedTestMeta = modelsData?.models_test?.[selectedModel];
  const selectedTuning = modelsData?.hyperparameter_tuning?.[selectedModel];

  const selectedThresholdAnalysis = metricsData?.threshold_analysis?.[selectedModel];
  const sweepChartData = (selectedThresholdAnalysis?.sweep_table ?? []).map((row) => ({
    threshold: Number(row.threshold.toFixed(2)),
    precision: Number((row.precision * 100).toFixed(2)),
    recall: Number((row.recall * 100).toFixed(2)),
    f1: Number((row.f1_score * 100).toFixed(2)),
    fpr: Number((row.false_positive_rate * 100).toFixed(2)),
  }));

  const selectedCalibration = metricsData?.calibration?.test?.[selectedModel];
  const calibrationChartData = (selectedCalibration?.reliability_bins ?? [])
    .filter((b) => b.count > 0 && b.mean_predicted_score !== null && b.empirical_phishing_rate !== null)
    .map((b) => ({
      bin: `${b.bin_lower.toFixed(1)}–${b.bin_upper.toFixed(1)}`,
      predicted: Number(((b.mean_predicted_score ?? 0) * 100).toFixed(2)),
      empirical: Number(((b.empirical_phishing_rate ?? 0) * 100).toFixed(2)),
      count: b.count,
    }));


  return (
    <SectionFrame
      id="models"
      title="Six-Model Classification Evaluation"
      description="Compare six classifiers on internal validation and held-out test sets grouped by domain."
      isLoading={models.status === "loading" || models.status === "idle"}
      error={models.error}
      onRetry={onRetryModels}
      artifactStatus={modelsData?.status}
      sources={modelsData?.sources}
    >
      {modelsData && (
        <>
          <CalloutBanner
            tone="warning"
            title="Interpreting internal results" testId="model-scope"
          >
            Performance may vary on domains from other sources.{" "}
            <strong>{SCORE_DISCLAIMER}</strong>
          </CalloutBanner>

          {/* Split Selector Bar */}
          <div className={styles.controlBar}>
            <div className={styles.segmented} role="tablist" aria-label="Evaluation split">
              <button
                type="button"
                role="tab"
                aria-selected={activeSplit === "test"}
                className={`${styles.segBtn} ${activeSplit === "test" ? styles.segBtnActive : ""}`}
                onClick={() => setActiveSplit("test")}
              >
                Held-Out Test
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={activeSplit === "validation"}
                className={`${styles.segBtn} ${activeSplit === "validation" ? styles.segBtnActive : ""}`}
                onClick={() => setActiveSplit("validation")}
              >
                Validation (Locked)
              </button>
            </div>

            <div style={{ display: "flex", gap: "8px", flexWrap: "wrap", alignItems: "center" }}>
              <Badge tone="info">
                Active classifier{" "}
                {formatClassifierName(modelsData.selection_decision?.provisional_production_candidate)}
              </Badge>
            </div>
          </div>

          {/* 6-Model Comparison Table */}
          <Card padding="md">
            <div className={styles.cardHeader}>
              <div>
                <h3 className={styles.cardTitle}>Model Comparison Table — {splitLabel}</h3>
                <p className={styles.cardSub}>
                  Select a model to see its errors, thresholds and calibration below. Scroll the table sideways for more metrics.
                </p>
              </div>
              <Badge tone="neutral">6 Classifiers + Baselines</Badge>
            </div>

            <div className={styles.tableWrap}>
              <table className={styles.dataTable} data-testid="model-comparison-table">
                <thead>
                  <tr>
                    <th>Model</th>
                    <th className={styles.numCell}>Threshold</th>
                    <th className={styles.numCell}>Accuracy</th>
                    <th className={styles.numCell}>Precision</th>
                    <th className={styles.numCell}>Recall</th>
                    <th className={styles.numCell}>F1-Score</th>
                    <th className={styles.numCell}>FPR</th>
                    <th className={styles.numCell}>ROC-AUC</th>
                    <th className={styles.numCell}>PR-AUC</th>
                    <th className={styles.numCell}>Support (n)</th>
                  </tr>
                </thead>
                <tbody>
                  {comparisonRows.map((row) => {
                    const isSel = row.key === selectedModel;
                    const isChamp =
                      row.key === modelsData.selection_decision?.provisional_production_candidate;
                    return (
                      <tr
                        key={row.key}
                        className={`${styles.rowClickable} ${isSel ? styles.rowSelected : ""}`}
                        onClick={() => setSelectedModel(row.key)}
                        data-testid={`model-row-${row.key}`}
                      >
                        <td>
                          <div style={{ display: "flex", alignItems: "center", gap: "6px", flexWrap: "wrap" }}>
                            <button type="button" className={styles.modelChoice} aria-pressed={isSel}
                              onClick={(event) => { event.stopPropagation(); setSelectedModel(row.key); }}>
                              {row.label}
                            </button>
                            {isChamp && <Badge tone="info">Active</Badge>}
                          </div>
                        </td>
                        <td className={styles.numCell}>
                          {row.threshold !== null ? formatDecimal(row.threshold, 2) : "—"}
                        </td>
                        <td className={styles.numCell}>{formatRatioAsPct(row.metrics?.accuracy)}</td>
                        <td className={styles.numCell}>{formatRatioAsPct(row.metrics?.precision)}</td>
                        <td className={styles.numCell}>{formatRatioAsPct(row.metrics?.recall)}</td>
                        <td className={styles.numCell}>
                          <strong>{formatRatioAsPct(row.metrics?.f1_score)}</strong>
                        </td>
                        <td className={styles.numCell}>
                          {formatRatioAsPct(row.metrics?.false_positive_rate)}
                        </td>
                        <td className={styles.numCell}>{formatDecimal(row.metrics?.roc_auc)}</td>
                        <td className={styles.numCell}>{formatDecimal(row.metrics?.pr_auc)}</td>
                        <td className={styles.numCell}>{formatInt(row.metrics?.support_total)}</td>
                      </tr>
                    );
                  })}
                  {baselines.map(([bKey, bEntry]) => (
                    <tr key={bKey} style={{ backgroundColor: "var(--color-bg)" }}>
                      <td>
                        <span style={{ color: "var(--color-text-secondary)" }}>
                          {formatClassifierName(bKey)}
                        </span>
                      </td>
                      <td className={styles.numCell}>—</td>
                      <td className={styles.numCell}>{formatRatioAsPct(bEntry.metrics?.accuracy)}</td>
                      <td className={styles.numCell}>{formatRatioAsPct(bEntry.metrics?.precision)}</td>
                      <td className={styles.numCell}>{formatRatioAsPct(bEntry.metrics?.recall)}</td>
                      <td className={styles.numCell}>{formatRatioAsPct(bEntry.metrics?.f1_score)}</td>
                      <td className={styles.numCell}>
                        {formatRatioAsPct(bEntry.metrics?.false_positive_rate)}
                      </td>
                      <td className={styles.numCell}>{formatDecimal(bEntry.metrics?.roc_auc)}</td>
                      <td className={styles.numCell}>{formatDecimal(bEntry.metrics?.pr_auc)}</td>
                      <td className={styles.numCell}>{formatInt(bEntry.metrics?.support_total)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Card>

            <ChartCard
              title={`Precision vs Recall — ${splitLabel}`}
              subtitle="Percentage (%) across all six classifiers at their locked validation thresholds"
              ariaLabel={`Grouped bar chart comparing precision and recall percentages across all six models on ${splitLabel}.`}
              hasData={comparisonRows.length > 0}
              testId="precision-recall-chart"
              caption="Precision measures how many flagged URLs are truly phishing; Recall measures what share of actual phishing URLs are caught."
            >
              <ResponsiveContainer width="100%" height={270}>
                <BarChart
                  data={comparisonRows}
                  margin={{ top: 10, right: 12, left: 0, bottom: 8 }}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke="#E5EAF2" />
                  <XAxis dataKey="shortLabel" interval={0} tick={{ fontSize: 11, fill: "#4B5C77" }} />
                  <YAxis domain={[0, 100]} unit="%" tick={{ fontSize: 11, fill: "#4B5C77" }} />
                  <Tooltip
                    formatter={(v: unknown) => [`${v}%`, ""]}
                    contentStyle={{ borderRadius: 10, borderColor: "#E5EAF2", fontSize: 12 }}
                  />
                  <Legend wrapperStyle={{ fontSize: 12 }} />
                  <Bar
                    dataKey="precisionPct"
                    name="Precision (%)"
                    fill="#17243D"
                    radius={[4, 4, 0, 0]}
                    isAnimationActive={false}
                  />
                  <Bar
                    dataKey="recallPct"
                    name="Recall (%)"
                    fill="#177245"
                    radius={[4, 4, 0, 0]}
                    isAnimationActive={false}
                  />
                </BarChart>
              </ResponsiveContainer>
            </ChartCard>

          {/* Interactive Model Detail & Confusion Matrix Panel */}
          <Card padding="md" data-testid="model-detail-panel">
            <div className={styles.cardHeader}>
              <div>
                <h3 className={styles.cardTitle}>
                  Model Detail &amp; Confusion Matrix: {formatClassifierName(selectedModel)}
                </h3>
                <p className={styles.cardSub}>
                  Inspect exact counts, latency, tuning coverage, bootstrap confidence intervals,
                  and threshold/calibration diagnostics for any classifier.
                </p>
              </div>
              <div style={{ display: "flex", gap: "8px", flexWrap: "wrap", alignItems: "center" }}>
                <label htmlFor="model-detail-select" className="sr-only">
                  Select classifier to inspect
                </label>
                <select
                  id="model-detail-select"
                  className={styles.selectInput}
                  value={selectedModel}
                  onChange={(e) => setSelectedModel(e.target.value as ClassifierKey)}
                >
                  {CLASSIFIER_ORDER.map((key) => (
                    <option key={key} value={key}>
                      {formatClassifierName(key)}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <div className={styles.kpiGrid} style={{ marginBottom: "var(--space-5)" }}>
              <MetricCard
                label="Operating Threshold"
                value={selectedDetail.threshold !== null ? formatDecimal(selectedDetail.threshold, 2) : "Unavailable"}
                caption={`Score type: ${selectedDetail.metrics?.score_type ?? "Unavailable"}`}
              />
              <MetricCard
                label="Training Coverage"
                value={
                  selectedValMeta?.training_subset_info
                    ? `${selectedValMeta.training_subset_info.subset_share_of_train_pct}%`
                    : "Unavailable"
                }
                caption={
                  selectedValMeta?.training_subset_info
                    ? `${formatInt(selectedValMeta.training_subset_info.actual_rows_selected)} of ${formatInt(selectedValMeta.training_subset_info.full_training_rows)} train rows`
                    : undefined
                }
              />
              <MetricCard
                label="Single-URL Latency"
                value={
                  selectedValMeta?.latency
                    ? `${selectedValMeta.latency.single_url_latency_ms.toFixed(2)} ms`
                    : "Unavailable"
                }
                caption={
                  selectedValMeta
                    ? `Fit time: ${selectedValMeta.fit_time_seconds.toFixed(2)} s`
                    : undefined
                }
              />
              <MetricCard
                label="Held-Out Test F1 95% CI"
                value={
                  selectedTestMeta?.domain_grouped_bootstrap_ci?.intervals?.f1_score
                    ? `${formatRatioAsPct(selectedTestMeta.domain_grouped_bootstrap_ci.intervals.f1_score.ci_lower)} – ${formatRatioAsPct(selectedTestMeta.domain_grouped_bootstrap_ci.intervals.f1_score.ci_upper)}`
                    : "Unavailable"
                }
                caption={
                  selectedTestMeta?.domain_grouped_bootstrap_ci
                    ? `Domain-grouped cluster bootstrap (${selectedTestMeta.domain_grouped_bootstrap_ci.n_bootstrap} resamples)`
                    : undefined
                }
              />
            </div>

            <ConfusionMatrixView
              matrix={selectedDetail.metrics?.confusion_matrix}
              modelLabel={formatClassifierName(selectedModel)}
              splitLabel={splitLabel}
            />

            {selectedTuning && (
              <div style={{ marginTop: "var(--space-4)", fontSize: "var(--text-xs)", color: "var(--color-text-secondary)" }}>
                <strong>Selected Hyperparameters</strong> ({selectedTuning.cv_strategy},{" "}
                {selectedTuning.num_trials} trials, best CV PR-AUC{" "}
                {formatDecimal(selectedTuning.best_cv_pr_auc_mean)}):{" "}
                <code className={styles.monoWrap}>
                  {JSON.stringify(selectedTuning.selected_params)}
                </code>
              </div>
            )}
          </Card>

          {/* Threshold Trade-Off & Calibration Reliability Curves (from /api/v1/research/metrics) */}
          {metrics.error ? (
            <CalloutBanner tone="danger" title="Detailed threshold & calibration metrics unavailable">
              <span>
                Detailed metrics could not load ({metrics.error.message}). Core
                six-model comparisons above remain available.{" "}
              </span>
              <button
                type="button"
                onClick={onRetryMetrics}
                style={{ textDecoration: "underline", fontWeight: 600, color: "inherit" }}
              >
                Retry metrics
              </button>
            </CalloutBanner>
          ) : (
            <div className={styles.twoCol}>
              <ChartCard
                title={`Threshold Trade-Off Curve — ${formatClassifierName(selectedModel)}`}
                subtitle="Validation sweep showing how Precision, Recall, F1, and FPR respond to threshold changes"
                ariaLabel={`Line chart showing precision, recall, F1 score, and false-positive rate across decision thresholds for ${formatClassifierName(selectedModel)}.`}
                hasData={sweepChartData.length > 0}
                emptyMessage="Threshold data is unavailable for this classifier."
                caption="Compare precision and recall as the threshold changes. The table above lists ROC-AUC and PR-AUC."
                testId="threshold-sweep-chart"
              >
                <ResponsiveContainer width="100%" height={250}>
                  <LineChart data={sweepChartData} margin={{ top: 10, right: 16, left: 0, bottom: 8 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#E5EAF2" />
                    <XAxis dataKey="threshold" tick={{ fontSize: 11, fill: "#4B5C77" }} />
                    <YAxis domain={[0, 100]} unit="%" tick={{ fontSize: 11, fill: "#4B5C77" }} />
                    <Tooltip
                      formatter={(v: unknown) => [`${v}%`, ""]}
                      contentStyle={{ borderRadius: 10, borderColor: "#E5EAF2", fontSize: 12 }}
                    />
                    <Legend wrapperStyle={{ fontSize: 11 }} />
                    <Line
                      type="monotone"
                      dataKey="precision"
                      name="Precision (%)"
                      stroke="#17243D"
                      strokeWidth={2}
                      dot={false}
                      isAnimationActive={false}
                    />
                    <Line
                      type="monotone"
                      dataKey="recall"
                      name="Recall (%)"
                      stroke="#177245"
                      strokeWidth={2}
                      dot={false}
                      isAnimationActive={false}
                    />
                    <Line
                      type="monotone"
                      dataKey="f1"
                      name="F1 (%)"
                      stroke="#356DF3"
                      strokeWidth={2}
                      dot={false}
                      isAnimationActive={false}
                    />
                    <Line
                      type="monotone"
                      dataKey="fpr"
                      name="FPR (%)"
                      stroke="#C62828"
                      strokeWidth={2}
                      dot={false}
                      isAnimationActive={false}
                    />
                  </LineChart>
                </ResponsiveContainer>
              </ChartCard>

              <ChartCard
                title={`Score Reliability Bins (Test) — ${formatClassifierName(selectedModel)}`}
                subtitle={`${SCORE_DISCLAIMER} (ECE ${formatDecimal(selectedCalibration?.ece_uniform_10bin)})`}
                ariaLabel={`Line chart comparing mean predicted raw model score against empirical phishing rate across ten score bins for ${formatClassifierName(selectedModel)}.`}
                hasData={Boolean(selectedCalibration?.applicable && calibrationChartData.length > 0)}
                emptyMessage={
                  selectedCalibration && !selectedCalibration.applicable
                    ? `Score calibration bins are not applicable for ${formatClassifierName(selectedModel)} (${selectedCalibration.score_type}).`
                    : "Calibration reliability bins are currently loading or unavailable."
                }
                caption={
                  selectedCalibration?.interpretation_warning ??
                  SCORE_DISCLAIMER
                }
                testId="calibration-chart"
              >
                <ResponsiveContainer width="100%" height={250}>
                  <LineChart
                    data={calibrationChartData}
                    margin={{ top: 10, right: 16, left: 0, bottom: 8 }}
                  >
                    <CartesianGrid strokeDasharray="3 3" stroke="#E5EAF2" />
                    <XAxis dataKey="bin" tick={{ fontSize: 10, fill: "#4B5C77" }} />
                    <YAxis domain={[0, 100]} unit="%" tick={{ fontSize: 11, fill: "#4B5C77" }} />
                    <Tooltip
                      formatter={(v: unknown) => [`${v}%`, ""]}
                      contentStyle={{ borderRadius: 10, borderColor: "#E5EAF2", fontSize: 12 }}
                    />
                    <Legend wrapperStyle={{ fontSize: 11 }} />
                    <Line
                      type="monotone"
                      dataKey="predicted"
                      name="Mean Raw Score (%)"
                      stroke="#356DF3"
                      strokeWidth={2}
                      isAnimationActive={false}
                    />
                    <Line
                      type="monotone"
                      dataKey="empirical"
                      name="Empirical Phish Rate (%)"
                      stroke="#20B8D4"
                      strokeWidth={2}
                      isAnimationActive={false}
                    />
                  </LineChart>
                </ResponsiveContainer>
              </ChartCard>
            </div>
          )}

          {/* Everyday-English Metric Guide */}
          <Card padding="md">
            <h3 className={styles.cardTitle} style={{ marginBottom: "var(--space-3)" }}>
              Understanding these evaluation metrics in plain English
            </h3>
            <div className={styles.twoCol}>
              <div className={styles.proseList}>
                <div className={styles.proseListItem}>
                  <span className={styles.bulletDot} aria-hidden="true" />
                  <span>
                    <strong>Precision:</strong> Out of all URLs the model flags as phishing, how
                    many are genuinely phishing? Higher precision means fewer false alarms on safe
                    sites.
                  </span>
                </div>
                <div className={styles.proseListItem}>
                  <span className={styles.bulletDot} aria-hidden="true" />
                  <span>
                    <strong>Recall:</strong> Out of all truly phishing URLs in the dataset, what
                    share did the model successfully catch? Higher recall means fewer missed threats.
                  </span>
                </div>
              </div>
              <div className={styles.proseList}>
                <div className={styles.proseListItem}>
                  <span className={styles.bulletDot} aria-hidden="true" />
                  <span>
                    <strong>F1-Score:</strong> The harmonic mean balancing Precision and Recall into
                    one summary measure—sensitive when either false alarms or misses spike.
                  </span>
                </div>
                <div className={styles.proseListItem}>
                  <span className={styles.bulletDot} aria-hidden="true" />
                  <span>
                    <strong>False-Positive Rate (FPR):</strong> The percentage of legitimate
                    websites wrongly flagged. In real browsing, even a seemingly small FPR causes
                    frequent false warnings because most everyday links are benign.
                  </span>
                </div>
              </div>
            </div>
          </Card>
        </>
      )}
    </SectionFrame>
  );
}
