import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { Badge } from "../../../../components/ui/Badge";
import { Card } from "../../../../components/ui/Card";
import type { ResourceSlice } from "../../hooks/useResearchStore";
import type { ResearchRegressionResponse } from "../../schemas/researchTypes";
import {
  formatDecimal,
  formatInt,
  formatPctValue,
  REGRESSION_MODEL_LABELS,
  REGRESSION_MODEL_ORDER,
} from "../../utils/researchFormatters";
import { CalloutBanner } from "../common/CalloutBanner";
import { ChartCard } from "../common/ChartCard";
import { MetricCard } from "../common/MetricCard";
import { SectionFrame } from "../common/SectionFrame";
import styles from "../common/research.module.css";

export interface RegressionSectionProps {
  regression: ResourceSlice<ResearchRegressionResponse>;
  onRetry: () => void;
}

const SHORT_REG_NAMES: Record<string, string> = {
  dummy_mean: "Dummy Mean",
  dummy_median: "Dummy Med.",
  simple_linear_regression: "Simple Lin.",
  multiple_linear_regression: "OLS",
  ridge_regression: "Ridge (L2)",
  lasso_regression: "Lasso (L1)",
};

export function RegressionSection({ regression, onRetry }: RegressionSectionProps) {
  const data = regression.data;
  const audit = data?.dataset_audit;
  const regModels = data?.regression_results?.models ?? {};
  const bestKey = data?.regression_results?.best_validation_model;

  const modelRows = REGRESSION_MODEL_ORDER.filter((k) => Boolean(regModels[k])).map((key) => {
    const entry = regModels[key];
    return {
      key,
      label: REGRESSION_MODEL_LABELS[key] ?? key,
      shortLabel: SHORT_REG_NAMES[key] ?? key,
      entry,
      valR2: Number(entry.val_metrics.r2.toFixed(4)),
      testR2: Number(entry.test_metrics.r2.toFixed(4)),
      valRmse: Number(entry.val_metrics.rmse.toFixed(4)),
      testRmse: Number(entry.test_metrics.rmse.toFixed(4)),
      testMae: Number(entry.test_metrics.mae.toFixed(4)),
    };
  });

  const bestEntry = bestKey ? regModels[bestKey] : undefined;

  return (
    <SectionFrame
      id="regression"
      title="Supplementary Regression Study (UCI RT-IoT2022)"
      description="An independent continuous-target regression experiment predicting network flow duration—strictly separate from WebKnit's phishing URL classifier."
      isLoading={regression.status === "loading" || regression.status === "idle"}
      error={regression.error}
      onRetry={onRetry}
      artifactStatus={data?.status}
      sources={data?.sources}
    >
      {data && (
        <>
          <CalloutBanner
            tone="info"
            title="Independent Supplementary Study — Not Phishing URL Classification"
            testId="regression-separation-notice"
          >
            {data.supplementary_study_separation_notice}
          </CalloutBanner>

          <CalloutBanner
            tone="warning"
            title="Important Methodology Limitation — Port-Reuse Grouping Heuristic (id.orig_p)"
            testId="regression-port-limitation"
          >
            {data.port_grouping_limitation_note}
          </CalloutBanner>

          <div className={styles.kpiGrid}>
            <MetricCard
              label="Continuous Target"
              value={audit?.target_model_column ?? "log10_flow_duration_ms"}
              caption={`Derived from ${audit?.target_raw_column ?? "flow_duration"} (${formatInt(audit?.target_unique_values)} unique values)`}
            />
            <MetricCard
              label="Dataset & Licence"
              value="UCI RT-IoT2022"
              badgeText={audit?.license ?? "CC BY 4.0"}
              badgeTone="neutral"
              caption={`${formatInt(audit?.raw_rows)} raw rows → ${formatInt(audit?.eligible_continuous_rows)} eligible flows`}
            />
            <MetricCard
              label="Best Validation Model"
              value={bestKey ? SHORT_REG_NAMES[bestKey] ?? bestKey : "Unavailable"}
              badgeText={bestEntry?.selected_alpha ? `α = ${bestEntry.selected_alpha}` : undefined}
              badgeTone="info"
              caption={
                bestEntry
                  ? `Held-out Test R² = ${formatDecimal(bestEntry.test_metrics.r2)} · RMSE = ${formatDecimal(bestEntry.test_metrics.rmse)}`
                  : undefined
              }
            />
            <MetricCard
              label="Leakage Columns Excluded"
              value={formatInt(audit?.excluded_leakage_columns_count)}
              caption={`${formatInt(audit?.numeric_feature_count)} numeric + ${formatInt(audit?.categorical_feature_count)} categorical predictors kept`}
            />
          </div>

          <div className={styles.twoCol}>
            <ChartCard
              title="Regression R² Comparison (Validation vs Held-Out Test)"
              subtitle="Coefficient of determination (R² — closer to 1.0 indicates stronger explained variance)"
              ariaLabel="Grouped bar chart comparing validation and held-out test R-squared across Dummy baselines, Simple Linear, OLS, Ridge, and Lasso regression."
              hasData={modelRows.length > 0}
              testId="regression-r2-chart"
              caption="OLS, Ridge, and Lasso all explain ~85%–87% of variance in log10_flow_duration_ms on this supplementary IoT network dataset."
            >
              <ResponsiveContainer width="100%" height={270}>
                <BarChart data={modelRows} margin={{ top: 10, right: 12, left: 0, bottom: 16 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#E5EAF2" />
                  <XAxis
                    dataKey="shortLabel"
                    tick={{ fontSize: 10.5, fill: "#4B5C77" }}
                    interval={0}
                    angle={-12}
                    textAnchor="end"
                    height={48}
                  />
                  <YAxis
                    domain={[-0.05, 1]}
                    ticks={[0, 0.25, 0.5, 0.75, 1]}
                    tick={{ fontSize: 11, fill: "#4B5C77" }}
                  />
                  <Tooltip
                    formatter={(v: unknown) => [formatDecimal(Number(v), 4), "R²"]}
                    contentStyle={{ borderRadius: 10, borderColor: "#E5EAF2", fontSize: 12 }}
                  />
                  <Legend wrapperStyle={{ fontSize: 12 }} />
                  <Bar
                    dataKey="valR2"
                    name="Validation R²"
                    fill="#356DF3"
                    radius={[4, 4, 0, 0]}
                    isAnimationActive={false}
                  />
                  <Bar
                    dataKey="testR2"
                    name="Held-Out Test R²"
                    fill="#20B8D4"
                    radius={[4, 4, 0, 0]}
                    isAnimationActive={false}
                  />
                </BarChart>
              </ResponsiveContainer>
            </ChartCard>

            <ChartCard
              title="Prediction Error Comparison (Test RMSE & MAE)"
              subtitle="Units: log10(milliseconds) — lower error values indicate closer duration estimates"
              ariaLabel="Grouped bar chart comparing held-out test RMSE and MAE in log10 milliseconds across all regression models."
              hasData={modelRows.length > 0}
              testId="regression-error-chart"
              caption="An error of 0.50 in log10(ms) corresponds to roughly a 3.16× factor on raw flow duration."
            >
              <ResponsiveContainer width="100%" height={270}>
                <BarChart data={modelRows} margin={{ top: 10, right: 12, left: 0, bottom: 16 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#E5EAF2" />
                  <XAxis
                    dataKey="shortLabel"
                    tick={{ fontSize: 10.5, fill: "#4B5C77" }}
                    interval={0}
                    angle={-12}
                    textAnchor="end"
                    height={48}
                  />
                  <YAxis tick={{ fontSize: 11, fill: "#4B5C77" }} />
                  <Tooltip
                    formatter={(v: unknown) => [formatDecimal(Number(v), 4), "log10(ms)"]}
                    contentStyle={{ borderRadius: 10, borderColor: "#E5EAF2", fontSize: 12 }}
                  />
                  <Legend wrapperStyle={{ fontSize: 12 }} />
                  <Bar
                    dataKey="testRmse"
                    name="Test RMSE (log10 ms)"
                    fill="#17243D"
                    radius={[4, 4, 0, 0]}
                    isAnimationActive={false}
                  />
                  <Bar
                    dataKey="testMae"
                    name="Test MAE (log10 ms)"
                    fill="#A15207"
                    radius={[4, 4, 0, 0]}
                    isAnimationActive={false}
                  />
                </BarChart>
              </ResponsiveContainer>
            </ChartCard>
          </div>

          <Card padding="md">
            <div className={styles.cardHeader}>
              <div>
                <h3 className={styles.cardTitle}>
                  Complete Regression Comparison Table (Target: <code>log10_flow_duration_ms</code>)
                </h3>
                <p className={styles.cardSub}>
                  Split strategy: {audit?.split_strategy ?? "GroupShuffleSplit(id.orig_p)"} · Train{" "}
                  {formatInt(audit?.split_counts?.train?.rows)} / Val{" "}
                  {formatInt(audit?.split_counts?.val?.rows)} / Test{" "}
                  {formatInt(audit?.split_counts?.test?.rows)}
                </p>
              </div>
              <Badge tone="neutral">Separate Lab Study</Badge>
            </div>

            <div className={styles.tableWrap}>
              <table className={styles.dataTable} data-testid="regression-table">
                <thead>
                  <tr>
                    <th>Model</th>
                    <th className={styles.numCell}>Val R²</th>
                    <th className={styles.numCell}>Val RMSE</th>
                    <th className={styles.numCell}>Test R²</th>
                    <th className={styles.numCell}>Test RMSE</th>
                    <th className={styles.numCell}>Test MAE</th>
                    <th className={styles.numCell}>Within ±0.5 log10</th>
                    <th className={styles.numCell}>Fit Time</th>
                  </tr>
                </thead>
                <tbody>
                  {modelRows.map((row) => (
                    <tr key={row.key}>
                      <td>
                        <strong>{row.label}</strong>
                        {row.key === bestKey && (
                          <span style={{ marginLeft: "6px" }}>
                            <Badge tone="info">Best Val</Badge>
                          </span>
                        )}
                      </td>
                      <td className={styles.numCell}>{formatDecimal(row.entry.val_metrics.r2)}</td>
                      <td className={styles.numCell}>{formatDecimal(row.entry.val_metrics.rmse)}</td>
                      <td className={styles.numCell}>
                        <strong>{formatDecimal(row.entry.test_metrics.r2)}</strong>
                      </td>
                      <td className={styles.numCell}>{formatDecimal(row.entry.test_metrics.rmse)}</td>
                      <td className={styles.numCell}>{formatDecimal(row.entry.test_metrics.mae)}</td>
                      <td className={styles.numCell}>
                        {formatPctValue(row.entry.test_metrics.pct_within_0_5_log10)}
                      </td>
                      <td className={styles.numCell}>{row.entry.fit_time_seconds.toFixed(3)} s</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Card>

          <Card padding="md">
            <h3 className={styles.cardTitle} style={{ marginBottom: "var(--space-3)" }}>
              What this regression experiment demonstrates — and what it does not
            </h3>
            <div className={styles.proseList}>
              <div className={styles.proseListItem}>
                <span className={styles.bulletDot} aria-hidden="true" />
                <span>
                  <strong>What regression predicts:</strong> Instead of choosing a discrete label
                  like phishing vs legitimate, regression estimates a continuous numerical value—here,{" "}
                  <code>log10_flow_duration_ms</code> (how long an IoT network flow lasts on a base-10
                  logarithmic millisecond scale).
                </span>
              </div>
              <div className={styles.proseListItem}>
                <span className={styles.bulletDot} aria-hidden="true" />
                <span>
                  <strong>What R² means:</strong> R² measures how much variance in the target is
                  explained compared to simply predicting the average duration. Ridge&apos;s held-out
                  test R² of {formatDecimal(bestEntry?.test_metrics.r2)} substantially improves over
                  Dummy Mean (~0.00), while Ridge and OLS perform nearly identically under 32
                  leakage-screened features.
                </span>
              </div>
              <div className={styles.proseListItem}>
                <span className={styles.bulletDot} aria-hidden="true" />
                <span>
                  <strong>Why it is separate from phishing detection:</strong> WebKnit&apos;s URL
                  corpus has no scientifically valid continuous target (predicted phishing scores are
                  model outputs, not ground-truth targets). Therefore, this study lives strictly as a
                  separate cybersecurity Statistical ML exercise and provides <strong>zero</strong>{" "}
                  evidence about phishing-detection accuracy.
                </span>
              </div>
            </div>
          </Card>
        </>
      )}
    </SectionFrame>
  );
}
