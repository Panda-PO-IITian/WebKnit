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
  ResearchClusteringResponse,
  ResearchPCAResponse,
} from "../../schemas/researchTypes";
import {
  formatClassifierName,
  formatDecimal,
  formatInt,
  formatPctValue,
  formatRatioAsPct,
  PCA_VARIANT_LABELS,
} from "../../utils/researchFormatters";
import { CalloutBanner } from "../common/CalloutBanner";
import { ChartCard } from "../common/ChartCard";
import { MetricCard } from "../common/MetricCard";
import { SectionFrame } from "../common/SectionFrame";
import styles from "../common/research.module.css";

export interface PcaClusteringSectionProps {
  pca: ResourceSlice<ResearchPCAResponse>;
  clustering: ResourceSlice<ResearchClusteringResponse>;
  onRetryPca: () => void;
  onRetryClustering: () => void;
}

const PCA_VARIANT_ORDER = ["standard_scaled", "robust_scaled", "distribution_aware"] as const;

export function PcaClusteringSection({
  pca,
  clustering,
  onRetryPca,
  onRetryClustering,
}: PcaClusteringSectionProps) {
  const pcaData = pca.data;
  const clusterData = clustering.data;

  const experiments = pcaData?.pca_analysis?.experiments ?? {};
  const variantRows = PCA_VARIANT_ORDER.filter((k) => Boolean(experiments[k])).map((key) => ({
    key,
    label: PCA_VARIANT_LABELS[key] ?? key,
    exp: experiments[key],
  }));

  // Build cumulative explained variance comparison across PC1..PC20 for all 3 variants
  const maxPcs = Math.min(
    20,
    experiments.distribution_aware?.cumulative_explained_variance?.length ?? 0,
  );
  const cumulativeVarianceChartData = Array.from({ length: maxPcs }, (_, idx) => ({
    pc: `PC${idx + 1}`,
    standard: experiments.standard_scaled?.cumulative_explained_variance?.[idx]
      ? Number((experiments.standard_scaled.cumulative_explained_variance[idx] * 100).toFixed(2))
      : null,
    robust: experiments.robust_scaled?.cumulative_explained_variance?.[idx]
      ? Number((experiments.robust_scaled.cumulative_explained_variance[idx] * 100).toFixed(2))
      : null,
    distributionAware: experiments.distribution_aware?.cumulative_explained_variance?.[idx]
      ? Number(
          (experiments.distribution_aware.cumulative_explained_variance[idx] * 100).toFixed(2),
        )
      : null,
  }));

  const pcaClassRows = pcaData?.pca_classification_comparison?.comparisons ?? [];
  const rfPcaRows = pcaClassRows
    .filter((r) => r.model_name === "random_forest")
    .map((r) => ({
      rep:
        r.feature_representation === "original_36"
          ? "Native (36d)"
          : `PCA ${r.feature_representation.replace("pca_var_", "")}% (${r.n_components}d)`,
      valF1Pct: Number((r.val_f1 * 100).toFixed(2)),
      fitSec: Number(r.fit_time_seconds.toFixed(1)),
      nComponents: r.n_components,
    }));

  const pc1Loadings = (pcaData?.pca_analysis?.top_loadings_by_pc?.PC1 ?? []).slice(0, 6);
  const pc2Loadings = (pcaData?.pca_analysis?.top_loadings_by_pc?.PC2 ?? []).slice(0, 6);

  // K-Means data
  const km = clusterData?.kmeans;
  const kmeansSweepData = (km?.k_sweep_exact ?? []).map((row) => ({
    k: `K=${row.k}`,
    silhouette: Number(row.silhouette_score.toFixed(4)),
    dbi: Number(row.davies_bouldin_index.toFixed(4)),
    ari: row.posthoc_ari_train_sample !== undefined ? Number(row.posthoc_ari_train_sample.toFixed(4)) : null,
  }));
  const kmeansProfiles = km?.selected_k_validation_summary?.cluster_profiles ?? [];

  // DBSCAN data
  const db = clusterData?.dbscan;
  const dbSummary = db?.final_run_summary;
  const dbNoise = dbSummary?.noise_vs_clustered_analysis;
  const dbCompositionData = [
    ...(dbSummary?.cluster_profiles ?? []).slice(0, 6).map((c) => ({
      name: c.cluster_label,
      legitimatePct: Number(c.legitimate_pct.toFixed(2)),
      phishingPct: Number(c.phishing_pct.toFixed(2)),
      count: c.record_count,
    })),
  ];

  // Combine sources across both endpoints cleanly
  const combinedSources = [...(pcaData?.sources ?? []), ...(clusterData?.sources ?? [])];
  const combinedStatus =
    pcaData?.status === "partial" || clusterData?.status === "partial"
      ? "partial"
      : pcaData || clusterData
        ? "available"
        : null;

  return (
    <SectionFrame
      id="pca-clustering"
      title="PCA & Unsupervised Clustering"
      description="Principal component analysis (PCA) compresses correlated URL features. K-Means and DBSCAN group similar URLs without using their labels. These experiments do not affect scan verdicts."
      isLoading={
        (pca.status === "loading" || pca.status === "idle") &&
        (clustering.status === "loading" || clustering.status === "idle")
      }
      error={pca.error && clustering.error ? pca.error : null}
      onRetry={() => {
        onRetryPca();
        onRetryClustering();
      }}
      artifactStatus={combinedStatus}
      sources={combinedSources}
    >
      <CalloutBanner tone="neutral" title="Strictly Offline Research — Not Used in Production Scanning">
        {pcaData?.research_only_boundary_notice ??
          "PCA, K-Means, and DBSCAN outputs are strictly offline statistical research experiments and are never connected to live URL scanning or verdicts."}
      </CalloutBanner>

      {/* ==================== PART A: PCA ==================== */}
      {pca.error ? (
        <CalloutBanner tone="danger" title="PCA research endpoint unavailable">
          <span>
            <code>GET /api/v1/research/pca</code> failed ({pca.error.message}). Clustering results
            below remain available.{" "}
          </span>
          <button
            type="button"
            onClick={onRetryPca}
            style={{ textDecoration: "underline", fontWeight: 600, color: "inherit" }}
          >
            Retry PCA
          </button>
        </CalloutBanner>
      ) : (
        pcaData && (
          <>
            <Card padding="md">
              <div className={styles.cardHeader}>
                <div>
                  <h3 className={styles.cardTitle}>
                    Part A — Principal Component Analysis (3 Preprocessing Variants)
                  </h3>
                  <p className={styles.cardSub}>
                    PCA compresses 36 correlated URL features into orthogonal principal components
                    fit strictly on the training split (n=
                    {formatInt(experiments.distribution_aware?.n_train_rows)}).
                  </p>
                </div>
                <Badge tone="info">Research-Only · Not in Production</Badge>
              </div>

              <div className={styles.tableWrap} style={{ marginBottom: "var(--space-4)" }}>
                <table className={`${styles.dataTable} ${styles.compactTable}`} data-testid="pca-variants-table">
                  <thead>
                    <tr>
                      <th>Preprocessing Variant</th>
                      <th className={styles.numCell}>80% Var</th>
                      <th className={styles.numCell}>90% Var</th>
                      <th className={styles.numCell}>95% Var</th>
                      <th className={styles.numCell}>Kaiser (λ≥1)</th>
                      <th className={styles.numCell}>Val @ 90%</th>
                      <th className={styles.numCell}>Fit Time</th>
                    </tr>
                  </thead>
                  <tbody>
                    {variantRows.map(({ key, label, exp }) => (
                      <tr key={key}>
                        <td>
                          <strong>{label}</strong>
                          {key === pcaData.pca_analysis?.primary_preprocessing_mode && (
                            <span style={{ marginLeft: "6px" }}>
                              <Badge tone="info">Primary</Badge>
                            </span>
                          )}
                        </td>
                        <td className={styles.numCell}>{exp.components_for_targets?.var_80 ?? "—"}</td>
                        <td className={styles.numCell}>{exp.components_for_targets?.var_90 ?? "—"}</td>
                        <td className={styles.numCell}>{exp.components_for_targets?.var_95 ?? "—"}</td>
                        <td className={styles.numCell}>{exp.kaiser_eigenvalue_ge_1_count}</td>
                        <td className={styles.numCell}>
                          {formatRatioAsPct(exp.val_variance_at_targets?.var_90)}
                        </td>
                        <td className={styles.numCell}>{exp.fit_time_seconds.toFixed(2)} s</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              <CalloutBanner tone="warning" title="Key PCA Research Finding">
                PCA was valuable for understanding correlation structure and visualising URL feature
                geometry, but it <strong>did not improve</strong> the production classifier: Random
                Forest validation F1 declined after PCA projection while model fitting time
                increased. Consequently, PCA is excluded from live scanning.
              </CalloutBanner>
            </Card>

            <div className={styles.twoCol}>
              <ChartCard
                title="Cumulative Explained Variance (PC1–PC20)"
                subtitle="Percentage (%) of training variance retained across the 3 preprocessing variants"
                ariaLabel="Line chart comparing cumulative explained variance from PC1 to PC20 across StandardScaler, RobustScaler, and distribution-aware preprocessing."
                hasData={cumulativeVarianceChartData.length > 0}
                testId="pca-variance-chart"
                caption="RobustScaler concentrates variance early due to heavy-tailed outliers; distribution-aware selective log scaling spreads variance smoothly across structural axes."
              >
                <ResponsiveContainer width="100%" height={260}>
                  <LineChart
                    data={cumulativeVarianceChartData}
                    margin={{ top: 10, right: 16, left: 0, bottom: 8 }}
                  >
                    <CartesianGrid strokeDasharray="3 3" stroke="#E5EAF2" />
                    <XAxis dataKey="pc" tick={{ fontSize: 10, fill: "#4B5C77" }} interval={1} />
                    <YAxis domain={[0, 100]} unit="%" tick={{ fontSize: 11, fill: "#4B5C77" }} />
                    <Tooltip
                      formatter={(v: unknown) => [`${v}%`, ""]}
                      contentStyle={{ borderRadius: 10, borderColor: "#E5EAF2", fontSize: 12 }}
                    />
                    <Legend wrapperStyle={{ fontSize: 11 }} />
                    <Line
                      type="monotone"
                      dataKey="distributionAware"
                      name="Distribution-Aware (%)"
                      stroke="#356DF3"
                      strokeWidth={2.2}
                      dot={false}
                      isAnimationActive={false}
                    />
                    <Line
                      type="monotone"
                      dataKey="standard"
                      name="StandardScaler (%)"
                      stroke="#17243D"
                      strokeWidth={1.8}
                      dot={false}
                      isAnimationActive={false}
                    />
                    <Line
                      type="monotone"
                      dataKey="robust"
                      name="RobustScaler (%)"
                      stroke="#20B8D4"
                      strokeWidth={1.8}
                      dot={false}
                      isAnimationActive={false}
                    />
                  </LineChart>
                </ResponsiveContainer>
              </ChartCard>

              <ChartCard
                title="Original 36 Features vs PCA — Random Forest Validation F1"
                subtitle="Compares validation F1 (%) across native 36 features vs PCA projections"
                ariaLabel="Bar chart comparing Random Forest validation F1 score on original 36 URL features versus 80%, 90%, and 95% variance PCA projections."
                hasData={rfPcaRows.length > 0}
                testId="pca-classification-chart"
                caption="Across every variance target, replacing original lexical features with dense PCA components reduced Random Forest validation F1."
                tableFallback={
                  <div className={styles.tableWrap}>
                    <table className={styles.dataTable}>
                      <thead>
                        <tr>
                          <th>Model</th>
                          <th>Representation</th>
                          <th className={styles.numCell}>Dims</th>
                          <th className={styles.numCell}>Val F1</th>
                          <th className={styles.numCell}>Val FPR</th>
                          <th className={styles.numCell}>Fit Time</th>
                        </tr>
                      </thead>
                      <tbody>
                        {pcaClassRows.map((row) => (
                          <tr key={`${row.model_name}-${row.feature_representation}`}>
                            <td>{formatClassifierName(row.model_name)}</td>
                            <td className={styles.monoWrap}>{row.feature_representation}</td>
                            <td className={styles.numCell}>{row.n_components}</td>
                            <td className={styles.numCell}>{formatRatioAsPct(row.val_f1)}</td>
                            <td className={styles.numCell}>{formatRatioAsPct(row.val_fpr)}</td>
                            <td className={styles.numCell}>{row.fit_time_seconds.toFixed(2)} s</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                }
              >
                <ResponsiveContainer width="100%" height={260}>
                  <BarChart data={rfPcaRows} margin={{ top: 10, right: 16, left: 0, bottom: 8 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#E5EAF2" />
                    <XAxis dataKey="rep" interval={0} tick={{ fontSize: 10.5, fill: "#4B5C77" }} />
                    <YAxis domain={[70, 100]} unit="%" tick={{ fontSize: 11, fill: "#4B5C77" }} />
                    <Tooltip
                      formatter={(v: unknown) => [`${v}%`, "Validation F1"]}
                      contentStyle={{ borderRadius: 10, borderColor: "#E5EAF2", fontSize: 12 }}
                    />
                    <Bar
                      dataKey="valF1Pct"
                      name="Random Forest Val F1 (%)"
                      fill="#356DF3"
                      radius={[4, 4, 0, 0]}
                      isAnimationActive={false}
                    />
                  </BarChart>
                </ResponsiveContainer>
              </ChartCard>
            </div>

            {pc1Loadings.length > 0 && (
              <div className={styles.twoCol}>
                <Card padding="sm">
                  <h4 className={styles.cardTitle} style={{ fontSize: "var(--text-sm)", marginBottom: "8px" }}>
                    PC1 Top Loadings ({formatRatioAsPct(pc1Loadings[0]?.pc_explained_variance_ratio)} variance)
                  </h4>
                  <div className={styles.tableWrap}>
                    <table className={styles.dataTable}>
                      <thead>
                        <tr>
                          <th>Feature</th>
                          <th className={styles.numCell}>Loading</th>
                        </tr>
                      </thead>
                      <tbody>
                        {pc1Loadings.map((item) => (
                          <tr key={item.original_feature}>
                            <td className={styles.monoWrap}>{item.original_feature}</td>
                            <td className={styles.numCell}>{formatDecimal(item.loading, 4)}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </Card>
                <Card padding="sm">
                  <h4 className={styles.cardTitle} style={{ fontSize: "var(--text-sm)", marginBottom: "8px" }}>
                    PC2 Top Loadings ({formatRatioAsPct(pc2Loadings[0]?.pc_explained_variance_ratio)} variance)
                  </h4>
                  <div className={styles.tableWrap}>
                    <table className={styles.dataTable}>
                      <thead>
                        <tr>
                          <th>Feature</th>
                          <th className={styles.numCell}>Loading</th>
                        </tr>
                      </thead>
                      <tbody>
                        {pc2Loadings.map((item) => (
                          <tr key={item.original_feature}>
                            <td className={styles.monoWrap}>{item.original_feature}</td>
                            <td className={styles.numCell}>{formatDecimal(item.loading, 4)}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </Card>
              </div>
            )}
          </>
        )
      )}

      {/* ==================== PART B & C: K-MEANS & DBSCAN ==================== */}
      {clustering.error ? (
        <CalloutBanner tone="danger" title="Clustering research endpoint unavailable">
          <span>
            <code>GET /api/v1/research/clustering</code> failed ({clustering.error.message}). PCA
            results above remain available.{" "}
          </span>
          <button
            type="button"
            onClick={onRetryClustering}
            style={{ textDecoration: "underline", fontWeight: 600, color: "inherit" }}
          >
            Retry Clustering
          </button>
        </CalloutBanner>
      ) : (
        clusterData && (
          <>
            {/* Part B: K-Means */}
            <Card padding="md">
              <div className={styles.cardHeader}>
                <div>
                  <h3 className={styles.cardTitle}>
                    Part B — K-Means Clustering (Domain-Aware Sample, K = 2..10)
                  </h3>
                  <p className={styles.cardSub}>
                    K-Means groups URLs by structural similarity without ever seeing phishing labels.
                    Selected K = {km?.k_selection?.selected_k ?? "—"} (
                    {km?.k_selection?.selection_rationale ?? ""})
                  </p>
                </div>
                <Badge tone="neutral">Unsupervised Grouping</Badge>
              </div>

              <div className={styles.kpiGrid} style={{ marginBottom: "var(--space-4)" }}>
                <MetricCard
                  label="Selected Clusters (K)"
                  value={formatInt(km?.k_selection?.selected_k)}
                  caption={`Exact fit on ${formatInt(km?.exact_sample_info?.actual_rows_selected)} unique-domain URLs`}
                />
                <MetricCard
                  label="Validation Silhouette"
                  value={formatDecimal(km?.selected_k_validation_summary?.internal_metrics?.silhouette_score)}
                  caption={`DBI: ${formatDecimal(km?.selected_k_validation_summary?.internal_metrics?.davies_bouldin_index)}`}
                />
                <MetricCard
                  label="Post-hoc ARI vs Labels"
                  value={formatDecimal(km?.selected_k_validation_summary?.posthoc_label_diagnostics?.ari_all)}
                  badgeText="Weak alignment"
                  badgeTone="warning"
                  caption="Near-zero ARI confirms clusters reflect URL shape, not phishing labels."
                />
                <MetricCard
                  label="Post-hoc NMI vs Labels"
                  value={formatDecimal(km?.selected_k_validation_summary?.posthoc_label_diagnostics?.nmi_all)}
                  caption="Labels inspected post-hoc strictly for diagnostic comparison."
                />
              </div>

              <div className={styles.twoCol}>
                <ChartCard
                  title="K-Means Internal Quality Sweep (K = 2..10)"
                  subtitle="Silhouette score (higher is tighter) and Davies-Bouldin Index (lower is better)"
                  ariaLabel="Line chart showing K-Means Silhouette score and Davies-Bouldin index from K equals 2 through K equals 10."
                  hasData={kmeansSweepData.length > 0}
                  testId="kmeans-sweep-chart"
                >
                  <ResponsiveContainer width="100%" height={240}>
                    <LineChart
                      data={kmeansSweepData}
                      margin={{ top: 10, right: 16, left: 0, bottom: 8 }}
                    >
                      <CartesianGrid strokeDasharray="3 3" stroke="#E5EAF2" />
                      <XAxis dataKey="k" tick={{ fontSize: 11, fill: "#4B5C77" }} />
                      <YAxis tick={{ fontSize: 11, fill: "#4B5C77" }} />
                      <Tooltip contentStyle={{ borderRadius: 10, borderColor: "#E5EAF2", fontSize: 12 }} />
                      <Legend wrapperStyle={{ fontSize: 11 }} />
                      <Line
                        type="monotone"
                        dataKey="silhouette"
                        name="Silhouette (↑ better)"
                        stroke="#356DF3"
                        strokeWidth={2}
                        isAnimationActive={false}
                      />
                      <Line
                        type="monotone"
                        dataKey="dbi"
                        name="Davies-Bouldin (↓ better)"
                        stroke="#B54708"
                        strokeWidth={2}
                        isAnimationActive={false}
                      />
                    </LineChart>
                  </ResponsiveContainer>
                </ChartCard>

                <Card padding="sm">
                  <h4 className={styles.cardTitle} style={{ fontSize: "var(--text-sm)", marginBottom: "8px" }}>
                    K = {km?.selected_k_validation_summary?.selected_k ?? 3} Validation Cluster Profiles
                    (n={formatInt(km?.selected_k_validation_summary?.val_rows_projected)})
                  </h4>
                  <div className={styles.tableWrap}>
                    <table className={`${styles.dataTable} ${styles.compactTable}`}>
                      <thead>
                        <tr>
                          <th>Cluster</th>
                          <th className={styles.numCell}>Rows</th>
                          <th className={styles.numCell}>Share</th>
                          <th className={styles.numCell}>Legit</th>
                          <th className={styles.numCell}>Phish</th>
                          <th className={styles.numCell}>Avg Len</th>
                        </tr>
                      </thead>
                      <tbody>
                        {kmeansProfiles.map((cp) => (
                          <tr key={cp.cluster_id}>
                            <td style={{ whiteSpace: "nowrap" }}>
                              <strong>{cp.cluster_label}</strong>
                            </td>
                            <td className={styles.numCell}>{formatInt(cp.record_count)}</td>
                            <td className={styles.numCell}>{formatPctValue(cp.share_pct)}</td>
                            <td className={styles.numCell}>{formatPctValue(cp.legitimate_pct)}</td>
                            <td className={styles.numCell}>{formatPctValue(cp.phishing_pct)}</td>
                            <td className={styles.numCell}>
                              {cp.mean_url_length !== undefined ? cp.mean_url_length.toFixed(1) : "—"}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                  <p className={styles.chartCaption}>
                    The two dominant clusters (99.2% of validation rows) mix large proportions of
                    both legitimate and phishing URLs, confirming unsupervised K-Means reflects URL
                    structure regimes rather than reliable phishing labels.
                  </p>
                </Card>
              </div>
            </Card>

            {/* Part C: DBSCAN */}
            <Card padding="md">
              <div className={styles.cardHeader}>
                <div>
                  <h3 className={styles.cardTitle}>
                    Part C — DBSCAN Density Clustering (Resource-Capped n ={" "}
                    {formatInt(dbSummary?.sample_size ?? db?.hard_sample_cap)})
                  </h3>
                  <p className={styles.cardSub}>
                    DBSCAN groups dense neighbourhoods of URLs (ε ={" "}
                    {db?.selected_parameters?.eps ?? "—"}, min_samples ={" "}
                    {db?.selected_parameters?.min_samples ?? "—"},{" "}
                    {db?.selected_parameters?.feature_space ?? ""}) and flags structurally isolated
                    outliers as noise (-1).
                  </p>
                </div>
                <Badge tone="warning">Noise ≠ Malicious</Badge>
              </div>

              <div className={styles.kpiGrid} style={{ marginBottom: "var(--space-4)" }}>
                <MetricCard
                  label="Dense Clusters Found"
                  value={formatInt(dbSummary?.internal_metrics?.n_clusters)}
                  caption={`${formatInt(dbSummary?.internal_metrics?.n_clustered_non_noise)} clustered points`}
                />
                <MetricCard
                  label="Noise Points (-1)"
                  value={formatInt(dbNoise?.noise_count ?? dbSummary?.internal_metrics?.n_noise)}
                  badgeText={formatPctValue(dbNoise?.noise_pct ?? dbSummary?.internal_metrics?.noise_pct)}
                  badgeTone="warning"
                  caption="Structurally atypical URLs outside dense regions."
                />
                <MetricCard
                  label="Noise Phishing / Legit Split"
                  value={`${formatPctValue(dbNoise?.noise_phishing_pct)} / ${formatPctValue(dbNoise?.noise_legitimate_pct)}`}
                  caption={`Compared to ${formatPctValue(dbNoise?.clustered_phishing_pct)} phishing inside dense clusters.`}
                />
                <MetricCard
                  label="Non-Noise Silhouette"
                  value={formatDecimal(dbSummary?.internal_metrics?.silhouette_score)}
                  caption={`Post-hoc ARI: ${formatDecimal(dbSummary?.posthoc_label_diagnostics?.ari_all)}`}
                />
              </div>

              <ChartCard
                title="DBSCAN Cluster & Noise Composition (Legitimate % vs Phishing %)"
                subtitle="Post-hoc label share inside each dense cluster and isolated noise (-1)"
                ariaLabel="Stacked bar chart comparing legitimate and phishing percentages across DBSCAN clusters and noise points."
                hasData={dbCompositionData.length > 0}
                testId="dbscan-composition-chart"
              >
                <ResponsiveContainer width="100%" height={250}>
                  <BarChart
                    data={dbCompositionData}
                    margin={{ top: 10, right: 16, left: 0, bottom: 8 }}
                  >
                    <CartesianGrid strokeDasharray="3 3" stroke="#E5EAF2" />
                    <XAxis dataKey="name" tick={{ fontSize: 11, fill: "#4B5C77" }} />
                    <YAxis domain={[0, 100]} unit="%" tick={{ fontSize: 11, fill: "#4B5C77" }} />
                    <Tooltip
                      formatter={(v: unknown) => [`${v}%`, ""]}
                      contentStyle={{ borderRadius: 10, borderColor: "#E5EAF2", fontSize: 12 }}
                    />
                    <Legend wrapperStyle={{ fontSize: 12 }} />
                    <Bar
                      dataKey="legitimatePct"
                      name="Legitimate (%)"
                      stackId="a"
                      fill="#356DF3"
                      isAnimationActive={false}
                    />
                    <Bar
                      dataKey="phishingPct"
                      name="Phishing (%)"
                      stackId="a"
                      fill="#B54708"
                      radius={[4, 4, 0, 0]}
                      isAnimationActive={false}
                    />
                  </BarChart>
                </ResponsiveContainer>
              </ChartCard>

              <div style={{ marginTop: "var(--space-4)" }}>
                <CalloutBanner tone="warning" title="Critical DBSCAN Interpretation Caveat">
                  {dbNoise?.interpretation_note ??
                    "DBSCAN noise points (-1) represent structurally unusual URLs and contain both phishing and legitimate websites. Being marked as noise is a research finding—never a standalone malicious verdict."}
                </CalloutBanner>
              </div>
            </Card>
          </>
        )
      )}
    </SectionFrame>
  );
}
