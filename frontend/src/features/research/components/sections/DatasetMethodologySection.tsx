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
import type { ResearchDatasetResponse } from "../../schemas/researchTypes";
import {
  formatInt,
  formatPctValue,
  formatShortDate,
  formatSnakeLabel,
} from "../../utils/researchFormatters";
import { CalloutBanner } from "../common/CalloutBanner";
import { ChartCard } from "../common/ChartCard";
import { MetricCard } from "../common/MetricCard";
import { SectionFrame } from "../common/SectionFrame";
import styles from "../common/research.module.css";

export interface DatasetMethodologySectionProps {
  dataset: ResourceSlice<ResearchDatasetResponse>;
  onRetry: () => void;
}

const DATASET_SHORT_NAMES: Record<string, string> = {
  uci_967_phiusiil: "UCI PhiUSIIL",
  mendeley_legitphish: "LegitPhish",
  mendeley_url_phish_v2: "URL-Phish V2",
  mendeley_philegit_100k: "PhiLegit-100K",
  mendeley_phishing_2024_combined: "Mendeley 2024 Comb.",
  mendeley_phishing_2024_phishing_only: "Mendeley 2024 Phish",
  mendeley_phishing_2026: "Mendeley Jan 2026",
  uci_327_historical: "UCI 327 Historical",
};

export function DatasetMethodologySection({
  dataset,
  onRetry,
}: DatasetMethodologySectionProps) {
  const data = dataset.data;
  const perAudit = data?.quality_audit?.per_dataset_audit ?? {};
  const conflicts = data?.quality_audit?.label_conflict_summary;
  const feasibility = data?.quality_audit?.preliminary_grouped_split_feasibility ?? {};
  const psl = data?.psl_provenance;

  const totalRawRecords = (data?.datasets ?? []).reduce(
    (sum, d) => sum + (d.actual_downloaded_record_count ?? 0),
    0,
  );
  const rawUrlDatasetCount = (data?.datasets ?? []).filter((d) => d.availability_of_raw_urls).length;

  const classDistributionChartData = (data?.datasets ?? [])
    .filter((d) => Boolean(perAudit[d.dataset_id]?.class_counts))
    .map((d) => {
      const counts = perAudit[d.dataset_id]?.class_counts;
      return {
        datasetId: d.dataset_id,
        name: DATASET_SHORT_NAMES[d.dataset_id] ?? d.dataset_name,
        legitimate: counts?.legitimate_0 ?? 0,
        phishing: counts?.phishing_1 ?? 0,
      };
    });

  const feasibilityRows = Object.entries(feasibility);

  return (
    <SectionFrame
      id="datasets"
      title="Dataset & Methodology"
      description="Provenance, checksum integrity, class balance, label-conflict audits, and domain-grouped splitting across WebKnit's audited dataset catalog."
      isLoading={dataset.status === "loading" || dataset.status === "idle"}
      error={dataset.error}
      onRetry={onRetry}
      artifactStatus={data?.status}
      sources={data?.sources}
    >
      {data && (
        <>
          <div className={styles.kpiGrid}>
            <MetricCard
              label="Audited Dataset Tables"
              value={formatInt(data.total_dataset_tables)}
              caption={`${rawUrlDatasetCount} tables contain raw URL strings; 1 historical table has pre-extracted features only.`}
            />
            <MetricCard
              label="Total Audited Raw Rows"
              value={formatInt(totalRawRecords)}
              caption="Sum of downloaded rows across all 8 registered source tables before deduplication."
            />
            <MetricCard
              label="Canonical URL Label Conflicts"
              value={formatInt(conflicts?.total_conflicting_canonical_urls)}
              badgeText={`${formatInt(conflicts?.total_conflicting_rows)} rows`}
              badgeTone="warning"
              caption={`${formatInt(conflicts?.within_source_conflict_urls)} within-source · ${formatInt(conflicts?.cross_source_conflict_urls)} cross-source conflicts preserved transparently.`}
            />
            <MetricCard
              label="Offline PSL Snapshot"
              value={psl?.library ? `${psl.library} ${psl.library_version ?? ""}`.trim() : "Unavailable"}
              badgeText={psl?.live_network_fetch_disabled ? "Offline Verified" : "Status"}
              badgeTone="success"
              caption={
                psl?.psl_snapshot_sha256
                  ? `SHA-256: ${psl.psl_snapshot_sha256.slice(0, 12)}...`
                  : "Public Suffix List domain grouping."
              }
            />
          </div>

          <ChartCard
            title="Class distribution across raw-URL datasets"
            subtitle="Legitimate and phishing URLs in each dataset"
            ariaLabel="Grouped bar chart comparing legitimate and phishing record counts across the seven audited raw-URL datasets."
            hasData={classDistributionChartData.length > 0}
            caption="Raw dataset sizes and class ratios vary sharply across publications (from phishing-only feeds to heavily legitimate corpora), motivating multi-source auditing and domain-grouped evaluation."
            testId="dataset-class-distribution-chart"
            tableFallback={
              <div className={styles.tableWrap}>
                <table className={styles.dataTable}>
                  <thead>
                    <tr>
                      <th>Dataset</th>
                      <th className={styles.numCell}>Legitimate (0)</th>
                      <th className={styles.numCell}>Phishing (1)</th>
                    </tr>
                  </thead>
                  <tbody>
                    {classDistributionChartData.map((row) => (
                      <tr key={row.datasetId}>
                        <td>{row.name}</td>
                        <td className={styles.numCell}>{formatInt(row.legitimate)}</td>
                        <td className={styles.numCell}>{formatInt(row.phishing)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            }
          >
            <ResponsiveContainer width="100%" height={300}>
              <BarChart
                data={classDistributionChartData}
                margin={{ top: 12, right: 16, left: 8, bottom: 28 }}
              >
                <CartesianGrid strokeDasharray="3 3" stroke="#E5EAF2" />
                <XAxis
                  dataKey="name"
                  tick={{ fontSize: 11, fill: "#4B5C77" }}
                  interval={0}
                  angle={-15}
                  textAnchor="end"
                  height={56}
                />
                <YAxis
                  tick={{ fontSize: 11, fill: "#4B5C77" }}
                  tickFormatter={(v: number) => (v >= 1000 ? `${Math.round(v / 1000)}k` : String(v))}
                />
                <Tooltip
                  formatter={(value: unknown) => [formatInt(Number(value)), "Records"]}
                  contentStyle={{ borderRadius: 10, borderColor: "#E5EAF2", fontSize: 12 }}
                />
                <Legend wrapperStyle={{ fontSize: 12 }} />
                <Bar
                  dataKey="legitimate"
                  name="Legitimate (0)"
                  fill="#356DF3"
                  radius={[4, 4, 0, 0]}
                  isAnimationActive={false}
                />
                <Bar
                  dataKey="phishing"
                  name="Phishing (1)"
                  fill="#B54708"
                  radius={[4, 4, 0, 0]}
                  isAnimationActive={false}
                />
              </BarChart>
            </ResponsiveContainer>
          </ChartCard>

          <Card padding="md">
            <div className={styles.cardHeader}>
              <div>
                <h3 className={styles.cardTitle}>Audited Dataset Catalog (8 Source Tables)</h3>
                <p className={styles.cardSub}>
                  Raw checksums, licences, label distributions, duplicate rates, and documented
                  limitations for each source.
                </p>
              </div>
              <Badge tone="neutral">Raw vs Processed Audit</Badge>
            </div>

            <div className={styles.tableWrap}>
              <table className={`${styles.dataTable} ${styles.compactTable}`}>
                <thead>
                  <tr>
                    <th>Dataset</th>
                    <th>Licence</th>
                    <th className={styles.numCell}>Raw Rows</th>
                    <th className={styles.numCell}>Legit / Phish</th>
                    <th className={styles.numCell}>Dup %</th>
                    <th>Integrity</th>
                    <th>Audit Warnings &amp; Limitations</th>
                  </tr>
                </thead>
                <tbody>
                  {data.datasets.map((ds) => {
                    const audit = perAudit[ds.dataset_id];
                    const flags = audit?.url_and_bias_audit?.bias_diagnostics?.bias_warning_flags ?? [];
                    return (
                      <tr key={ds.dataset_id}>
                        <td style={{ minWidth: "150px", maxWidth: "185px" }}>
                          <strong>{ds.dataset_name}</strong>
                          <div className={styles.monoWrap} style={{ fontSize: "0.68rem", color: "var(--color-text-muted)" }}>
                            {ds.dataset_id}
                          </div>
                        </td>
                        <td style={{ whiteSpace: "nowrap" }}>
                          <div>{ds.licence ?? "Unavailable"}</div>
                          <div style={{ color: "var(--color-text-muted)", fontSize: "0.7rem" }}>
                            {formatShortDate(ds.publication_date)}
                          </div>
                        </td>
                        <td className={styles.numCell}>
                          {formatInt(ds.actual_downloaded_record_count)}
                        </td>
                        <td className={styles.numCell}>
                          {audit?.class_counts ? (
                            <>
                              <div>{formatInt(audit.class_counts.legitimate_0)} L</div>
                              <div style={{ color: "var(--color-text-muted)" }}>
                                {formatInt(audit.class_counts.phishing_1)} P
                              </div>
                            </>
                          ) : (
                            "N/A"
                          )}
                        </td>
                        <td className={styles.numCell}>
                          {audit?.within_dataset_duplicates
                            ? formatPctValue(audit.within_dataset_duplicates.canonical_duplicate_rate_pct)
                            : "N/A"}
                        </td>
                        <td>
                          <div style={{ display: "flex", flexDirection: "column", gap: "4px", alignItems: "flex-start" }}>
                            <Badge tone={ds.availability_of_raw_urls ? "success" : "neutral"}>
                              {ds.availability_of_raw_urls ? "Raw URLs" : "Features only"}
                            </Badge>
                            {ds.sha256_checksum && (
                              <span className={styles.monoWrap} style={{ fontSize: "0.66rem", color: "var(--color-text-muted)", whiteSpace: "nowrap" }}>
                                {ds.sha256_checksum.slice(0, 10)}…
                              </span>
                            )}
                          </div>
                        </td>
                        <td style={{ minWidth: "230px" }}>
                          {flags.length > 0 && (
                            <div style={{ display: "flex", flexWrap: "wrap", gap: "4px", marginBottom: "4px" }}>
                              {flags.slice(0, 2).map((flag) => (
                                <Badge key={flag} tone="warning">
                                  {flag.split(" (")[0]}
                                </Badge>
                              ))}
                            </div>
                          )}
                          <span style={{ color: "var(--color-text-secondary)" }}>
                            {ds.known_limitations ?? "No limitation note recorded."}
                          </span>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </Card>

          {feasibilityRows.length > 0 && (
            <Card padding="md">
              <div className={styles.cardHeader}>
                <div>
                  <h3 className={styles.cardTitle}>
                    Domain-Grouped Split Feasibility (70 / 15 / 15)
                  </h3>
                  <p className={styles.cardSub}>
                    Registrable-domain grouping ensures zero domain or canonical-URL overlap between
                    train, validation, and test partitions.
                  </p>
                </div>
                <Badge tone="success">Zero-Leakage Checks</Badge>
              </div>

              <div className={styles.tableWrap}>
                <table className={`${styles.dataTable} ${styles.compactTable}`}>
                  <thead>
                    <tr>
                      <th>Dataset</th>
                      <th>Verdict</th>
                      <th className={styles.numCell}>Eligible</th>
                      <th className={styles.numCell}>Domains</th>
                      <th className={styles.numCell}>Train / Val / Test</th>
                      <th className={styles.numCell}>Phish %</th>
                      <th>Largest Domain</th>
                      <th>Leakage</th>
                    </tr>
                  </thead>
                  <tbody>
                    {feasibilityRows.map(([dsId, row]) => (
                      <tr key={dsId}>
                        <td>
                          <strong>{DATASET_SHORT_NAMES[dsId] ?? dsId}</strong>
                        </td>
                        <td>
                          <Badge tone={row.feasible ? "success" : "warning"}>
                            {formatSnakeLabel(row.verdict)}
                          </Badge>
                        </td>
                        <td className={styles.numCell}>{formatInt(row.eligible_rows)}</td>
                        <td className={styles.numCell}>
                          {row.eligible_registrable_domains !== undefined
                            ? formatInt(row.eligible_registrable_domains)
                            : "—"}
                        </td>
                        <td className={styles.numCell}>
                          {row.splits
                            ? `${formatInt(row.splits.train.rows)} / ${formatInt(row.splits.val.rows)} / ${formatInt(row.splits.test.rows)}`
                            : "Not split (single-class)"}
                        </td>
                        <td className={styles.numCell}>
                          {row.overall_phishing_rate_pct !== undefined
                            ? formatPctValue(row.overall_phishing_rate_pct)
                            : "—"}
                        </td>
                        <td className={styles.monoWrap}>
                          {row.largest_single_domain
                            ? `${row.largest_single_domain} (${formatPctValue(row.largest_single_domain_share_pct)})`
                            : "—"}
                        </td>
                        <td>
                          {row.zero_leakage_verified !== undefined ? (
                            <Badge tone={row.zero_leakage_verified ? "success" : "danger"}>
                              {row.zero_leakage_verified ? "Verified (0)" : "Overlap"}
                            </Badge>
                          ) : (
                            "—"
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </Card>
          )}

          <div className={styles.twoCol}>
            <Card padding="md">
              <h3 className={styles.cardTitle} style={{ marginBottom: "var(--space-3)" }}>
                Why this evaluation methodology matters
              </h3>
              <div className={styles.proseList}>
                <div className={styles.proseListItem}>
                  <span className={styles.bulletDot} aria-hidden="true" />
                  <span>
                    <strong>Train / Validation / Test Separation:</strong> Training fits model
                    parameters, validation selects hyperparameters and operating thresholds, and the
                    locked held-out test set is touched once to estimate unseen performance without
                    selection bias.
                  </span>
                </div>
                <div className={styles.proseListItem}>
                  <span className={styles.bulletDot} aria-hidden="true" />
                  <span>
                    <strong>Domain-Based Grouping:</strong> A random URL split lets URLs from the
                    same phishing kit or legitimate site appear in both training and test, inflating
                    scores through domain memorization. Grouping by registrable domain prevents
                    this leakage.
                  </span>
                </div>
              </div>
            </Card>

            <Card padding="md">
              <h3 className={styles.cardTitle} style={{ marginBottom: "var(--space-3)" }}>
                Known dataset caveats &amp; distribution shifts
              </h3>
              <div className={styles.proseList}>
                <div className={styles.proseListItem}>
                  <span className={styles.bulletDot} aria-hidden="true" />
                  <span>
                    <strong>Collection-Pipeline Shortcuts:</strong> Audits flagged severe HTTPS skew
                    (e.g., 100% HTTPS legitimate roots in PhiUSIIL) and root-only path skew; WebKnit
                    explicitly excluded <code>is_https</code> from <code>url_features_v1</code> to
                    avoid memorizing scheme bias.
                  </span>
                </div>
                <div className={styles.proseListItem}>
                  <span className={styles.bulletDot} aria-hidden="true" />
                  <span>
                    <strong>High Domain Concentration Risk:</strong> <code>mendeley_phishing_2026</code>{" "}
                    was marked <em>High Concentration Risk</em> because heavy multi-URL domains make
                    balanced 70/15/15 domain grouping unstable (7.94 pp class deviation).
                  </span>
                </div>
                <div className={styles.proseListItem}>
                  <span className={styles.bulletDot} aria-hidden="true" />
                  <span>
                    <strong>No Claim of Perfect Representativeness:</strong> Public benchmark corpora
                    lack row timestamps, over-represent certain crawls, and differ in phishing
                    prevalence from real-world browser traffic.
                  </span>
                </div>
              </div>
            </Card>
          </div>

          {data.lineage_summary?.policy && (
            <CalloutBanner tone="neutral" title="Source lineage & overlap policy">
              {data.lineage_summary.policy}
            </CalloutBanner>
          )}
        </>
      )}
    </SectionFrame>
  );
}
