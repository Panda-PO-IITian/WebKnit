import { Fragment, useState } from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { Accordion } from "../../../../components/ui/Accordion";
import { Badge } from "../../../../components/ui/Badge";
import { Card } from "../../../../components/ui/Card";
import type { ResourceSlice } from "../../hooks/useResearchStore";
import type {
  FeatureImportanceItem,
  ResearchExplainabilityResponse,
} from "../../schemas/researchTypes";
import {
  formatClassifierName,
  formatDecimal,
  formatImportanceMethod,
  formatInt,
  formatPctValue,
  URL_FEATURE_DESCRIPTIONS,
} from "../../utils/researchFormatters";
import { CalloutBanner } from "../common/CalloutBanner";
import { ChartCard } from "../common/ChartCard";
import { MetricCard } from "../common/MetricCard";
import { SectionFrame } from "../common/SectionFrame";
import styles from "../common/research.module.css";

export interface FeatureAnalysisSectionProps {
  explainability: ResourceSlice<ResearchExplainabilityResponse>;
  onRetry: () => void;
}

function getNumericImportance(item: FeatureImportanceItem): number {
  if (typeof item.importance === "number") return item.importance;
  if (typeof item.pr_auc_drop_mean === "number") return item.pr_auc_drop_mean;
  if (typeof item.abs_coefficient === "number") return item.abs_coefficient;
  if (typeof item.coefficient === "number") return Math.abs(item.coefficient);
  return 0;
}

export function FeatureAnalysisSection({
  explainability,
  onRetry,
}: FeatureAnalysisSectionProps) {
  const [selectedKey, setSelectedKey] = useState<string>("random_forest");

  const data = explainability.data;
  const fiModels = data?.feature_importance?.models ?? {};
  const availableKeys = Object.keys(fiModels);
  const activeKey = fiModels[selectedKey] ? selectedKey : availableKeys[0] ?? "random_forest";
  const activeBlock = fiModels[activeKey];
  const fqa = data?.feature_quality_summary;
  const httpsAudit = fqa?.excluded_candidate_is_https_audit;

  const rankedFeatures = (activeBlock?.features ?? []).map((item, idx) => ({
    rank: idx + 1,
    feature: item.feature,
    value: getNumericImportance(item),
    std: item.pr_auc_drop_std ?? null,
    direction: item.direction ?? null,
    group: URL_FEATURE_DESCRIPTIONS[item.feature]?.group ?? "URL Feature",
    description:
      URL_FEATURE_DESCRIPTIONS[item.feature]?.description ??
      "Engineered url_features_v1 feature.",
  }));

  const top15 = rankedFeatures.slice(0, 15).map((r) => ({
    feature: r.feature,
    value: Number(r.value.toFixed(5)),
  }));

  const valueLabel =
    activeKey === "random_forest_validation_permutation"
      ? "Validation PR-AUC Drop"
      : activeKey === "logistic_regression" || activeKey === "svm"
        ? "Absolute Standardized Weight"
        : "Feature Importance Score";

  return (
    <SectionFrame
      id="features"
      title="Feature Analysis"
      description="See which URL patterns influence each model and why HTTPS alone cannot establish trust."
      isLoading={explainability.status === "loading" || explainability.status === "idle"}
      error={explainability.error}
      onRetry={onRetry}
      artifactStatus={data?.status}
      sources={data?.sources}
    >
      {data && (
        <>
          <CalloutBanner tone="info" title="Reading feature importance">
            Feature importance measures how strongly a model relied on each lexical attribute under
            the stated importance method (for example, Gini impurity decrease or validation PR-AUC
            drop). It does <strong>not</strong> prove that a feature causes phishing, nor does any
            single feature decide a WebKnit verdict on its own.
          </CalloutBanner>

          <div className={styles.kpiGrid}>
            <MetricCard
              label="Feature Schema"
              value={fqa?.feature_schema_version ?? "url_features_v1"}
              caption={`${formatInt(fqa?.feature_count)} scheme-invariant lexical URL features`}
            />
            <MetricCard
              label="Training Rows Audited"
              value={formatInt(fqa?.rows_audited)}
              caption="Evaluated strictly on training partition before test access."
            />
            <MetricCard
              label="Constant / Near-Constant"
              value={`${fqa?.constant_features?.length ?? 0} / ${fqa?.near_constant_features?.length ?? 0}`}
              caption="Zero constant features; sparse indicators retained transparently."
            />
            <MetricCard
              label="Top Influential Feature"
              value={rankedFeatures[0]?.feature ?? "Unavailable"}
              badgeText={rankedFeatures[0] ? formatDecimal(rankedFeatures[0].value, 4) : undefined}
              badgeTone="info"
              caption={formatImportanceMethod(activeBlock?.method)}
            />
          </div>

          <ChartCard
            title={`Top 15 Most Influential Features — ${formatClassifierName(activeKey)}`}
            subtitle={`Method: ${formatImportanceMethod(activeBlock?.method)} (${valueLabel})`}
            ariaLabel={`Horizontal bar chart showing the top 15 influential URL features for ${formatClassifierName(activeKey)} using ${activeBlock?.method ?? "reported method"}.`}
            hasData={top15.length > 0}
            testId="feature-importance-chart"
            headerRight={
              availableKeys.length > 0 ? (
                <div>
                  <label htmlFor="fi-model-select" className="sr-only">
                    Select model and feature importance method
                  </label>
                  <select
                    id="fi-model-select"
                    className={styles.selectInput}
                    value={activeKey}
                    onChange={(e) => setSelectedKey(e.target.value)}
                  >
                    {availableKeys.map((k) => (
                      <option key={k} value={k}>
                        {formatClassifierName(k)}
                      </option>
                    ))}
                  </select>
                </div>
              ) : undefined
            }
            caption="Subdomain ratio, subdomain count and hostname label count strongly influence the Random Forest. Sites with uncommon address structures may receive false warnings."
          >
            <ResponsiveContainer width="100%" height={420}>
              <BarChart
                data={top15}
                layout="vertical"
                margin={{ top: 8, right: 24, left: 16, bottom: 8 }}
              >
                <CartesianGrid strokeDasharray="3 3" stroke="#E5EAF2" horizontal={false} />
                <XAxis type="number" tick={{ fontSize: 11, fill: "#4B5C77" }} />
                <YAxis
                  type="category"
                  dataKey="feature"
                  width={185}
                  tick={{ fontSize: 11, fill: "#17243D" }}
                />
                <Tooltip
                  formatter={(v: unknown) => [formatDecimal(Number(v), 5), valueLabel]}
                  contentStyle={{ borderRadius: 10, borderColor: "#E5EAF2", fontSize: 12 }}
                />
                <Bar
                  dataKey="value"
                  name={valueLabel}
                  fill="#356DF3"
                  radius={[0, 4, 4, 0]}
                  isAnimationActive={false}
                />
              </BarChart>
            </ResponsiveContainer>
          </ChartCard>

          <Accordion
            title={`Complete ${rankedFeatures.length}-feature ranking & definitions`}
            subtitle={`Model: ${formatClassifierName(activeKey)} · Method: ${activeBlock?.method ?? "—"} · Definitions sourced from docs/FEATURE_DICTIONARY.md`}
            badge={<Badge tone="neutral">{rankedFeatures.length} features</Badge>}
            triggerTestId="full-feature-ranking-toggle"
          >
            <div className={styles.tableWrap}>
              <table className={styles.dataTable}>
                <thead>
                  <tr>
                    <th className={styles.numCell}>Rank</th>
                    <th>Feature Name</th>
                    <th>Group</th>
                    <th className={styles.numCell}>{valueLabel}</th>
                    <th>Definition (url_features_v1)</th>
                  </tr>
                </thead>
                <tbody>
                  {rankedFeatures.map((row) => (
                    <tr key={row.feature}>
                      <td className={styles.numCell}>#{row.rank}</td>
                      <td className={styles.monoWrap}>
                        <strong>{row.feature}</strong>
                      </td>
                      <td>
                        <Badge tone="neutral">{row.group}</Badge>
                      </td>
                      <td className={styles.numCell}>
                        {formatDecimal(row.value, 5)}
                        {row.std !== null && (
                          <span style={{ color: "var(--color-text-muted)" }}>
                            {" "}
                            ± {formatDecimal(row.std, 5)}
                          </span>
                        )}
                      </td>
                      <td>{row.description}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Accordion>

          <div className={styles.twoCol}>
            {httpsAudit && (
              <Card padding="md">
                <div className={styles.cardHeader}>
                  <div>
                    <h3 className={styles.cardTitle}>Why HTTPS (<code>is_https</code>) was excluded</h3>
                    <p className={styles.cardSub}>
                      Excluded candidate feature audit (<code>{httpsAudit.candidate_feature}</code>)
                    </p>
                  </div>
                  <Badge tone="warning">Excluded Shortcut</Badge>
                </div>
                <p style={{ fontSize: "var(--text-sm)", color: "var(--color-text-secondary)", lineHeight: 1.58, marginBottom: "var(--space-3)" }}>
                  Both phishing and legitimate sites can use HTTPS. Its frequency varied by data source, so the model could learn where a URL came from instead of whether it was deceptive.
                </p>
                <div className={styles.tableWrap}>
                  <table className={styles.dataTable}>
                    <tbody>
                      <tr>
                        <td>Training Legitimate HTTPS Rate</td>
                        <td className={styles.numCell}>{formatPctValue(httpsAudit.legit_https_rate_pct)}</td>
                      </tr>
                      <tr>
                        <td>Training Phishing HTTPS Rate</td>
                        <td className={styles.numCell}>{formatPctValue(httpsAudit.phish_https_rate_pct)}</td>
                      </tr>
                      <tr>
                        <td>Cramér&apos;s V with Target Label</td>
                        <td className={styles.numCell}>{formatDecimal(httpsAudit.cramers_v_with_target, 4)}</td>
                      </tr>
                    </tbody>
                  </table>
                </div>
              </Card>
            )}

            <Card padding="md">
              <div className={styles.cardHeader}>
                <div>
                  <h3 className={styles.cardTitle}>High-Correlation Feature Pairs</h3>
                  <p className={styles.cardSub}>
                    Strongly correlated lexical attributes observed in training audit
                  </p>
                </div>
                <Badge tone="neutral">
                  {fqa?.high_correlation_pairs?.length ?? 0} pairs
                </Badge>
              </div>
              {fqa?.high_correlation_pairs && fqa.high_correlation_pairs.length > 0 ? (
                <div className={styles.tableWrap}>
                  <table className={`${styles.dataTable} ${styles.compactTable}`}>
                    <thead>
                      <tr>
                        <th>Feature A</th>
                        <th>Feature B</th>
                        <th className={styles.numCell}>Pearson r</th>
                        <th className={styles.numCell}>Spearman ρ</th>
                      </tr>
                    </thead>
                    <tbody>
                      {fqa.high_correlation_pairs.slice(0, 8).map((pair) => (
                        <tr key={`${pair.feature_a}-${pair.feature_b}`}>
                          <td className={styles.monoWrap}>
                            {pair.feature_a.split("_").map((p, idx, arr) => (
                              <Fragment key={`${p}-${idx}`}>
                                {p}
                                {idx < arr.length - 1 ? (
                                  <>
                                    _<wbr />
                                  </>
                                ) : null}
                              </Fragment>
                            ))}
                          </td>
                          <td className={styles.monoWrap}>
                            {pair.feature_b.split("_").map((p, idx, arr) => (
                              <Fragment key={`${p}-${idx}`}>
                                {p}
                                {idx < arr.length - 1 ? (
                                  <>
                                    _<wbr />
                                  </>
                                ) : null}
                              </Fragment>
                            ))}
                          </td>
                          <td className={styles.numCell}>{formatDecimal(pair.pearson_r, 3)}</td>
                          <td className={styles.numCell}>{formatDecimal(pair.spearman_rho, 3)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <p style={{ fontSize: "var(--text-sm)", color: "var(--color-text-secondary)" }}>
                  No high-correlation feature pairs reported.
                </p>
              )}
            </Card>
          </div>
        </>
      )}
    </SectionFrame>
  );
}
