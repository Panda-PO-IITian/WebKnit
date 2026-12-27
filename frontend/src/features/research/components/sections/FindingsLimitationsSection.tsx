import { useState } from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { Badge } from "../../../../components/ui/Badge";
import { Button } from "../../../../components/ui/Button";
import { Card } from "../../../../components/ui/Card";
import type { ExplainabilityQueryParams } from "../../api/researchApi";
import type { ResourceSlice } from "../../hooks/useResearchStore";
import type {
  ResearchExplainabilityResponse,
  ResearchModelsResponse,
  ResearchOverviewResponse,
} from "../../schemas/researchTypes";
import {
  formatDecimal,
  formatInt,
  formatPctValue,
  formatRatioAsPct,
  formatSnakeLabel,
  SCORE_DISCLAIMER,
} from "../../utils/researchFormatters";
import { CalloutBanner } from "../common/CalloutBanner";
import { ChartCard } from "../common/ChartCard";
import { SectionFrame } from "../common/SectionFrame";
import styles from "../common/research.module.css";

export interface FindingsLimitationsSectionProps {
  overview: ResourceSlice<ResearchOverviewResponse>;
  models: ResourceSlice<ResearchModelsResponse>;
  explainability: ResourceSlice<ResearchExplainabilityResponse>;
  onRetryExplainability: () => void;
  onQueryErrorSamples: (params: ExplainabilityQueryParams) => void;
}

export function FindingsLimitationsSection({
  overview,
  models,
  explainability,
  onRetryExplainability,
  onQueryErrorSamples,
}: FindingsLimitationsSectionProps) {
  const [sampleSplit, setSampleSplit] = useState<"test" | "validation">("test");
  const [sampleErrorType, setSampleErrorType] = useState<string>("all");

  const exData = explainability.data;
  const errSummary = exData?.error_analysis?.test_errors ?? exData?.error_analysis?.validation_errors;
  const samplePage = exData?.error_samples;

  const rfTest = models.data?.models_test?.random_forest?.test_metrics;

  const fpCategoryChartData = Object.entries(errSummary?.fp_categories ?? {})
    .map(([key, stat]) => ({
      name: formatSnakeLabel(key),
      count: stat.count,
      share: stat.share_of_fps_pct ?? 0,
    }))
    .sort((a, b) => b.count - a.count);

  const fnCategoryChartData = Object.entries(errSummary?.fn_categories ?? {})
    .map(([key, stat]) => ({
      name: formatSnakeLabel(key),
      count: stat.count,
      share: stat.share_of_fns_pct ?? 0,
    }))
    .sort((a, b) => b.count - a.count);

  const handleFilterChange = (nextSplit: "test" | "validation", nextType: string, page = 1) => {
    setSampleSplit(nextSplit);
    setSampleErrorType(nextType);
    onQueryErrorSamples({
      split: nextSplit,
      error_type:
        nextType === "all" ? null : (nextType as "false_positive" | "false_negative"),
      page,
      page_size: 10,
    });
  };

  return (
    <SectionFrame
      id="findings"
      title="Research Findings & Honest Limitations"
      description="A balanced synthesis of what WebKnit's phishing classification and domain-intelligence evaluations demonstrate, what remains difficult for URL-only detection, and what the findings explicitly do not prove."
      isLoading={explainability.status === "loading" && !exData}
      error={explainability.error && !exData ? explainability.error : null}
      onRetry={onRetryExplainability}
      artifactStatus={exData?.status}
      sources={exData?.sources}
    >
      {/* Pillar 1: What the research demonstrates */}
      <Card padding="md">
        <div className={styles.cardHeader}>
          <div>
            <h3 className={styles.cardTitle}>1. What the Research Demonstrates</h3>
            <p className={styles.cardSub}>
              What the training and evaluation data tell us
            </p>
          </div>
          <Badge tone="success">Supported Findings</Badge>
        </div>

        <div className={styles.proseList}>
          <div className={styles.proseListItem}>
            <span className={styles.bulletDot} aria-hidden="true" />
            <span>
              <strong>Separate domains.</strong> No registrable domain or canonical URL appeared in more than
              one of the training, validation and test sets.
            </span>
          </div>
          <div className={styles.proseListItem}>
            <span className={styles.bulletDot} aria-hidden="true" />
            <span>
              <strong>Internal test performance.</strong> Random Forest achieved{" "}
              <strong>{formatRatioAsPct(rfTest?.f1_score ?? overview.data?.key_findings?.provisional_champion_test_f1)}</strong>{" "}
              F1 and <strong>{formatDecimal(rfTest?.pr_auc ?? overview.data?.key_findings?.provisional_champion_test_pr_auc)}</strong>{" "}
              PR-AUC on held-out unseen domains inside the corpus (FPR{" "}
              {formatRatioAsPct(rfTest?.false_positive_rate)}).
            </span>
          </div>
          <div className={styles.proseListItem}>
            <span className={styles.bulletDot} aria-hidden="true" />
            <span>
              <strong>Domain checks.</strong> The directory covers {formatInt(overview.data?.verified_brand_count)} verified organisations.
              These checks produced a {formatPctValue(overview.data?.key_findings?.domain_intelligence_false_positive_rate_pct)} false-positive rate on the legitimate test examples.
            </span>
          </div>
        </div>
      </Card>

      {/* Pillar 2: What remains challenging + Real Error Category Breakdown */}
      <Card padding="md">
        <div className={styles.cardHeader}>
          <div>
            <h3 className={styles.cardTitle}>2. What Remains Challenging</h3>
            <p className={styles.cardSub}>
              Common sources of classification errors
            </p>
          </div>
          <Badge tone="warning">Known Challenges</Badge>
        </div>

        <div className={styles.proseList} style={{ marginBottom: "var(--space-5)" }}>
          <div className={styles.proseListItem}>
            <span className={styles.bulletDot} aria-hidden="true" />
            <span>
              <strong>Domain structure matters.</strong> Training data overrepresents legitimate
              addresses with a <code>www.</code> prefix. Legitimate sites without a subdomain
              may receive a false warning.
            </span>
          </div>
          <div className={styles.proseListItem}>
            <span className={styles.bulletDot} aria-hidden="true" />
            <span>
              <strong>Short &amp; Clean-Looking Phishing URLs:</strong> Brief phishing URLs (&lt;35
              characters) and compromised legitimate websites carry few structural clues, forming a
              major share of false negatives.
            </span>
          </div>
          <div className={styles.proseListItem}>
            <span className={styles.bulletDot} aria-hidden="true" />
            <span>
              <strong>Shared Hosting, Cloud Domains &amp; Deep Legitimate Paths:</strong> Benign
              pages with nested subdomains, multi-segment article paths, or search queries resemble
              phishing lexical patterns—motivating independent shared-hosting separation rather than
              relying on URL structure alone.
            </span>
          </div>
        </div>

        {errSummary && (
          <div className={styles.twoCol}>
            <ChartCard
              title="False-Positive Categories (Champion Test Errors)"
              subtitle={`Total FPs: ${formatInt(errSummary.total_false_positives)} (${formatPctValue(errSummary.false_positive_rate_pct)} FPR)`}
              ariaLabel="Horizontal bar chart of Random Forest false-positive error categories."
              hasData={fpCategoryChartData.length > 0}
              testId="fp-categories-chart"
            >
              <ResponsiveContainer width="100%" height={240}>
                <BarChart
                  data={fpCategoryChartData}
                  layout="vertical"
                  margin={{ top: 4, right: 16, left: 12, bottom: 4 }}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke="#E5EAF2" horizontal={false} />
                  <XAxis type="number" tick={{ fontSize: 10, fill: "#4B5C77" }} />
                  <YAxis
                    type="category"
                    dataKey="name"
                    width={176}
                    tick={{ fontSize: 10.5, fill: "#17243D" }}
                  />
                  <Tooltip
                    formatter={(v: unknown) => [formatInt(Number(v)), "False Positives"]}
                    contentStyle={{ borderRadius: 10, borderColor: "#E5EAF2", fontSize: 12 }}
                  />
                  <Bar
                    dataKey="count"
                    name="False Positives"
                    fill="#B54708"
                    radius={[0, 4, 4, 0]}
                    isAnimationActive={false}
                  />
                </BarChart>
              </ResponsiveContainer>
            </ChartCard>

            <ChartCard
              title="False-Negative Categories (Champion Test Errors)"
              subtitle={`Total FNs: ${formatInt(errSummary.total_false_negatives)} (${formatPctValue(errSummary.false_negative_rate_pct)} FNR)`}
              ariaLabel="Horizontal bar chart of Random Forest false-negative error categories."
              hasData={fnCategoryChartData.length > 0}
              testId="fn-categories-chart"
            >
              <ResponsiveContainer width="100%" height={240}>
                <BarChart
                  data={fnCategoryChartData}
                  layout="vertical"
                  margin={{ top: 4, right: 16, left: 12, bottom: 4 }}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke="#E5EAF2" horizontal={false} />
                  <XAxis type="number" tick={{ fontSize: 10, fill: "#4B5C77" }} />
                  <YAxis
                    type="category"
                    dataKey="name"
                    width={176}
                    tick={{ fontSize: 10.5, fill: "#17243D" }}
                  />
                  <Tooltip
                    formatter={(v: unknown) => [formatInt(Number(v)), "False Negatives"]}
                    contentStyle={{ borderRadius: 10, borderColor: "#E5EAF2", fontSize: 12 }}
                  />
                  <Bar
                    dataKey="count"
                    name="False Negatives"
                    fill="#C62828"
                    radius={[0, 4, 4, 0]}
                    isAnimationActive={false}
                  />
                </BarChart>
              </ResponsiveContainer>
            </ChartCard>
          </div>
        )}
      </Card>

      {/* Pillar 3: What the experiments DO NOT prove */}
      <Card padding="md">
        <div className={styles.cardHeader}>
          <div>
            <h3 className={styles.cardTitle}>3. What the Experiments Do Not Prove</h3>
            <p className={styles.cardSub}>
              Explicit scientific boundaries required for honest interpretation
            </p>
          </div>
          <Badge tone="danger">Strict Boundaries</Badge>
        </div>

        <div className={styles.proseList}>
          <div className={styles.proseListItem}>
            <span className={styles.bulletDot} aria-hidden="true" />
            <span>
              <strong>Internal results have limits.</strong> Changes in the mix of domains and URL formats can reduce precision and increase false alarms.
            </span>
          </div>
          <div className={styles.proseListItem}>
            <span className={styles.bulletDot} aria-hidden="true" />
            <span>
              <strong>Structural URL features cannot inspect page content or intent:</strong>{" "}
              Lexical patterns describe how a web address is written, not what a destination server
              currently hosts, redirects to, or serves behind a short link.
            </span>
          </div>
          <div className={styles.proseListItem}>
            <span className={styles.bulletDot} aria-hidden="true" />
            <span>
              <strong>Unknown domains are not automatically malicious:</strong> Most legitimate
              websites are not listed in WebKnit&apos;s curated brand registry.
            </span>
          </div>
          <div className={styles.proseListItem}>
            <span className={styles.bulletDot} aria-hidden="true" />
            <span>
              <strong>A verified official domain does not guarantee page safety:</strong> Verified
              platforms that host user-generated content, compromised accounts, or open redirects can
              still expose malicious content.
            </span>
          </div>
        </div>
      </Card>

      {/* Bounded Defanged Historical Error Samples Explorer */}
      {samplePage && (
        <Card padding="md" data-testid="error-samples-explorer">
          <div className={styles.cardHeader}>
            <div>
              <h3 className={styles.cardTitle}>
                Random Forest error samples
              </h3>
              <p className={styles.cardSub}>
                Explore Random Forest errors at the 0.40 threshold. The labels and scores are original. Addresses use anonymous placeholders.{" "}
                {SCORE_DISCLAIMER}
              </p>
            </div>
            <Badge tone="neutral">
              {formatInt(samplePage.total_rows)} total rows
            </Badge>
          </div>

          <div className={styles.controlBar} style={{ marginBottom: "var(--space-3)" }}>
            <div className={styles.segmented} role="group" aria-label="Error sample split">
              <button
                type="button"
                className={`${styles.segBtn} ${sampleSplit === "test" ? styles.segBtnActive : ""}`}
                onClick={() => handleFilterChange("test", sampleErrorType, 1)}
              >
                Held-Out Test
              </button>
              <button
                type="button"
                className={`${styles.segBtn} ${sampleSplit === "validation" ? styles.segBtnActive : ""}`}
                onClick={() => handleFilterChange("validation", sampleErrorType, 1)}
              >
                Validation
              </button>
            </div>

            <div>
              <label htmlFor="error-type-filter" className="sr-only">
                Filter error type
              </label>
              <select
                id="error-type-filter"
                className={styles.selectInput}
                value={sampleErrorType}
                onChange={(e) => handleFilterChange(sampleSplit, e.target.value, 1)}
              >
                <option value="all">All errors (FP + FN)</option>
                <option value="false_positive">False Positives only</option>
                <option value="false_negative">False Negatives only</option>
              </select>
            </div>
          </div>

          <div className={styles.tableWrap}>
            <table className={styles.dataTable}>
              <thead>
                <tr>
                  <th>Anonymised URL</th>
                  <th>Source Dataset</th>
                  <th>Error Type</th>
                  <th className={styles.numCell}>Raw Score</th>
                </tr>
              </thead>
              <tbody>
                {samplePage.items.map((row, i) => (
                  <tr key={`${row.defanged_url}-${i}`}>
                    <td className={styles.monoWrap} style={{ maxWidth: "360px" }}>
                      {row.defanged_url}
                    </td>
                    <td className={styles.monoWrap}>{row.dataset_id ?? "—"}</td>
                    <td>
                      <Badge
                        tone={row.error_type === "false_positive" ? "warning" : "danger"}
                      >
                        {formatSnakeLabel(row.error_type)}
                      </Badge>
                    </td>
                    <td className={styles.numCell}>{formatDecimal(row.raw_score, 4)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className={styles.paginationBar}>
            <span>
              Page {samplePage.page} of {formatInt(samplePage.total_pages)} ({samplePage.items.length}{" "}
              shown)
            </span>
            <div style={{ display: "flex", gap: "8px" }}>
              <Button
                variant="secondary"
                size="sm"
                disabled={samplePage.page <= 1 || explainability.status === "loading"}
                onClick={() => handleFilterChange(sampleSplit, sampleErrorType, samplePage.page - 1)}
              >
                Previous
              </Button>
              <Button
                variant="secondary"
                size="sm"
                disabled={
                  samplePage.page >= samplePage.total_pages ||
                  explainability.status === "loading"
                }
                onClick={() => handleFilterChange(sampleSplit, sampleErrorType, samplePage.page + 1)}
              >
                Next
              </Button>
            </div>
          </div>
        </Card>
      )}

      <CalloutBanner tone="info" title="Explore the evaluation">
        The project includes a model card, a feature dictionary and evaluation tables for all six classifiers.
      </CalloutBanner>
    </SectionFrame>
  );
}
