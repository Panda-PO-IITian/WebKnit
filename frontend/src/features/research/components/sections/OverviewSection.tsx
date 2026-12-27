import {
  ArrowRight,
  BarChart3,
  Building2,
  CheckCircle2,
  Cpu,
  Database,
  ShieldCheck,
} from "lucide-react";
import { Badge } from "../../../../components/ui/Badge";
import { Card } from "../../../../components/ui/Card";
import type { ResourceSlice } from "../../hooks/useResearchStore";
import type {
  CurrentModelResponse,
  ResearchModelsResponse,
  ResearchOverviewResponse,
} from "../../schemas/researchTypes";
import {
  formatClassifierName,
  formatDecimal,
  formatInt,
  formatPctValue,
  formatRatioAsPct,
  SCORE_DISCLAIMER,
} from "../../utils/researchFormatters";
import { CalloutBanner } from "../common/CalloutBanner";
import { MetricCard } from "../common/MetricCard";
import { SectionFrame } from "../common/SectionFrame";
import styles from "../common/research.module.css";

export type ResearchSectionId =
  | "overview"
  | "datasets"
  | "models"
  | "features"
  | "domain-intelligence"
  | "pca-clustering"
  | "findings";

export interface OverviewSectionProps {
  overview: ResourceSlice<ResearchOverviewResponse>;
  currentModel: ResourceSlice<CurrentModelResponse>;
  models: ResourceSlice<ResearchModelsResponse>;
  onRetryOverview: () => void;
  onSelectSection: (section: ResearchSectionId) => void;
}

const EXPLORE_CARDS: Array<{
  id: ResearchSectionId;
  title: string;
  summary: string;
}> = [
  {
    id: "datasets",
    title: "Dataset & Methodology",
    summary: "8 audited datasets, label conflicts, bias diagnostics, and domain-grouped split feasibility.",
  },
  {
    id: "models",
    title: "Model Evaluation",
    summary: "Compare six supervised classifiers on validation and held-out test data.",
  },
  {
    id: "features",
    title: "Feature Analysis",
    summary: "36 url_features_v1 importance rankings, permutation drops, and the excluded HTTPS audit.",
  },
  {
    id: "domain-intelligence",
    title: "Domain Intelligence",
    summary: "Verified organisation registry coverage, categories, regions, and shared-hosting boundaries.",
  },
  {
    id: "pca-clustering",
    title: "PCA & Clustering",
    summary: "Explore how PCA compresses URL features and compare groups found by K-Means and DBSCAN.",
  },
  {
    id: "findings",
    title: "Findings & Limitations",
    summary: "Review model limitations, error categories and anonymised examples.",
  },
];

export function OverviewSection({
  overview,
  onRetryOverview,
  onSelectSection,
}: OverviewSectionProps) {
  const data = overview.data;
  const kf = data?.key_findings;

  return (
    <SectionFrame
      id="overview"
      title="Research Overview"
      description="How the scanner was trained, tested and checked against known domains."
      isLoading={overview.status === "loading" || overview.status === "idle"}
      error={overview.error}
      onRetry={onRetryOverview}
      artifactStatus={data?.status}
      sources={data?.sources}
    >
      {data && (
        <>
          <CalloutBanner tone="info" title="How to read these numbers">
            These results come from controlled tests. Performance can change on new websites.
          </CalloutBanner>

          <div className={styles.kpiGrid}>
            <MetricCard
              label="Trained Classifiers"
              value={formatInt(data.total_trained_classifiers)}
              caption="Supervised URL models evaluated on locked domain-grouped splits."
              icon={<Cpu size={16} aria-hidden="true" color="#356DF3" />}
            />
            <MetricCard
              label="Audited Dataset Tables"
              value={formatInt(data.total_audited_dataset_tables)}
              caption={`Source tables reviewed for duplicates and conflicting labels.`}
              icon={<Database size={16} aria-hidden="true" color="#356DF3" />}
            />
            <MetricCard
              label="Verified Organisations"
              value={formatInt(data.verified_brand_count)}
              caption={`${formatInt(data.verified_official_domain_count)} verified official domains · ${formatInt(data.shared_hosting_provider_count)} shared-hosting providers`}
              icon={<Building2 size={16} aria-hidden="true" color="#20B8D4" />}
            />
            <MetricCard
              label="Internal test F1"
              value={formatRatioAsPct(kf?.provisional_champion_test_f1)}
              badgeText={formatClassifierName(data.provisional_production_candidate)}
              badgeTone="info"
              caption={`PR-AUC ${formatDecimal(kf?.provisional_champion_test_pr_auc)} · Decision threshold ${formatDecimal(kf?.provisional_champion_locked_threshold, 2)}`}
            />
          </div>

          <div className={styles.kpiGrid3}>
            <MetricCard label="Evaluation scope" value="Internal" caption="Validation and test sets use separate domains." />
            <MetricCard
              label="Domain check false alarms"
              value={formatPctValue(kf?.domain_intelligence_false_positive_rate_pct)}
              badgeText="Test set"
              badgeTone="success"
              caption="Share of legitimate examples flagged in the domain verification tests."
            />
            <MetricCard
              label="URL features"
              value={formatInt(data.feature_count)}
              badgeText="All six models"
              badgeTone="neutral"
              caption="URL patterns are measured independently of HTTP or HTTPS."
            />
          </div>

          <Card padding="md">
            <div className={styles.cardHeader}>
              <div>
                <h3 className={styles.cardTitle}>How WebKnit&apos;s research components fit together</h3>
                <p className={styles.cardSub}>
                  From auditing the data to interpreting a scan.
                </p>
              </div>
              <Badge tone="neutral">Methodology</Badge>
            </div>

            <div className={styles.proseList}>
              <div className={styles.proseListItem}>
                <span className={styles.bulletDot} aria-hidden="true" />
                <span>
                  <strong>Preventing overlap.</strong> WebKnit checks conflicting labels and keeps URLs
                  from the same registrable domain together when splitting training and test data.
                </span>
              </div>
              <div className={styles.proseListItem}>
                <span className={styles.bulletDot} aria-hidden="true" />
                <span>
                  <strong>Choosing a classifier.</strong> All six models use the same {formatInt(data.feature_count)} URL features.
                  The scanner uses Random Forest. <em>{SCORE_DISCLAIMER}</em>
                </span>
              </div>
              <div className={styles.proseListItem}>
                <span className={styles.bulletDot} aria-hidden="true" />
                <span>
                  <strong>Domain verification.</strong> Maintains{" "}
                  {formatInt(data.verified_brand_count)} verified organisations (
                  {formatInt(data.verified_official_domain_count)} official domains) and{" "}
                  {formatInt(data.shared_hosting_provider_count)} shared-hosting providers to
                  separate domain ownership evidence from URL-pattern ML signals.
                </span>
              </div>
            </div>
          </Card>

          <div>
            <h3 className={styles.cardTitle} style={{ marginBottom: "var(--space-3)" }}>
              Explore Research Sections
            </h3>
            <div className={styles.quickLinkGrid}>
              {EXPLORE_CARDS.map((card) => (
                <button
                  key={card.id}
                  type="button"
                  className={styles.quickLinkBtn}
                  onClick={() => onSelectSection(card.id)}
                >
                  <div
                    style={{
                      width: "100%",
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "space-between",
                      gap: "8px",
                    }}
                  >
                    <span style={{ fontWeight: 700, fontSize: "var(--text-sm)", color: "var(--color-navy)" }}>
                      {card.title}
                    </span>
                    <ArrowRight size={15} aria-hidden="true" color="#356DF3" />
                  </div>
                  <span style={{ fontSize: "var(--text-xs)", color: "var(--color-text-secondary)", lineHeight: 1.5 }}>
                    {card.summary}
                  </span>
                </button>
              ))}
            </div>
          </div>

          <div className={styles.threeCol}>
            <Card padding="sm">
              <div style={{ display: "flex", alignItems: "center", gap: "8px", marginBottom: "6px" }}>
                <BarChart3 size={16} aria-hidden="true" color="#356DF3" />
                <strong style={{ fontSize: "var(--text-sm)", color: "var(--color-navy)" }}>
                  Transparent Generalisation
                </strong>
              </div>
              <p style={{ fontSize: "var(--text-xs)", color: "var(--color-text-secondary)", lineHeight: 1.5 }}>
                Results reflect the internal test set. Performance can change on other sources.
              </p>
            </Card>
            <Card padding="sm">
              <div style={{ display: "flex", alignItems: "center", gap: "8px", marginBottom: "6px" }}>
                <ShieldCheck size={16} aria-hidden="true" color="#20B8D4" />
                <strong style={{ fontSize: "var(--text-sm)", color: "var(--color-navy)" }}>
                  Independent Evidence Layers
                </strong>
              </div>
              <p style={{ fontSize: "var(--text-xs)", color: "var(--color-text-secondary)", lineHeight: 1.5 }}>
                URL-pattern ML classification and verified domain-ownership checks remain separate
                so conflicting signals and registry boundaries are surfaced honestly.
              </p>
            </Card>
            <Card padding="sm">
              <div style={{ display: "flex", alignItems: "center", gap: "8px", marginBottom: "6px" }}>
                <CheckCircle2 size={16} aria-hidden="true" color="#177245" />
                <strong style={{ fontSize: "var(--text-sm)", color: "var(--color-navy)" }}>
                  Zero Fabricated Values
                </strong>
              </div>
              <p style={{ fontSize: "var(--text-xs)", color: "var(--color-text-secondary)", lineHeight: 1.5 }}>
                Every metric is fetched directly from WebKnit&apos;s read-only APIs; unavailable
                fields or failed sections are disclosed openly without synthetic placeholders.
              </p>
            </Card>
          </div>

        </>
      )}
    </SectionFrame>
  );
}
