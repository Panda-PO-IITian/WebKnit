import { useEffect, useRef, useState, type KeyboardEvent } from "react";
import {
  Activity,
  ArrowLeft,
  BarChart3,
  BookOpen,
  Building2,
  Compass,
  Database,
  Lock,
  SlidersHorizontal,
} from "lucide-react";
import { Link, useInRouterContext } from "react-router-dom";
import { Badge } from "../../../components/ui/Badge";
import { PublicLayout } from "../../../layouts/PublicLayout";
import { useResearchStore, type ResearchResourceKey } from "../hooks/useResearchStore";
import { formatLatestSourceTimestamp } from "../utils/researchFormatters";
import { ScatterChart } from "lucide-react";
import { PcaClusteringSection } from "../components/sections/PcaClusteringSection";
import { DatasetMethodologySection } from "../components/sections/DatasetMethodologySection";
import { DomainIntelligenceSection } from "../components/sections/DomainIntelligenceSection";
import { FeatureAnalysisSection } from "../components/sections/FeatureAnalysisSection";
import { FindingsLimitationsSection } from "../components/sections/FindingsLimitationsSection";
import { ModelEvaluationSection } from "../components/sections/ModelEvaluationSection";
import {
  OverviewSection,
  type ResearchSectionId,
} from "../components/sections/OverviewSection";
import styles from "../components/common/research.module.css";

interface SectionNavItem {
  id: ResearchSectionId;
  label: string;
  shortLabel: string;
  resources: ResearchResourceKey[];
  icon: typeof Compass;
}

const SECTION_NAV: readonly SectionNavItem[] = [
  {
    id: "overview",
    label: "Overview",
    shortLabel: "Overview",
    resources: ["overview", "currentModel"],
    icon: Compass,
  },
  {
    id: "datasets",
    label: "Dataset & Methodology",
    shortLabel: "Datasets",
    resources: ["dataset"],
    icon: Database,
  },
  {
    id: "models",
    label: "Model Evaluation",
    shortLabel: "Models",
    resources: ["models", "metrics", "currentModel"],
    icon: BarChart3,
  },
  {
    id: "features",
    label: "Feature Analysis",
    shortLabel: "Features",
    resources: ["explainability"],
    icon: SlidersHorizontal,
  },
  {
    id: "domain-intelligence",
    label: "Domain Intelligence",
    shortLabel: "Domains",
    resources: ["overview", "brands"],
    icon: Building2,
  },
  {
    id: "pca-clustering",
    label: "PCA & Clustering",
    shortLabel: "PCA & Clustering",
    resources: ["pca", "clustering"],
    icon: ScatterChart,
  },
  {
    id: "findings",
    label: "Findings & Limitations",
    shortLabel: "Findings",
    resources: ["overview", "models", "explainability"],
    icon: BookOpen,
  },
];

export default function ResearchDashboardPage() {
  const inRouter = useInRouterContext();
  const [activeSection, setActiveSection] = useState<ResearchSectionId>(() =>
    SECTION_NAV.find(item => item.id === window.location.hash.slice(1))?.id ?? "overview");
  const panel = useRef<HTMLDivElement>(null);
  const navigate = (id: ResearchSectionId) => {
    if (id !== activeSection) {
      window.history.pushState(window.history.state, "", "#" + id);
      setActiveSection(id);
    }
    panel.current?.scrollIntoView?.({ block: "start" });
  };

  useEffect(() => {
    const restore = () => {
      setActiveSection(SECTION_NAV.find(item => item.id === window.location.hash.slice(1))?.id ?? "overview");
    };
    window.addEventListener("hashchange", restore);
    return () => window.removeEventListener("hashchange", restore);
  }, []);

  const moveTab = (event: KeyboardEvent<HTMLDivElement>) => {
    const tabs = Array.from(event.currentTarget.querySelectorAll<HTMLButtonElement>('[role="tab"]'));
    const index = tabs.indexOf(event.target as HTMLButtonElement);
    const vertical = event.currentTarget.getAttribute("aria-orientation") === "vertical";
    if (index < 0) return;
    let next = index;
    if (event.key === "Home") next = 0;
    else if (event.key === "End") next = tabs.length - 1;
    else if (event.key === (vertical ? "ArrowDown" : "ArrowRight")) next = (index + 1) % tabs.length;
    else if (event.key === (vertical ? "ArrowUp" : "ArrowLeft")) next = (index + tabs.length - 1) % tabs.length;
    else return;
    event.preventDefault();
    tabs[next].focus({ preventScroll: true });
    navigate(SECTION_NAV[next].id);
  };
  const { state, ensureLoaded, retry, loadExplainabilityPage } = useResearchStore();

  useEffect(() => {
    const activeMeta = SECTION_NAV.find((item) => item.id === activeSection);
    if (activeMeta) {
      ensureLoaded(activeMeta.resources);
    }
  }, [activeSection, ensureLoaded]);

  const latestArtifactTimestamp = formatLatestSourceTimestamp(state.overview.data?.sources);

  return (
    <PublicLayout skipLabel="Skip to research content">
      {/* Page Header */}
      <section className={styles.researchHeader} aria-labelledby="research-page-heading">
        <div className="wk-container">
          <div className={styles.headerRow}>
            <div className={styles.headerCopy}>
              <div className={styles.headerMeta}>
                <Badge tone="info">
                  <Lock size={11} aria-hidden="true" />
                  Read-only research view
                </Badge>
                {latestArtifactTimestamp && (
                  <Badge tone="neutral">
                    <Activity size={11} aria-hidden="true" />
                    Updated {latestArtifactTimestamp}
                  </Badge>
                )}
              </div>
              <h1 id="research-page-heading" className={styles.pageTitle}>
                WebKnit Research
              </h1>
              <p className={styles.pageSubtitle}>
                Compare six phishing classifiers, explore the data behind them and see where WebKnit can make mistakes.
              </p>
            </div>

            <div className={styles.headerActions}>
              {inRouter ? (
                <Link
                  to="/"
                  className={styles.mobilePillBtn}
                  style={{ padding: "10px 16px", fontSize: "var(--text-sm)" }}
                >
                  <ArrowLeft size={15} aria-hidden="true" />
                  Back to URL Scanner
                </Link>
              ) : (
                <a
                  href="/"
                  className={styles.mobilePillBtn}
                  style={{ padding: "10px 16px", fontSize: "var(--text-sm)" }}
                >
                  <ArrowLeft size={15} aria-hidden="true" />
                  Back to URL Scanner
                </a>
              )}
            </div>
          </div>
        </div>
      </section>

      {/* Main Dashboard Shell */}
      <div className={`wk-container ${styles.pageWrap}`}>
        {/* Mobile Scrollable Tab Navigation */}
        <nav className={styles.mobileNavStrip} aria-label="Research dashboard sections (mobile)">
          <div className={styles.mobileNavTabs} role="tablist" onKeyDown={moveTab} aria-label="Research sections">
            {SECTION_NAV.map((item) => {
              const Icon = item.icon;
              const isActive = activeSection === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  role="tab"
                  aria-selected={isActive} aria-controls="research-panel" tabIndex={isActive ? 0 : -1}
                  className={`${styles.mobilePillBtn} ${
                    isActive ? styles.mobilePillBtnActive : ""
                  }`}
                  onClick={() => navigate(item.id)}
                  data-testid={`mobile-research-tab-${item.id}`}
                >
                  <Icon size={14} aria-hidden="true" />
                  {item.shortLabel}
                </button>
              );
            })}
          </div>
        </nav>

        <div className={styles.dashboardGrid}>
          {/* Desktop Sticky Sidebar */}
          <aside className={styles.sidebar} aria-label="Research dashboard sections">
            <p className={styles.sidebarLabel}>Research sections</p>
            <div className={styles.sidebarList} role="tablist" onKeyDown={moveTab} aria-label="Research sections" aria-orientation="vertical">
              {SECTION_NAV.map((item) => {
                const Icon = item.icon;
                const isActive = activeSection === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    role="tab"
                    aria-selected={isActive} aria-controls="research-panel" tabIndex={isActive ? 0 : -1}
                    className={`${styles.sectionTabBtn} ${
                      isActive ? styles.sectionTabBtnActive : ""
                    }`}
                    onClick={() => navigate(item.id)}
                    data-testid={`research-tab-${item.id}`}
                  >
                    <Icon size={16} aria-hidden="true" />
                    <span>{item.label}</span>
                  </button>
                );
              })}
            </div>
          </aside>

          {/* Active Section Panel */}
          <div className={styles.contentStack} ref={panel} id="research-panel" role="tabpanel" aria-label={SECTION_NAV.find(item => item.id === activeSection)?.label} tabIndex={0}>
            {activeSection === "overview" && (
              <OverviewSection
                overview={state.overview}
                currentModel={state.currentModel}
                models={state.models}
                onRetryOverview={() => retry("overview")}
                onSelectSection={(id) => { navigate(id); panel.current?.focus({preventScroll: true}); }}
              />
            )}

            {activeSection === "datasets" && (
              <DatasetMethodologySection
                dataset={state.dataset}
                onRetry={() => retry("dataset")}
              />
            )}

            {activeSection === "models" && (
              <ModelEvaluationSection
                models={state.models}
                metrics={state.metrics}
                currentModel={state.currentModel}
                onRetryModels={() => retry("models")}
                onRetryMetrics={() => retry("metrics")}
              />
            )}

            {activeSection === "features" && (
              <FeatureAnalysisSection
                explainability={state.explainability}
                onRetry={() => retry("explainability")}
              />
            )}

            {activeSection === "domain-intelligence" && (
              <DomainIntelligenceSection
                overview={state.overview}
                brands={state.brands}
                onRetryOverview={() => retry("overview")}
                onRetryBrands={() => retry("brands")}
              />
            )}

            {activeSection === "pca-clustering" && (
              <PcaClusteringSection
                pca={state.pca} clustering={state.clustering}
                onRetryPca={() => void retry("pca")}
                onRetryClustering={() => void retry("clustering")}
              />
            )}
            {activeSection === "findings" && (
              <FindingsLimitationsSection
                overview={state.overview}
                models={state.models}
                explainability={state.explainability}
                onRetryExplainability={() => retry("explainability")}
                onQueryErrorSamples={(params) => void loadExplainabilityPage(params)}
              />
            )}
          </div>
        </div>
      </div>
    </PublicLayout>
  );
}
