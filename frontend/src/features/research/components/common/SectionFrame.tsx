import type { ReactNode } from "react";
import { AlertCircle, RefreshCw } from "lucide-react";
import { Badge } from "../../../../components/ui/Badge";
import { Button } from "../../../../components/ui/Button";
import { Card } from "../../../../components/ui/Card";
import { Skeleton } from "../../../../components/ui/Skeleton";
import type { WebKnitApiError } from "../../../../services/apiErrors";
import type { ResearchArtifactStatus, ResearchSourceMeta } from "../../schemas/researchTypes";
import { CalloutBanner } from "./CalloutBanner";
import styles from "./research.module.css";

export interface SectionFrameProps {
  id: string;
  title: string;
  description: string;
  isLoading: boolean;
  error: WebKnitApiError | null;
  onRetry?: () => void;
  artifactStatus?: ResearchArtifactStatus | null;
  sources?: ResearchSourceMeta[];
  children: ReactNode;
}

export function SectionFrame({
  id,
  title,
  description,
  isLoading,
  error,
  onRetry,
  artifactStatus,
  sources,
  children,
}: SectionFrameProps) {
  const unavailableSources = (sources ?? []).filter((s) => s.status !== "available");

  return (
    <section
      id={id}
      className={styles.contentStack}
      aria-labelledby={`${id}-heading`}
      data-testid={`research-section-${id}`}
    >
      <div className={styles.sectionIntro}>
        <div>
          <h2 id={`${id}-heading`} className={styles.sectionTitle}>
            {title}
          </h2>
          <p className={styles.sectionDesc}>{description}</p>
        </div>

        {sources && sources.length > 0 && (
          <div className={styles.sourceRow} aria-label="Data availability">
            {artifactStatus === "partial" && <Badge tone="warning">Partial data</Badge>}
            <Badge tone="neutral">
              {sources.filter((s) => s.status === "available").length}/{sources.length} sources
            </Badge>
          </div>
        )}
      </div>

      {artifactStatus === "partial" && unavailableSources.length > 0 && (
        <CalloutBanner tone="warning" title="Some optional research artifacts are unavailable">
          Unavailable source artifacts:{" "}
          <span className={styles.monoWrap}>
            {unavailableSources.map((s) => s.artifact_id).join(", ")}
          </span>
          . Only available precomputed results are displayed below.
        </CalloutBanner>
      )}

      {error && (
        <div className={styles.errorBox} role="alert" data-testid={`section-error-${id}`}>
          <div style={{ display: "flex", gap: "12px", alignItems: "flex-start", flex: 1 }}>
            <AlertCircle
              size={20}
              aria-hidden="true"
              color="var(--color-danger)"
              style={{ flexShrink: 0, marginTop: "2px" }}
            />
            <div>
              <p style={{ fontWeight: 700, color: "var(--color-danger)", marginBottom: "4px" }}>
                Unable to load {title.toLowerCase()} data
              </p>
              <p style={{ fontSize: "var(--text-sm)", color: "var(--color-navy)" }}>
                {error.message}
              </p>
              <p style={{ fontSize: "var(--text-xs)", color: "var(--color-text-secondary)", marginTop: "4px" }}>
                Other dashboard sections remain available. No fallback or synthetic values are displayed.
              </p>
            </div>
          </div>
          {onRetry && (
            <Button variant="secondary" size="sm" onClick={onRetry}>
              <RefreshCw size={14} aria-hidden="true" />
              Retry
            </Button>
          )}
        </div>
      )}

      {isLoading && !error && (
        <Card padding="lg" aria-busy="true" data-testid={`section-loading-${id}`}>
          <div style={{ display: "flex", flexDirection: "column", gap: "12px" }}>
            <Skeleton height="22px" width="36%" />
            <Skeleton height="16px" width="84%" />
            <Skeleton height="180px" width="100%" />
          </div>
        </Card>
      )}

      {!isLoading && !error && children}
    </section>
  );
}
