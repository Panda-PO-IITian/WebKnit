import { ShieldAlert, ShieldCheck, ShieldQuestion } from "lucide-react";
import type { FinalVerdictCode, RecommendedAction } from "../schemas/scanTypes";
import { VERDICT_META } from "../utils/scanFormatter";
import styles from "./result.module.css";

export interface RecommendationCardProps {
  recommendation: RecommendedAction;
  verdict: FinalVerdictCode;
}

/**
 * Displays backend recommended action verbatim in a restrained callout.
 * Strictly NEVER renders clickable buttons or links that navigate to submitted URLs.
 */
export function RecommendationCard({ recommendation, verdict }: RecommendationCardProps) {
  const tone = VERDICT_META[verdict].tone;
  const toneClass =
    tone === "danger"
      ? styles.recommendationDanger
      : tone === "suspicious"
        ? styles.recommendationSuspicious
        : tone === "warning"
          ? styles.recommendationWarning
          : tone === "success"
            ? styles.recommendationSuccess
            : "";

  const iconColor =
    tone === "danger"
      ? "#C62828"
      : tone === "suspicious"
        ? "#B54708"
        : tone === "warning"
          ? "#A15207"
          : tone === "success"
            ? "#356DF3"
            : "#475569";

  return (
    <aside
      className={`${styles.recommendationBox} ${toneClass}`}
      aria-label="Recommended next step"
      data-testid="recommendation-card"
    >
      <span style={{ color: iconColor, flexShrink: 0, marginTop: "2px" }}>
        {tone === "danger" || tone === "suspicious" ? (
          <ShieldAlert size={22} aria-hidden="true" />
        ) : tone === "success" ? (
          <ShieldCheck size={22} aria-hidden="true" />
        ) : (
          <ShieldQuestion size={22} aria-hidden="true" />
        )}
      </span>
      <div>
        <p className={styles.recommendationLabel}>Recommended next step</p>
        <p className={styles.recommendationText} data-testid="recommendation-text">
          {recommendation.text}
        </p>
      </div>
    </aside>
  );
}
