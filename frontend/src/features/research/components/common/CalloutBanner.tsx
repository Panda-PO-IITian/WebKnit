import type { ReactNode } from "react";
import { AlertCircle, AlertTriangle, Info } from "lucide-react";
import styles from "./research.module.css";

export type CalloutTone = "info" | "warning" | "danger" | "neutral";

export interface CalloutBannerProps {
  tone?: CalloutTone;
  title?: string;
  children: ReactNode;
  testId?: string;
}

export function CalloutBanner({
  tone = "info",
  title,
  children,
  testId,
}: CalloutBannerProps) {
  const toneClass =
    tone === "warning"
      ? styles.calloutWarning
      : tone === "danger"
        ? styles.calloutDanger
        : tone === "neutral"
          ? styles.calloutNeutral
          : styles.calloutInfo;

  const Icon = tone === "danger" ? AlertCircle : tone === "warning" ? AlertTriangle : Info;
  const iconColor =
    tone === "danger"
      ? "var(--color-danger)"
      : tone === "warning"
        ? "var(--color-warning)"
        : tone === "neutral"
          ? "var(--color-navy-muted)"
          : "var(--color-info)";

  return (
    <div
      className={`${styles.callout} ${toneClass}`}
      role={tone === "danger" ? "alert" : "note"}
      data-testid={testId}
    >
      <Icon size={18} aria-hidden="true" className={styles.calloutIcon} color={iconColor} />
      <div style={{ minWidth: 0 }}>
        {title && <p className={styles.calloutTitle}>{title}</p>}
        <div>{children}</div>
      </div>
    </div>
  );
}
