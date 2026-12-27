import { Fragment, type ReactNode } from "react";
import { Badge, type BadgeTone } from "../../../../components/ui/Badge";
import { Card } from "../../../../components/ui/Card";
import styles from "./research.module.css";

export interface MetricCardProps {
  label: string;
  value: string;
  caption?: string;
  badgeText?: string;
  badgeTone?: BadgeTone;
  icon?: ReactNode;
}

function renderReadableIdentifier(value: string): ReactNode {
  const parts = value.split("_");
  if (parts.length <= 1) return value;
  return parts.map((part, idx) => (
    <Fragment key={`${part}-${idx}`}>
      {part}
      {idx < parts.length - 1 ? (
        <>
          _<wbr />
        </>
      ) : null}
    </Fragment>
  ));
}

export function MetricCard({
  label,
  value,
  caption,
  badgeText,
  badgeTone = "neutral",
  icon,
}: MetricCardProps) {
  const isCodeIdentifier = value.includes("_") && value.length >= 12;
  return (
    <Card padding="md" className={styles.kpiCard}>
      <div className={styles.kpiTop}>
        <span className={styles.kpiLabel}>{label}</span>
        {badgeText ? <Badge tone={badgeTone}>{badgeText}</Badge> : icon}
      </div>
      <div className={isCodeIdentifier ? styles.kpiValueCode : styles.kpiValue}>
        {isCodeIdentifier ? renderReadableIdentifier(value) : value}
      </div>
      {caption && <p className={styles.kpiCaption}>{caption}</p>}
    </Card>
  );
}
