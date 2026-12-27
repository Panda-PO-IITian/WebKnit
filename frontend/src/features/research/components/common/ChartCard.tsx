import { useState, type ReactNode } from "react";
import { Table } from "lucide-react";
import { Button } from "../../../../components/ui/Button";
import { Card } from "../../../../components/ui/Card";
import { EmptyState } from "../../../../components/ui/EmptyState";
import styles from "./research.module.css";

export interface ChartCardProps {
  title: string;
  subtitle?: string;
  caption?: string;
  ariaLabel: string;
  hasData: boolean;
  emptyMessage?: string;
  headerRight?: ReactNode;
  tableFallback?: ReactNode;
  children: ReactNode;
  testId?: string;
}

/**
 * Reusable accessible chart wrapper.
 * Handles empty states cleanly without crashing and supports an optional inline
 * data table toggle so every visualisation has an accessible text/table equivalent.
 */
export function ChartCard({
  title,
  subtitle,
  caption,
  ariaLabel,
  hasData,
  emptyMessage = "No chart data was returned by the backend for this view.",
  headerRight,
  tableFallback,
  children,
  testId,
}: ChartCardProps) {
  const [showTable, setShowTable] = useState(false);

  return (
    <Card padding="md" data-testid={testId}>
      <div className={styles.cardHeader}>
        <div style={{ minWidth: 0 }}>
          <h3 className={styles.cardTitle}>{title}</h3>
          {subtitle && <p className={styles.cardSub}>{subtitle}</p>}
        </div>

        <div style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
          {headerRight}
          {tableFallback && hasData && (
            <Button
              variant="ghost"
              size="sm"
              onClick={() => setShowTable((v) => !v)}
              aria-expanded={showTable}
            >
              <Table size={14} aria-hidden="true" />
              {showTable ? "Hide table" : "View data table"}
            </Button>
          )}
        </div>
      </div>

      {!hasData ? (
        <EmptyState title="Data unavailable" description={emptyMessage} />
      ) : (
        <>
          <div className={styles.chartBox} role="img" aria-label={ariaLabel}>
            {children}
          </div>
          {showTable && tableFallback && (
            <div style={{ marginTop: "var(--space-4)" }}>{tableFallback}</div>
          )}
          {caption && <p className={styles.chartCaption}>{caption}</p>}
        </>
      )}
    </Card>
  );
}
