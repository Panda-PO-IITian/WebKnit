import { ExternalLink, Layers } from "lucide-react";
import { Badge } from "../../../components/ui/Badge";
import { Button } from "../../../components/ui/Button";
import { Card } from "../../../components/ui/Card";
import type { BatchURLScanResponse, URLScanResponse } from "../schemas/scanTypes";
import { formatLatencyMs, VERDICT_META } from "../utils/scanFormatter";
import styles from "./result.module.css";

export interface BatchScanResultsProps {
  batch: BatchURLScanResponse;
  selectedScanId: string | null;
  onSelectItem: (result: URLScanResponse) => void;
}

/**
 * Displays every batch item in exact input order with its own independent verdict and
 * explanation. Never merges multiple URLs into one verdict or hides invalid inputs.
 */
export function BatchScanResults({
  batch,
  selectedScanId,
  onSelectItem,
}: BatchScanResultsProps) {
  return (
    <section
      className={styles.resultContainer}
      aria-label="Batch scan results"
      data-testid="batch-results-section"
    >
      <Card padding="md">
        <div className={styles.batchSummaryBar}>
          <div className={styles.cardTitleGroup}>
            <Layers size={20} aria-hidden="true" color="#356DF3" />
            <div>
              <h2 className={styles.cardTitle}>
                Batch scan results ({batch.total_submitted} address
                {batch.total_submitted === 1 ? "" : "es"})
              </h2>
              <p className={styles.kvSubnote}>
                Completed in {formatLatencyMs(batch.aggregate_processing_ms)} &middot;{" "}
                {batch.offline_analysis ? "Offline mode" : "Live checks enabled"} &middot; No server
                history stored
              </p>
            </div>
          </div>

          <div style={{ display: "flex", gap: "8px", flexWrap: "wrap" }}>
            <Badge tone="success">{batch.succeeded_count} completed</Badge>
            {batch.partial_count > 0 && <Badge tone="warning">{batch.partial_count} partial</Badge>}
            {batch.failed_count > 0 && <Badge tone="neutral">{batch.failed_count} invalid / failed</Badge>}
          </div>
        </div>

        <ol className={styles.batchItemList}>
          {batch.items.map((item) => {
            const verdict = item.final_assessment?.verdict ?? "invalid_input";
            const meta = VERDICT_META[verdict];
            const isSelected = Boolean(item.result && item.scan_id === selectedScanId);

            return (
              <li
                key={item.scan_id}
                className={styles.batchItemRow}
                style={
                  isSelected
                    ? {
                        borderColor: "var(--color-primary)",
                        backgroundColor: "var(--color-primary-soft)",
                      }
                    : undefined
                }
                data-testid={`batch-item-${item.index}`}
              >
                <div className={styles.batchItemMain}>
                  <div className={styles.historyTopLine}>
                    <Badge tone="neutral">#{item.index + 1}</Badge>
                    <Badge tone={meta.tone}>{meta.shortBadge}</Badge>
                    {item.error_code && <Badge tone="warning">{item.error_code}</Badge>}
                  </div>
                  <p className={styles.batchItemUrl}>{item.submitted_url || "(empty line)"}</p>
                  {item.explanation?.text ? (
                    <p className={styles.batchItemExpl}>{item.explanation.text}</p>
                  ) : item.error_message ? (
                    <p className={styles.batchItemExpl}>{item.error_message}</p>
                  ) : null}
                </div>

                {item.result && (
                  <Button
                    variant={isSelected ? "primary" : "secondary"}
                    size="sm"
                    onClick={() => onSelectItem(item.result!)}
                  >
                    <ExternalLink size={14} aria-hidden="true" />
                    {isSelected ? "Viewing details" : "Inspect details"}
                  </Button>
                )}
              </li>
            );
          })}
        </ol>
      </Card>
    </section>
  );
}
