import { Loader2, XCircle } from "lucide-react";
import { Button } from "../../../components/ui/Button";
import { Skeleton } from "../../../components/ui/Skeleton";
import styles from "./scanner.module.css";

export interface ScanLoadingProps {
  mode: "single" | "batch";
  liveChecksSelected: boolean;
  onCancel: () => void;
}

/**
 * Honest indeterminate scanning state — NEVER displays fabricated percentages or
 * claims individual checks have completed before the real backend response arrives.
 */
export function ScanLoading({ mode, liveChecksSelected, onCancel }: ScanLoadingProps) {
  return (
    <div
      className={styles.loadingCard}
      role="status"
      aria-live="polite"
      data-testid="scan-loading-indicator"
    >
      <div className={styles.loadingHeader}>
        <div className={styles.loadingTitleGroup}>
          <Loader2 size={22} aria-hidden="true" className={styles.spinner} />
          <div>
            <p className={styles.loadingTitle}>
              {mode === "batch"
                ? "WebKnit is analysing your batch of addresses..."
                : "WebKnit is analysing this address..."}
            </p>
            <p className={styles.loadingSub}>
              {liveChecksSelected
                ? "Advanced Scan is checking DNS and domain registration. This can take a few seconds."
                : "Evaluating URL structure and domain identity offline."}
            </p>
          </div>
        </div>

        <Button variant="secondary" size="sm" onClick={onCancel}>
          <XCircle size={15} aria-hidden="true" />
          Cancel
        </Button>
      </div>

      <div className={styles.progressTrack} aria-hidden="true">
        <div className={styles.progressBar} />
      </div>

      <div className={styles.loadingSkeletonStack}>
        <Skeleton height="22px" width="44%" />
        <Skeleton height="16px" width="92%" />
        <Skeleton height="16px" width="78%" />
      </div>
    </div>
  );
}
