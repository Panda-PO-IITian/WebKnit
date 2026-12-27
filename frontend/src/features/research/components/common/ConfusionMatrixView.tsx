import type { ConfusionMatrixCounts } from "../../schemas/researchTypes";
import { formatInt, formatPctValue } from "../../utils/researchFormatters";
import styles from "./research.module.css";

export interface ConfusionMatrixViewProps {
  matrix: ConfusionMatrixCounts | null | undefined;
  modelLabel: string;
  splitLabel: string;
}

export function ConfusionMatrixView({
  matrix,
  modelLabel,
  splitLabel,
}: ConfusionMatrixViewProps) {
  if (!matrix) {
    return (
      <p style={{ fontSize: "var(--text-sm)", color: "var(--color-text-secondary)" }}>
        Confusion matrix counts are unavailable for {modelLabel} on {splitLabel}.
      </p>
    );
  }

  return (
    <div
      aria-label={`Confusion matrix for ${modelLabel} on ${splitLabel}`}
      data-testid="confusion-matrix-grid"
    >
      <div className={styles.cmGrid}>
        <div className={styles.cmCorner}>Actual \ Pred</div>
        <div className={styles.cmAxisHead}>Predicted Legitimate (0)</div>
        <div className={styles.cmAxisHead}>Predicted Phishing (1)</div>

        <div className={styles.cmRowHead}>Actual Legitimate (0)</div>
        <div className={`${styles.cmCell} ${styles.cmCellGood}`}>
          <span className={styles.cmCellTag}>True Negative (TN)</span>
          <span className={styles.cmCellNum}>{formatInt(matrix.tn)}</span>
          <span className={styles.cmCellPct}>{formatPctValue(matrix.tn_pct)} of split</span>
        </div>
        <div className={`${styles.cmCell} ${styles.cmCellWarn}`}>
          <span className={styles.cmCellTag}>False Positive (FP · False Alarm)</span>
          <span className={styles.cmCellNum}>{formatInt(matrix.fp)}</span>
          <span className={styles.cmCellPct}>{formatPctValue(matrix.fp_pct)} of split</span>
        </div>

        <div className={styles.cmRowHead}>Actual Phishing (1)</div>
        <div className={`${styles.cmCell} ${styles.cmCellDanger}`}>
          <span className={styles.cmCellTag}>False Negative (FN · Missed)</span>
          <span className={styles.cmCellNum}>{formatInt(matrix.fn)}</span>
          <span className={styles.cmCellPct}>{formatPctValue(matrix.fn_pct)} of split</span>
        </div>
        <div className={`${styles.cmCell} ${styles.cmCellGood}`}>
          <span className={styles.cmCellTag}>True Positive (TP · Caught)</span>
          <span className={styles.cmCellNum}>{formatInt(matrix.tp)}</span>
          <span className={styles.cmCellPct}>{formatPctValue(matrix.tp_pct)} of split</span>
        </div>
      </div>
    </div>
  );
}
