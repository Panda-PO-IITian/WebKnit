import { MessageSquareText } from "lucide-react";
import { Badge } from "../../../components/ui/Badge";
import { Card } from "../../../components/ui/Card";
import type { ExplanationOutput } from "../schemas/scanTypes";
import styles from "./result.module.css";

export interface ExplanationCardProps {
  explanation: ExplanationOutput;
}

/**
 * Displays the single authoritative natural-English explanation returned by WebKnit's
 * Block 7/8 backend verbatim — NEVER rewritten, split into basic/technical modes,
 * or supplemented with unsupported claims.
 */
export function ExplanationCard({ explanation }: ExplanationCardProps) {
  return (
    <Card padding="md" className={styles.explanationCard} data-testid="explanation-card">
      <div className={styles.cardHeader}>
        <div className={styles.cardTitleGroup}>
          <MessageSquareText size={20} aria-hidden="true" color="#356DF3" />
          <h3 className={styles.cardTitle}>Why this result?</h3>
        </div>
        <Badge tone="info">Scan evidence</Badge>
      </div>

      <p className={styles.explanationText} data-testid="explanation-text">
        {explanation.text}
      </p>

    </Card>
  );
}
