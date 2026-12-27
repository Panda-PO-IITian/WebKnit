import { ListChecks } from "lucide-react";
import { Badge } from "../../../components/ui/Badge";
import { Card } from "../../../components/ui/Card";
import type { PublicEvidenceSummaryItem } from "../schemas/scanTypes";
import {
  formatEvidenceSourceLabel,
  formatEvidenceStatus,
  formatReasonCodeTitle,
} from "../utils/scanFormatter";
import styles from "./result.module.css";

export interface EvidenceSectionProps {
  supportingEvidence: PublicEvidenceSummaryItem[];
  reassuringEvidence: PublicEvidenceSummaryItem[];
  contextualEvidence: PublicEvidenceSummaryItem[];
}

function EvidenceRow({ item }: { item: PublicEvidenceSummaryItem }) {
  const statusDisplay = formatEvidenceStatus(item.status, item.direction);
  const borderClass =
    item.direction === "concerning"
      ? styles.evidenceConcerning
      : item.direction === "reassuring"
        ? styles.evidenceReassuring
        : styles.evidenceNeutral;

  return (
    <li className={`${styles.evidenceItem} ${borderClass}`}>
      <div className={styles.evidenceTop}>
        <span className={styles.evidenceTitle}>{formatReasonCodeTitle(item.reason_code)}</span>
        <div className={styles.evidenceBadges}>
          <Badge tone="neutral">{formatEvidenceSourceLabel(item.source)}</Badge>
          <Badge tone={statusDisplay.tone}>{statusDisplay.label}</Badge>
        </div>
      </div>

      <p className={styles.evidenceSummary}>{item.summary}</p>

      {item.limitations.length > 0 && (
        <div className={styles.evidenceLimitations}>
          {item.limitations.map((lim, idx) => (
            <span key={idx}>
              {/URL-Phish V2/i.test(lim)
                ? "Unfamiliar domain formats can cause false alarms, especially on sites without a subdomain."
                : lim}
            </span>
          ))}
        </div>
      )}
    </li>
  );
}

export function EvidenceSection({
  supportingEvidence,
  reassuringEvidence,
  contextualEvidence,
}: EvidenceSectionProps) {
  const totalCount =
    supportingEvidence.length + reassuringEvidence.length + contextualEvidence.length;

  return (
    <Card padding="md" data-testid="evidence-section">
      <div className={styles.cardHeader}>
        <div className={styles.cardTitleGroup}>
          <ListChecks size={20} aria-hidden="true" color="#356DF3" />
          <h3 className={styles.cardTitle}>Key evidence observed</h3>
        </div>
        <Badge tone="neutral">{totalCount} findings</Badge>
      </div>

      <div className={styles.evidenceGroupList}>
        {supportingEvidence.length > 0 && (
          <div>
            <p className={styles.evidenceGroupHeading}>
              Concerning signals ({supportingEvidence.length})
            </p>
            <ul className={styles.evidenceItems}>
              {supportingEvidence.map((item) => (
                <EvidenceRow key={item.evidence_id} item={item} />
              ))}
            </ul>
          </div>
        )}

        {reassuringEvidence.length > 0 && (
          <div>
            <p className={styles.evidenceGroupHeading}>
              Reassuring signals ({reassuringEvidence.length})
            </p>
            <ul className={styles.evidenceItems}>
              {reassuringEvidence.map((item) => (
                <EvidenceRow key={item.evidence_id} item={item} />
              ))}
            </ul>
          </div>
        )}

        {contextualEvidence.length > 0 && (
          <div>
            <p className={styles.evidenceGroupHeading}>
              Neutral context &amp; check limitations ({contextualEvidence.length})
            </p>
            <ul className={styles.evidenceItems}>
              {contextualEvidence.map((item) => (
                <EvidenceRow key={item.evidence_id} item={item} />
              ))}
            </ul>
          </div>
        )}
      </div>
    </Card>
  );
}
