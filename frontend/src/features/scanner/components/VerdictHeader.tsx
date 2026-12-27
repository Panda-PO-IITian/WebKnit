import {
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  Clock,
  Copy,
  HelpCircle,
  RefreshCw,
  Scale,
  ShieldAlert,
} from "lucide-react";
import { Badge } from "../../../components/ui/Badge";
import { Button } from "../../../components/ui/Button";
import { Card } from "../../../components/ui/Card";
import type { FinalVerdictCode, URLScanResponse } from "../schemas/scanTypes";
import {
  extractPrimaryHostname,
  formatTimestamp,
  VERDICT_META,
} from "../utils/scanFormatter";
import styles from "./result.module.css";

function VerdictIcon({ verdict }: { verdict: FinalVerdictCode }) {
  switch (verdict) {
    case "likely_malicious":
      return <ShieldAlert size={24} aria-hidden="true" />;
    case "suspicious":
      return <AlertTriangle size={24} aria-hidden="true" />;
    case "mixed_signals":
      return <Scale size={24} aria-hidden="true" />;
    case "no_strong_indicators":
      return <CheckCircle2 size={24} aria-hidden="true" />;
    case "insufficient_information":
      return <HelpCircle size={24} aria-hidden="true" />;
    case "invalid_input":
      return <AlertCircle size={24} aria-hidden="true" />;
  }
}

export interface VerdictHeaderProps {
  result: URLScanResponse;
  onCopySummary: () => void;
  onRescan: () => void;
  isScanning: boolean;
  historySnapshotInfo?: {
    isSanitized: boolean;
    redactedParameters: string[];
  } | null;
}

export function VerdictHeader({
  result,
  onCopySummary,
  onRescan,
  isScanning,
  historySnapshotInfo,
}: VerdictHeaderProps) {
  const verdict = result.final_assessment.verdict;
  const meta = VERDICT_META[verdict];
  const hostname = extractPrimaryHostname(result);

  const toneCap = meta.tone.charAt(0).toUpperCase() + meta.tone.slice(1);
  const cardToneClass = styles[`verdictTone${toneCap}`];
  const bannerToneClass = styles[`verdictBanner${toneCap}`];
  const iconToneClass = styles[`verdictIcon${toneCap}`];

  const isSanitizedSnapshot = Boolean(historySnapshotInfo?.isSanitized);

  return (
    <Card
      padding="none"
      className={`${styles.verdictCard} ${cardToneClass}`}
      aria-label={meta.ariaLabel}
      data-testid="verdict-header"
    >
      <div className={`${styles.verdictBanner} ${bannerToneClass}`}>
        <div className={styles.verdictLead}>
          <div className={`${styles.verdictIconBox} ${iconToneClass}`}>
            <VerdictIcon verdict={verdict} />
          </div>

          <div>
            <div className={styles.verdictBadges}>
              <Badge tone={meta.tone} data-testid="verdict-badge">
                {meta.shortBadge}
              </Badge>
              <Badge tone="neutral">
                {result.metadata.offline_analysis ? "Standard Scan" : "Advanced Scan"}
              </Badge>
              {result.status === "partial_success" && (
                <Badge tone="warning">Partial result</Badge>
              )}
              {result.final_assessment.has_conflicting_signals && (
                <Badge tone="warning">Conflicting signals</Badge>
              )}
            </div>

            <h2 className={styles.verdictHeading}>{result.final_assessment.verdict_label}</h2>

            <div className={styles.verdictMetaRow}>
              <span className={styles.verdictHost}>{hostname}</span>
              <span style={{ display: "inline-flex", alignItems: "center", gap: "5px" }}>
                <Clock size={14} aria-hidden="true" />
                {formatTimestamp(result.checked_at_utc)}
              </span>
            </div>
          </div>
        </div>

        <div className={styles.verdictActions}>
          <Button variant="secondary" size="sm" onClick={onCopySummary}>
            <Copy size={14} aria-hidden="true" />
            Copy result
          </Button>
          <Button
            variant="primary"
            size="sm"
            onClick={onRescan}
            disabled={isScanning || isSanitizedSnapshot}
            title={
              isSanitizedSnapshot
                ? "Paste the original web address again to run a fresh scan."
                : "Run a new Standard Scan for this address"
            }
          >
            <RefreshCw size={14} aria-hidden="true" />
            Rescan
          </Button>
        </div>
      </div>

      {historySnapshotInfo && (
        <div className={styles.snapshotBanner} role="note">
          <span>
            {historySnapshotInfo.isSanitized
              ? `Viewing saved history snapshot (sensitive parameters redacted: ${historySnapshotInfo.redactedParameters.join(", ")}). Paste the original URL to run a genuinely fresh scan.`
              : "Viewing a saved browser-local scan snapshot. Click Rescan to request a fresh analysis."}
          </span>
        </div>
      )}
    </Card>
  );
}
