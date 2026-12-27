import type { URLScanResponse } from "../schemas/scanTypes";
import { DomainInformation } from "./DomainInformation";
import { EvidenceSection } from "./EvidenceSection";
import { ExplanationCard } from "./ExplanationCard";
import { RecommendationCard } from "./RecommendationCard";
import { ScanTechnicalDetails } from "./ScanTechnicalDetails";
import { SecurityChecks } from "./SecurityChecks";
import { VerdictHeader } from "./VerdictHeader";
import styles from "./result.module.css";

export interface ScanResultProps {
  result: URLScanResponse;
  onCopySummary: () => void;
  onRescan: () => void;
  isScanning: boolean;
  historySnapshotInfo?: {
    isSanitized: boolean;
    redactedParameters: string[];
  } | null;
}

export function ScanResult({
  result,
  onCopySummary,
  onRescan,
  isScanning,
  historySnapshotInfo,
}: ScanResultProps) {
  return (
    <section
      className={styles.resultContainer}
      aria-label="URL scan result"
      data-testid="scan-result-region"
    >
      <VerdictHeader
        result={result}
        onCopySummary={onCopySummary}
        onRescan={onRescan}
        isScanning={isScanning}
        historySnapshotInfo={historySnapshotInfo}
      />

      <RecommendationCard
        recommendation={result.recommended_action}
        verdict={result.final_assessment.verdict}
      />

      <ExplanationCard
        explanation={result.explanation}
      />

      <EvidenceSection
        supportingEvidence={result.supporting_evidence}
        reassuringEvidence={result.reassuring_evidence}
        contextualEvidence={result.contextual_evidence}
      />

      <div className={styles.twoColGrid}>
        <DomainInformation domainEvidence={result.domain_evidence} />
        <SecurityChecks
          slots={result.future_security_checks}
          liveSecurity={result.live_security}
        />
      </div>

      <ScanTechnicalDetails result={result} />
    </section>
  );
}
