import { Code2 } from "lucide-react";
import { Accordion } from "../../../components/ui/Accordion";
import type { URLScanResponse } from "../schemas/scanTypes";
import { formatLatencyMs, formatTimestamp } from "../utils/scanFormatter";
import styles from "./result.module.css";

export interface ScanTechnicalDetailsProps {
  result: URLScanResponse;
}

/**
 * Expandable technical metadata panel. Exposes real backend versions, reason codes,
 * timings, and model score semantics without ever creating a second explanation mode
 * or mislabelling uncalibrated Random Forest scores as real-world probabilities.
 */
export function ScanTechnicalDetails({ result }: ScanTechnicalDetailsProps) {
  const ml = result.model_evidence;
  const meta = result.metadata;
  const allReasonCodes = Array.from(
    new Set([
      ...result.supporting_evidence.map((e) => e.reason_code),
      ...result.reassuring_evidence.map((e) => e.reason_code),
      ...result.contextual_evidence.map((e) => e.reason_code),
    ]),
  );

  return (
    <Accordion
      title="Technical details"
      subtitle="Model provenance, policy rule, reason codes, and timing breakdown"
      icon={<Code2 size={17} aria-hidden="true" color="#4B5C77" />}
      triggerTestId="technical-details-toggle"
    >
      <div className={styles.techGrid} data-testid="technical-details-content">
        <div className={styles.techCell}>
          <p className={styles.techCellLabel}>ML Classifier</p>
          <p className={styles.techCellValue}>
            {ml.model_name} ({ml.model_version || "unavailable"})
          </p>
          <p className={styles.techCellCaption}>
            Status: {ml.status} &middot; Features: {ml.feature_schema_version || "—"} (
            {ml.feature_count ?? "—"})
          </p>
        </div>

        <div className={styles.techCell}>
          <p className={styles.techCellLabel}>Raw Model Score</p>
          <p className={styles.techCellValue}>
            {ml.raw_score !== null && ml.raw_score !== undefined
              ? `${ml.raw_score.toFixed(4)} (threshold ${ml.operating_threshold ?? "—"})`
              : "Unavailable"}
          </p>
          <p className={styles.techCellCaption}>
            Benchmark-relative model score — not a calibrated probability.
          </p>
        </div>

        <div className={styles.techCell}>
          <p className={styles.techCellLabel}>Decision Policy &amp; Rule</p>
          <p className={styles.techCellValue}>{result.final_assessment.policy_version}</p>
          <p className={styles.techCellCaption}>
            Rule: {result.final_assessment.applied_rule_id}
          </p>
        </div>

        <div className={styles.techCell}>
          <p className={styles.techCellLabel}>Registries &amp; Generator</p>
          <p className={styles.techCellValue}>
            Brands v{meta.registry_version || "—"} / Hosting v
            {meta.shared_hosting_registry_version || "—"}
          </p>
          <p className={styles.techCellCaption}>
            Explanation: {meta.explanation_generator_version}
          </p>
        </div>

        <div className={styles.techCell}>
          <p className={styles.techCellLabel}>Scan Timing</p>
          <p className={styles.techCellValue}>{formatLatencyMs(result.timings.total_ms)}</p>
          <p className={styles.techCellCaption}>
            ML: {formatLatencyMs(result.timings.ml_inference_ms)} &middot; Domain:{" "}
            {formatLatencyMs(result.timings.domain_intelligence_ms)} &middot; Synthesis:{" "}
            {formatLatencyMs(result.timings.synthesis_total_ms)}
          </p>
        </div>

        <div className={styles.techCell}>
          <p className={styles.techCellLabel}>Scan Identifier</p>
          <p className={styles.techCellValue}>{result.scan_id}</p>
          <p className={styles.techCellCaption}>Checked: {formatTimestamp(result.checked_at_utc)}</p>
        </div>
      </div>

      {allReasonCodes.length > 0 && (
        <div style={{ marginTop: "16px" }}>
          <p className={styles.techCellLabel}>Observed technical reason codes</p>
          <div className={styles.codeChipList}>
            {allReasonCodes.map((code) => (
              <span key={code} className={styles.codeChip}>
                {code}
              </span>
            ))}
          </div>
        </div>
      )}

      {meta.external_providers_contacted.length > 0 && (
        <p className={styles.techCellCaption} style={{ marginTop: "12px" }}>
          External providers contacted: {meta.external_providers_contacted.join(", ")}
        </p>
      )}
    </Accordion>
  );
}
