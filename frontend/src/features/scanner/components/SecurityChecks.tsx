import { Activity } from "lucide-react";
import { Badge } from "../../../components/ui/Badge";
import { Card } from "../../../components/ui/Card";
import type {
  FutureSecurityCheckSlot,
  LiveSecurityResultBundle,
  ThreatIntelSummaryItem,
} from "../schemas/scanTypes";
import {
  formatEvidenceSourceLabel,
  formatEvidenceStatus,
  formatThreatCategory,
  formatTimestamp,
} from "../utils/scanFormatter";
import styles from "./result.module.css";

export interface SecurityChecksProps {
  slots: FutureSecurityCheckSlot[];
  liveSecurity: LiveSecurityResultBundle | null;
}

function formatProviderItemStatus(item: ThreatIntelSummaryItem): {
  label: string;
  tone: "danger" | "warning" | "neutral" | "info";
} {
  switch (item.status) {
    case "match":
      return {
        label: item.threat_category
          ? `Match (${formatThreatCategory(item.threat_category)})`
          : "Reported match",
        tone: "danger",
      };
    case "stale_match":
    case "unverified_match":
      return { label: "Older / unverified listing", tone: "warning" };
    case "no_match":
      return { label: "No known match", tone: "neutral" };
    case "rate_limited":
      return { label: "Rate limited", tone: "warning" };
    case "missing_credentials":
      return { label: "Credentials not configured", tone: "neutral" };
    case "disabled":
      return { label: "Disabled on server", tone: "neutral" };
    case "auth_failed":
    case "error":
      return { label: "Provider error", tone: "warning" };
    default:
      return { label: "Unavailable", tone: "neutral" };
  }
}

function buildDetailLine(
  slot: FutureSecurityCheckSlot,
  live: LiveSecurityResultBundle | null,
): string {
  if (slot.summary) return slot.summary;
  if (slot.check_status === "not_requested") {
    return "Not selected for this scan (optional live check).";
  }

  if (live) {
    switch (slot.source_name) {
      case "dns":
        return live.dns.error_message || `DNS status: ${live.dns.status}.`;
      case "rdap":
        return live.rdap.error_message || `RDAP status: ${live.rdap.status}.`;
      case "tls":
        return live.tls.error_message || `TLS status: ${live.tls.status}.`;
      case "redirect_analysis":
        return live.redirect_analysis.error_message || `Redirect status: ${live.redirect_analysis.status}.`;
      case "live_page_inspection":
        return (
          live.live_page_inspection.error_message ||
          `HTML inspection status: ${live.live_page_inspection.status}.`
        );
      case "threat_intelligence":
        return live.threat_intelligence.notice || `Threat-intelligence status: ${live.threat_intelligence.status}.`;
      default:
        break;
    }
  }
  return slot.limitations[0] || "Check did not run.";
}

export function SecurityChecks({ slots, liveSecurity }: SecurityChecksProps) {
  const advanced = liveSecurity !== null && liveSecurity.requested_checks.includes("dns") && liveSecurity.requested_checks.includes("rdap");
  const incomplete = advanced && (
    !["resolved", "no_records", "nxdomain"].includes(liveSecurity.dns.status) ||
    !["found", "not_found"].includes(liveSecurity.rdap.status)
  );
  const executedCount = slots.filter((s) => s.checked).length;

  return (
    <Card padding="md" data-testid="security-checks-card">
      <div className={styles.cardHeader}>
        <div className={styles.cardTitleGroup}>
          <Activity size={19} aria-hidden="true" color="#356DF3" />
          <h3 className={styles.cardTitle}>Optional live security checks</h3>
        </div>
        <Badge tone={executedCount > 0 ? "info" : "neutral"}>
          {executedCount > 0 ? `${executedCount} ran` : "Not requested"}
        </Badge>
      </div>

      {advanced && (
        <p role="status" className={styles.checkStatusSummary}>
          <strong>Advanced Scan</strong> · DNS {liveSecurity.dns.status.replaceAll("_", " ")}
          {" · "}Registration {liveSecurity.rdap.status.replaceAll("_", " ")}.
          {incomplete && " Some checks were unavailable. Missing information does not confirm safety."}
        </p>
      )}
      <ul className={styles.checkStatusList}>
        {slots.map((slot) => {
          const st = formatEvidenceStatus(slot.check_status, slot.direction);
          const detailLine = buildDetailLine(slot, liveSecurity);
          const showProviders =
            slot.source_name === "threat_intelligence" &&
            liveSecurity &&
            liveSecurity.threat_intelligence.provider_results.length > 0;

          return (
            <li
              key={slot.source_name}
              className={styles.checkStatusRow}
              data-testid={`check-slot-${slot.source_name}`}
            >
              <div className={styles.checkStatusTop}>
                <span className={styles.checkStatusName}>
                  {formatEvidenceSourceLabel(slot.source_name)}
                </span>
                <Badge tone={st.tone} data-testid={`check-status-${slot.source_name}`}>
                  {st.label}
                </Badge>
              </div>

              <p className={styles.checkStatusSummary}>{detailLine}</p>

              {slot.timestamp_utc && (
                <p
                  className={styles.checkStatusSummary}
                  style={{ marginTop: "3px", color: "var(--color-text-muted)" }}
                >
                  Checked {formatTimestamp(slot.timestamp_utc)}
                </p>
              )}

              {showProviders && liveSecurity && (
                <div className={styles.providerSublist}>
                  {liveSecurity.threat_intelligence.provider_results.map((pr) => {
                    const pStatus = formatProviderItemStatus(pr);
                    return (
                      <div key={pr.provider_id} className={styles.providerSubItem}>
                        <span>
                          <strong>{pr.provider_name}</strong>
                          {pr.threat_category && pr.status === "match"
                            ? ` — ${formatThreatCategory(pr.threat_category)}`
                            : ""}
                        </span>
                        <Badge tone={pStatus.tone}>{pStatus.label}</Badge>
                      </div>
                    );
                  })}
                </div>
              )}
            </li>
          );
        })}
      </ul>
    </Card>
  );
}
