import { Eye, History, RefreshCw, Shield, Trash2 } from "lucide-react";
import { Accordion } from "../../../components/ui/Accordion";
import { Badge } from "../../../components/ui/Badge";
import { Button } from "../../../components/ui/Button";
import { EmptyState } from "../../../components/ui/EmptyState";
import { MAX_RECENT_SCANS, type RecentScanEntry } from "../hooks/useRecentScans";
import { formatTimestamp, VERDICT_META } from "../utils/scanFormatter";
import styles from "./result.module.css";

export interface RecentScansProps {
  entries: RecentScanEntry[];
  onOpenSnapshot: (entry: RecentScanEntry) => void;
  onRescan: (entry: RecentScanEntry) => void;
  onClearHistory: () => void;
  isScanning: boolean;
  open?: boolean;
  onToggleOpen?: (nextOpen: boolean) => void;
}

export function RecentScans({
  entries,
  onOpenSnapshot,
  onRescan,
  onClearHistory,
  isScanning,
  open,
  onToggleOpen,
}: RecentScansProps) {
  return (
    <div className={styles.historyWrap} data-testid="recent-scans-panel">
      <Accordion
        title="Recent scans on this browser"
        subtitle={
          entries.length > 0
            ? `${entries.length} of ${MAX_RECENT_SCANS} saved local snapshots (redacted for privacy)`
            : "Saved locally in your browser only — never stored on the server"
        }
        icon={<History size={17} aria-hidden="true" color="#356DF3" />}
        badge={<Badge tone={entries.length > 0 ? "info" : "neutral"}>{entries.length}</Badge>}
        open={open}
        onToggle={onToggleOpen}
        triggerTestId="recent-scans-toggle"
      >
        {entries.length === 0 ? (
          <EmptyState
            icon={<History size={20} aria-hidden="true" />}
            title="No recent scans yet"
            description="Completed single URL scans will appear here locally (up to 20 entries) with sensitive query parameters automatically redacted."
          />
        ) : (
          <>
            <div className={styles.historyToolbar}>
              <p className={styles.historyHint}>
                Opening a saved entry displays its stored snapshot without contacting the server.
              </p>
              <Button variant="danger-outline" size="sm" onClick={onClearHistory}>
                <Trash2 size={14} aria-hidden="true" />
                Clear history
              </Button>
            </div>

            <ul className={styles.historyList}>
              {entries.map((entry) => {
                const meta = VERDICT_META[entry.verdict];
                return (
                  <li
                    key={entry.scanId}
                    className={styles.historyItem}
                    data-testid={`history-entry-${entry.scanId}`}
                  >
                    <div className={styles.historyMain}>
                      <div className={styles.historyTopLine}>
                        <span className={styles.historyDomain}>{entry.hostname}</span>
                        <Badge tone={meta.tone}>{meta.shortBadge}</Badge>
                        {entry.isSanitized && (
                          <Badge tone="warning">
                            <Shield size={11} aria-hidden="true" />
                            Sanitized
                          </Badge>
                        )}
                        <span className={styles.historyHint}>
                          {formatTimestamp(entry.checkedAtUtc)}
                        </span>
                      </div>
                      <p className={styles.historyUrl}>{entry.displayUrl}</p>
                      <p className={styles.historySummary}>{entry.explanationSummary}</p>
                      {entry.isSanitized && (
                        <p className={styles.historyHint} style={{ marginTop: "4px" }}>
                          Sensitive parameters were redacted. Paste the original URL to run a fresh
                          scan.
                        </p>
                      )}
                    </div>

                    <div className={styles.historyActions}>
                      <Button
                        variant="secondary"
                        size="sm"
                        onClick={() => onOpenSnapshot(entry)}
                      >
                        <Eye size={14} aria-hidden="true" />
                        Open result
                      </Button>
                      <Button
                        variant="ghost"
                        size="sm"
                        disabled={isScanning || entry.isSanitized || !entry.originalRescanUrl}
                        onClick={() => onRescan(entry)}
                        title={
                          entry.isSanitized
                            ? "Paste the original web address again to run a fresh scan."
                            : "Execute a fresh backend scan"
                        }
                      >
                        <RefreshCw size={14} aria-hidden="true" />
                        Rescan
                      </Button>
                    </div>
                  </li>
                );
              })}
            </ul>
          </>
        )}
      </Accordion>
    </div>
  );
}
