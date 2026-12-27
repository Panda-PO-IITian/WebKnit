import { useCallback, useEffect, useState } from "react";
import type { FinalVerdictCode, URLScanResponse } from "../schemas/scanTypes";
import { extractPrimaryHostname } from "../utils/scanFormatter";
import { redactUrlForHistory, sanitizeScanSnapshotForStorage } from "../utils/urlRedaction";

const STORAGE_KEY = "webknit_recent_scans_v1";
export const MAX_RECENT_SCANS = 20;

export interface RecentScanEntry {
  scanId: string;
  hostname: string;
  displayUrl: string;
  originalRescanUrl: string | null;
  isSanitized: boolean;
  redactedParameters: string[];
  verdict: FinalVerdictCode;
  verdictLabel: string;
  explanationSummary: string;
  checkedAtUtc: string;
  offlineAnalysis: boolean;
  snapshot: URLScanResponse;
}

function readStoredEntries(): RecentScanEntry[] {
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) return [];
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.slice(0, MAX_RECENT_SCANS) as RecentScanEntry[];
  } catch {
    return [];
  }
}

function writeStoredEntries(entries: RecentScanEntry[]): void {
  try {
    if (entries.length === 0) {
      window.localStorage.removeItem(STORAGE_KEY);
      return;
    }
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(entries.slice(0, MAX_RECENT_SCANS)));
  } catch {
    // Storage quota or private browsing restriction — fail gracefully without breaking scans
  }
}

export function useRecentScans() {
  const [entries, setEntries] = useState<RecentScanEntry[]>(() => readStoredEntries());

  useEffect(() => {
    writeStoredEntries(entries);
  }, [entries]);

  const addScanResult = useCallback((result: URLScanResponse) => {
    const redacted = redactUrlForHistory(result.submitted_url);
    const sanitizedSnapshot = sanitizeScanSnapshotForStorage(result);
    const hostname = extractPrimaryHostname(result);
    const summaryRaw = result.explanation.text.trim();
    const summary = summaryRaw.length > 150 ? `${summaryRaw.slice(0, 147)}...` : summaryRaw;

    const entry: RecentScanEntry = {
      scanId: result.scan_id,
      hostname,
      displayUrl: redacted.displayUrl,
      // Critical privacy rule: NEVER store the raw sensitive URL for silent rescan!
      originalRescanUrl: redacted.isSanitized ? null : result.submitted_url,
      isSanitized: redacted.isSanitized,
      redactedParameters: redacted.redactedParameters,
      verdict: result.final_assessment.verdict,
      verdictLabel: result.final_assessment.verdict_label,
      explanationSummary: summary,
      checkedAtUtc: result.checked_at_utc,
      offlineAnalysis: result.metadata.offline_analysis,
      snapshot: sanitizedSnapshot,
    };

    setEntries((prev) => {
      const deduped = prev.filter((item) => item.scanId !== entry.scanId);
      return [entry, ...deduped].slice(0, MAX_RECENT_SCANS);
    });
  }, []);

  const clearHistory = useCallback(() => {
    setEntries([]);
    try {
      window.localStorage.removeItem(STORAGE_KEY);
    } catch {
      // ignore
    }
  }, []);

  const removeEntry = useCallback((scanId: string) => {
    setEntries((prev) => prev.filter((item) => item.scanId !== scanId));
  }, []);

  return {
    entries,
    addScanResult,
    clearHistory,
    removeEntry,
  };
}
