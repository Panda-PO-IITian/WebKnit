import { lazy, Suspense, useCallback, useRef, useState } from "react";
import { AlertCircle, RefreshCw, X } from "lucide-react";
import { useToast } from "../../../app/providers";
import { Button } from "../../../components/ui/Button";
import { Card } from "../../../components/ui/Card";
import { Skeleton } from "../../../components/ui/Skeleton";
import { PublicLayout } from "../../../layouts/PublicLayout";
import { BatchScanResults } from "../components/BatchScanResults";
import { RecentScans } from "../components/RecentScans";
import { ScanLoading } from "../components/ScanLoading";
import { ScanResult } from "../components/ScanResult";
import { ScannerHero } from "../components/ScannerHero";
import { useCapabilities } from "../hooks/useCapabilities";
import { useRecentScans, type RecentScanEntry } from "../hooks/useRecentScans";
import { useScan } from "../hooks/useScan";
import {
  DEFAULT_LIVE_CHECK_OPTIONS,
  type LiveCheckOptions,
  type URLScanResponse,
} from "../schemas/scanTypes";
import { buildCopyableSummary } from "../utils/scanFormatter";

const HowItWorks = lazy(() => import("../../how-it-works/HowItWorks"));
const PrivacyInformation = lazy(() => import("../../privacy/PrivacyInformation"));

function SectionFallback() {
  return (
    <div className="wk-container" style={{ padding: "48px 24px" }}>
      <Skeleton height="24px" width="220px" />
      <div style={{ height: "16px" }} />
      <Skeleton height="120px" width="100%" />
    </div>
  );
}

export function ScannerPage() {
  const { showToast } = useToast();
  const { capabilities, backendReachable, retry } = useCapabilities();
  const { entries, addScanResult, clearHistory } = useRecentScans();

  const [mode, setMode] = useState<"single" | "batch">("single");
  const [url, setUrl] = useState<string>("");
  const [batchText, setBatchText] = useState<string>("");
  const [historyOpen, setHistoryOpen] = useState<boolean>(false);

  const resultAnchorRef = useRef<HTMLDivElement | null>(null);

  const scrollToResult = useCallback(() => {
    const prefersReduced =
      typeof window !== "undefined" &&
      typeof window.matchMedia === "function" &&
      Boolean(window.matchMedia("(prefers-reduced-motion: reduce)")?.matches);
    window.requestAnimationFrame(() => {
      resultAnchorRef.current?.scrollIntoView({
        behavior: prefersReduced ? "auto" : "smooth",
        block: "start",
      });
    });
  }, []);

  const handleSingleComplete = useCallback(
    (result: URLScanResponse) => {
      addScanResult(result);
      scrollToResult();
    },
    [addScanResult, scrollToResult],
  );

  const {
    singleResult,
    viewingHistorySnapshot,
    batchResult,
    isScanning,
    scanModeActive,
    error,
    submitSingleScan,
    submitBatchScan,
    cancelScan,
    openSavedSnapshot,
    openBatchItemResult,
    clearError,
  } = useScan({ onSingleScanComplete: handleSingleComplete });

  const [advancedPending, setAdvancedPending] = useState(false);
  const detailRef = useRef<HTMLDivElement | null>(null);
  const selectBatchResult = useCallback((result: URLScanResponse) => {
    openBatchItemResult(result);
    window.requestAnimationFrame(() => detailRef.current?.scrollIntoView?.({block: "start"}));
  }, [openBatchItemResult]);
  const handleSubmitSingle = useCallback(
    (submittedUrl: string, checks?: LiveCheckOptions, consent = false) => {
      setAdvancedPending(Boolean(checks));
      void submitSingleScan(submittedUrl, checks ?? { ...DEFAULT_LIVE_CHECK_OPTIONS }, consent);
    },
    [submitSingleScan],
  );

  const handleSubmitBatch = useCallback(
    async (urls: string[]) => {
      const res = await submitBatchScan(urls, { ...DEFAULT_LIVE_CHECK_OPTIONS }, false);
      if (res) {
        scrollToResult();
      }
    },
    [submitBatchScan, scrollToResult],
  );

  const handleCopySummary = useCallback(async () => {
    if (!singleResult) return;
    const summary = buildCopyableSummary(singleResult);
    try {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
        await navigator.clipboard.writeText(summary);
        showToast("Scan summary copied to clipboard.");
        return;
      }
    } catch {
      // Fallback below
    }
    showToast("Clipboard access unavailable in this browser.");
  }, [singleResult, showToast]);

  const handleRescanCurrent = useCallback(() => {
    if (!singleResult || viewingHistorySnapshot?.isSanitized) return;
    setUrl(singleResult.submitted_url);
    setMode("single");
    setAdvancedPending(false);
    void submitSingleScan(singleResult.submitted_url, { ...DEFAULT_LIVE_CHECK_OPTIONS }, false);
  }, [singleResult, viewingHistorySnapshot, submitSingleScan]);

  const handleOpenHistoryEntry = useCallback(
    (entry: RecentScanEntry) => {
      openSavedSnapshot(entry.snapshot, entry.isSanitized, entry.redactedParameters);
      scrollToResult();
    },
    [openSavedSnapshot, scrollToResult],
  );

  const handleRescanHistoryEntry = useCallback(
    (entry: RecentScanEntry) => {
      if (entry.isSanitized || !entry.originalRescanUrl) return;
      setMode("single");
      setUrl(entry.originalRescanUrl);
      setAdvancedPending(false);
      void submitSingleScan(entry.originalRescanUrl, { ...DEFAULT_LIVE_CHECK_OPTIONS }, false);
    },
    [submitSingleScan],
  );

  const handleClearHistory = useCallback(() => {
    clearHistory();
    showToast("Browser-local scan history cleared.");
  }, [clearHistory, showToast]);

  const handleRetryLast = useCallback(() => {
    clearError();
    if (mode === "single" && url.trim()) {
      handleSubmitSingle(url.trim());
    } else if (mode === "batch") {
      const lines = batchText
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter(Boolean);
      if (lines.length > 0) {
        void handleSubmitBatch(lines);
      }
    }
  }, [clearError, mode, url, batchText, handleSubmitSingle, handleSubmitBatch]);

  const handleStartScanning = useCallback(() => {
    setMode("single");
    window.requestAnimationFrame(() => {
      const el = document.getElementById("scanner-url-input");
      if (el) {
        el.scrollIntoView({ behavior: "smooth", block: "center" });
        el.focus();
      }
    });
  }, []);

  return (
    <PublicLayout onStartScanning={handleStartScanning}>
      <ScannerHero
        mode={mode}
        onModeChange={setMode}
        url={url}
        onChangeUrl={setUrl}
        batchText={batchText}
        onChangeBatchText={setBatchText}
        capabilities={capabilities}
        backendReachable={backendReachable}
        onRetry={retry}
        isScanning={isScanning}
        onSubmitSingle={handleSubmitSingle}
        onSubmitBatch={handleSubmitBatch}
        onPasteNotice={showToast}
      />

      <div
        className="wk-container"
        ref={resultAnchorRef}
        data-scroll-anchor="true"
        style={{ scrollMarginTop: "calc(var(--nav-height) + 16px)" }}
      >
        {isScanning && (
          <div style={{ marginBottom: "28px" }}>
            <ScanLoading
              mode={scanModeActive}
              liveChecksSelected={scanModeActive === "single" && advancedPending}
              onCancel={cancelScan}
            />
          </div>
        )}

        {error && !isScanning && (
          <div style={{ maxWidth: "960px", margin: "0 auto 28px" }}>
            <Card
              padding="md"
              role="alert"
              aria-live="assertive"
              data-testid="scan-error-alert"
              style={{
                borderColor: "var(--color-danger-border)",
                backgroundColor: "var(--color-danger-bg)",
              }}
            >
              <div
                style={{
                  display: "flex",
                  alignItems: "flex-start",
                  justifyContent: "space-between",
                  gap: "16px",
                  flexWrap: "wrap",
                }}
              >
                <div style={{ display: "flex", alignItems: "flex-start", gap: "12px", flex: 1 }}>
                  <AlertCircle
                    size={20}
                    aria-hidden="true"
                    style={{ color: "var(--color-danger)", flexShrink: 0, marginTop: "2px" }}
                  />
                  <div>
                    <h2
                      style={{
                        fontSize: "var(--text-md)",
                        fontWeight: 700,
                        color: "var(--color-danger)",
                        marginBottom: "4px",
                      }}
                    >
                      {error.kind === "rate_limited"
                        ? "Rate limit reached"
                        : error.kind === "service_unavailable"
                          ? "Scanning service unavailable"
                          : error.kind === "timeout"
                            ? "Request timed out"
                            : error.kind === "network"
                              ? "Cannot reach WebKnit backend"
                              : error.kind === "payload_too_large"
                                ? "Request too large"
                                : "Unable to complete scan"}
                    </h2>
                    <p style={{ fontSize: "var(--text-sm)", color: "var(--color-text-primary)" }}>
                      {error.message}
                    </p>
                    {error.retryAfterSeconds != null && (
                      <p
                        style={{
                          fontSize: "var(--text-xs)",
                          color: "var(--color-text-secondary)",
                          marginTop: "6px",
                        }}
                      >
                        Suggested wait before retrying: {error.retryAfterSeconds} seconds.
                      </p>
                    )}
                  </div>
                </div>

                <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
                  <Button variant="secondary" size="sm" onClick={handleRetryLast}>
                    <RefreshCw size={14} aria-hidden="true" />
                    {advancedPending && scanModeActive === "single" ? "Try again with Standard Scan" : "Try again"}
                  </Button>
                  <Button variant="ghost" size="sm" onClick={clearError} aria-label="Dismiss error">
                    <X size={15} aria-hidden="true" />
                    Dismiss
                  </Button>
                </div>
              </div>
            </Card>
          </div>
        )}

        {batchResult && !isScanning && (
          <BatchScanResults
            batch={batchResult}
            selectedScanId={singleResult?.scan_id ?? null}
            onSelectItem={selectBatchResult}
          />
        )}

        <div ref={detailRef} style={{ scrollMarginTop: "calc(var(--nav-height) + 16px)" }} />
        {singleResult && !isScanning && (
          <ScanResult
            result={singleResult}
            onCopySummary={handleCopySummary}
            onRescan={handleRescanCurrent}
            isScanning={isScanning}
            historySnapshotInfo={viewingHistorySnapshot}
          />
        )}

        <RecentScans
          entries={entries}
          onOpenSnapshot={handleOpenHistoryEntry}
          onRescan={handleRescanHistoryEntry}
          onClearHistory={handleClearHistory}
          isScanning={isScanning}
          open={historyOpen}
          onToggleOpen={setHistoryOpen}
        />
      </div>

      <Suspense fallback={<SectionFallback />}>
        <HowItWorks />
        <PrivacyInformation />
      </Suspense>
    </PublicLayout>
  );
}
