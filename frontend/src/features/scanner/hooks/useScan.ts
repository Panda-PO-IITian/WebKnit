import { useCallback, useEffect, useRef, useState } from "react";
import { isAbortError, WebKnitApiError } from "../../../services/apiErrors";
import { scanBatchUrls, scanSingleUrl } from "../api/scanApi";
import type {
  BatchURLScanResponse,
  LiveCheckOptions,
  URLScanResponse,
} from "../schemas/scanTypes";

export interface UseScanOptions {
  onSingleScanComplete?: (result: URLScanResponse) => void;
}

export function useScan(options: UseScanOptions = {}) {
  const { onSingleScanComplete } = options;

  const [singleResult, setSingleResult] = useState<URLScanResponse | null>(null);
  const [viewingHistorySnapshot, setViewingHistorySnapshot] = useState<{
    isSanitized: boolean;
    redactedParameters: string[];
  } | null>(null);
  const [batchResult, setBatchResult] = useState<BatchURLScanResponse | null>(null);
  const [isScanning, setIsScanning] = useState<boolean>(false);
  const [scanModeActive, setScanModeActive] = useState<"single" | "batch">("single");
  const [error, setError] = useState<WebKnitApiError | null>(null);

  const abortRef = useRef<AbortController | null>(null);
  const inFlightRef = useRef<boolean>(false);

  useEffect(() => {
    return () => {
      abortRef.current?.abort();
    };
  }, []);

  const cancelScan = useCallback(() => {
    if (abortRef.current) {
      abortRef.current.abort();
      abortRef.current = null;
    }
    inFlightRef.current = false;
    setIsScanning(false);
  }, []);

  const submitSingleScan = useCallback(
    async (
      url: string,
      liveChecks: LiveCheckOptions,
      thirdPartyConsent: boolean,
    ): Promise<URLScanResponse | null> => {
      if (inFlightRef.current) {
        return null;
      }
      inFlightRef.current = true;
      const controller = new AbortController();
      abortRef.current = controller;

      setScanModeActive("single");
      setIsScanning(true);
      setSingleResult(null);
      setBatchResult(null);
      setError(null);
      setViewingHistorySnapshot(null);

      try {
        const result = await scanSingleUrl(
          {
            url,
            live_checks: liveChecks,
            third_party_url_sharing_consent: thirdPartyConsent,
          },
          controller.signal,
        );
        if (controller.signal.aborted) return null;
        setSingleResult(result);
        onSingleScanComplete?.(result);
        return result;
      } catch (err) {
        if (!controller.signal.aborted && !isAbortError(err)) {
          setError(
            err instanceof WebKnitApiError
              ? err
              : new WebKnitApiError({
                  message: "An unexpected error occurred while scanning this address.",
                  kind: "unknown",
                }),
          );
        }
        return null;
      } finally {
        if (abortRef.current === controller) {
          abortRef.current = null;
          inFlightRef.current = false;
          setIsScanning(false);
        }
      }
    },
    [onSingleScanComplete],
  );

  const submitBatchScan = useCallback(
    async (
      urls: string[],
      liveChecks: LiveCheckOptions,
      thirdPartyConsent: boolean,
    ): Promise<BatchURLScanResponse | null> => {
      if (inFlightRef.current) {
        return null;
      }
      inFlightRef.current = true;
      const controller = new AbortController();
      abortRef.current = controller;

      setScanModeActive("batch");
      setIsScanning(true);
      setSingleResult(null);
      setBatchResult(null);
      setError(null);
      setViewingHistorySnapshot(null);

      try {
        const result = await scanBatchUrls(
          {
            urls,
            live_checks: liveChecks,
            third_party_url_sharing_consent: thirdPartyConsent,
          },
          controller.signal,
        );
        if (controller.signal.aborted) return null;
        setBatchResult(result);
        return result;
      } catch (err) {
        if (!controller.signal.aborted && !isAbortError(err)) {
          setError(
            err instanceof WebKnitApiError
              ? err
              : new WebKnitApiError({
                  message: "An unexpected error occurred while running the batch scan.",
                  kind: "unknown",
                }),
          );
        }
        return null;
      } finally {
        if (abortRef.current === controller) {
          abortRef.current = null;
          inFlightRef.current = false;
          setIsScanning(false);
        }
      }
    },
    [],
  );

  const openSavedSnapshot = useCallback(
    (snapshot: URLScanResponse, isSanitized: boolean, redactedParameters: string[]) => {
      setError(null);
      setBatchResult(null);
      setSingleResult(snapshot);
      setViewingHistorySnapshot({ isSanitized, redactedParameters });
    },
    [],
  );

  const openBatchItemResult = useCallback((result: URLScanResponse) => {
    setError(null);
    setSingleResult(result);
    setViewingHistorySnapshot(null);
  }, []);

  const clearError = useCallback(() => setError(null), []);

  return {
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
  };
}
