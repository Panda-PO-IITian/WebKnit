import { useCallback, useEffect, useState } from "react";
import { fetchCapabilities } from "../api/scanApi";
import type { CapabilitiesResponse } from "../schemas/scanTypes";

export interface CapabilitiesState {
  capabilities: CapabilitiesResponse | null;
  loading: boolean;
  backendReachable: boolean | null;
  retry: () => void;
}

export function useCapabilities(): CapabilitiesState {
  const [capabilities, setCapabilities] = useState<CapabilitiesResponse | null>(null);
  const [backendReachable, setReachable] = useState<boolean | null>(null);
  const [version, setVersion] = useState(0);
  const retry = useCallback(() => {
    setReachable(null);
    setVersion(v => v + 1);
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    const { signal } = controller;
    let timer: number | undefined;
    // Only repeat the public metadata GET. Never replay scans or user consent.
    const delays = [1500, 4000];
    async function check(attempt: number) {
      try {
        const data = await fetchCapabilities(signal);
        if (signal.aborted) return;
        if (!Array.isArray(data?.live_checks)) throw new Error("Invalid capabilities");
        setCapabilities(data);
        setReachable(true);
      } catch {
        if (signal.aborted) return;
        if (attempt < delays.length && navigator.onLine !== false) {
          timer = window.setTimeout(() => void check(attempt + 1), delays[attempt]);
          return;
        }
        setReachable(false);
        window.addEventListener("online", retry);
        window.addEventListener("focus", retry);
      }
    }
    void check(0);
    return () => {
      controller.abort();
      window.clearTimeout(timer);
      window.removeEventListener("online", retry);
      window.removeEventListener("focus", retry);
    };
  }, [version, retry]);

  return { capabilities, loading: backendReachable === null, backendReachable, retry };
}
