import { useEffect, useState } from "react";
import { fetchCapabilities } from "../api/scanApi";
import type { CapabilitiesResponse } from "../schemas/scanTypes";

export interface CapabilitiesState {
  capabilities: CapabilitiesResponse | null;
  loading: boolean;
  backendReachable: boolean | null;
}

export function useCapabilities(): CapabilitiesState {
  const [capabilities, setCapabilities] = useState<CapabilitiesResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [backendReachable, setBackendReachable] = useState<boolean | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    let active = true;

    fetchCapabilities(controller.signal)
      .then((data) => {
        if (!active) return;
        setCapabilities(data);
        setBackendReachable(true);
      })
      .catch(() => {
        if (!active) return;
        setCapabilities(null);
        setBackendReachable(false);
      })
      .finally(() => {
        if (active) setLoading(false);
      });

    return () => {
      active = false;
      controller.abort();
    };
  }, []);

  return { capabilities, loading, backendReachable };
}
