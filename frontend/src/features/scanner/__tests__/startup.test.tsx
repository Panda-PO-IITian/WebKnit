import { act, renderHook } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { MOCK_CAPABILITIES_LIVE_ENABLED } from "../../../test/fixtures";
import { useCapabilities } from "../hooks/useCapabilities";
import { fetchCapabilities } from "../api/scanApi";

vi.mock("../api/scanApi", () => ({ fetchCapabilities: vi.fn() }));
afterEach(() => { vi.useRealTimers(); vi.resetAllMocks(); });

it("keeps connecting through a cold start and recovers without a reload", async () => {
  vi.useFakeTimers();
  vi.mocked(fetchCapabilities).mockRejectedValueOnce(new Error("starting"))
    .mockResolvedValue(MOCK_CAPABILITIES_LIVE_ENABLED);
  const {result, unmount} = renderHook(() => useCapabilities());
  await act(async () => { await vi.advanceTimersByTimeAsync(500); });
  expect(result.current.backendReachable).toBeNull();
  await act(async () => { await vi.advanceTimersByTimeAsync(1500); });
  expect(result.current.capabilities).toEqual(MOCK_CAPABILITIES_LIVE_ENABLED);
  unmount();
});

it("stops after three failures and recovers on reconnect", async () => {
  vi.useFakeTimers();
  vi.mocked(fetchCapabilities).mockRejectedValue(new Error("unavailable"));
  const {result, unmount} = renderHook(() => useCapabilities());
  await act(async () => { await vi.advanceTimersByTimeAsync(60000); });
  expect(fetchCapabilities).toHaveBeenCalledTimes(3);
  expect(result.current.backendReachable).toBe(false);
  vi.mocked(fetchCapabilities).mockResolvedValue(MOCK_CAPABILITIES_LIVE_ENABLED);
  await act(async () => { window.dispatchEvent(new Event("online")); });
  expect(result.current.backendReachable).toBe(true);
  unmount();
});
