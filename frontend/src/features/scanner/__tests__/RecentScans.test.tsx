import { describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { AppProviders } from "../../../app/providers";
import { ScannerPage } from "../pages/ScannerPage";
import { MAX_RECENT_SCANS } from "../hooks/useRecentScans";
import { redactUrlForHistory } from "../utils/urlRedaction";
import { MOCK_CAPABILITIES_DEFAULT, makeScanResponse } from "../../../test/fixtures";

describe("Recent browser-local scan history and privacy redaction", () => {
  it("redacts sensitive query parameters and URL userinfo credentials before storage", () => {
    const res = redactUrlForHistory(
      "https://alice:hunter2@accounts.example/reset?token=eyJ12345&session_id=sess99&lang=en",
    );
    expect(res.isSanitized).toBe(true);
    expect(res.redactedParameters).toEqual(
      expect.arrayContaining(["url_userinfo_credentials", "token", "session_id"]),
    );
    expect(res.displayUrl).not.toContain("hunter2");
    expect(res.displayUrl).not.toContain("eyJ12345");
    expect(res.displayUrl).not.toContain("sess99");
    expect(res.displayUrl).toContain("lang=en");
  });

  it("saves redacted snapshot locally, opens saved result with zero network call, blocks silent rescan of sanitized URLs, and supports Clear history", async () => {
    const user = userEvent.setup({ delay: null });
    let scanCalls = 0;

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes("/api/v1/capabilities")) {
        return new Response(JSON.stringify(MOCK_CAPABILITIES_DEFAULT), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (url.includes("/api/v1/scan")) {
        scanCalls += 1;
        const body =
          scanCalls === 1
            ? makeScanResponse({
                scan_id: "scan-sensitive-1",
                submitted_url: "https://reset.example/confirm?token=topsecret999&ref=mail",
                domain_hostname: "reset.example",
                verdict: "suspicious",
              })
            : makeScanResponse({
                scan_id: "scan-clean-2",
                submitted_url: "https://onlinesbi.sbi.bank.in/retail",
                domain_hostname: "onlinesbi.sbi.bank.in",
                verdict: "no_strong_indicators",
              });
        return new Response(JSON.stringify(body), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      return new Response("Not Found", { status: 404 });
    });

    render(
      <AppProviders>
        <ScannerPage />
      </AppProviders>,
    );

    // 1) Scan URL with sensitive query token
    const input = screen.getByLabelText(/Web address to inspect/i);
    await user.click(input);
    await user.paste("https://reset.example/confirm?token=topsecret999&ref=mail");
    await user.click(screen.getByRole("button", { name: /Scan URL/i }));
    await waitFor(() => expect(scanCalls).toBe(1));

    // Verify raw secret is NEVER written anywhere in localStorage
    const rawStored = window.localStorage.getItem("webknit_recent_scans_v1") ?? "";
    expect(rawStored).not.toContain("topsecret999");
    expect(rawStored).toContain("REDACTED");

    // 2) Scan a clean non-sensitive URL
    await user.click(screen.getByRole("button", { name: /Clear URL input/i }));
    await user.click(input);
    await user.paste("https://onlinesbi.sbi.bank.in/retail");
    await user.click(screen.getByRole("button", { name: /Scan URL/i }));
    await waitFor(() => expect(scanCalls).toBe(2));

    // Expand Recent Scans panel
    await user.click(screen.getByTestId("recent-scans-toggle"));

    const sensitiveEntry = screen.getByTestId("history-entry-scan-sensitive-1");
    expect(sensitiveEntry).toHaveTextContent(/Sanitized/i);
    expect(sensitiveEntry).not.toHaveTextContent("topsecret999");

    // Sanitized entry Rescan button MUST be disabled (cannot silently rescan altered URL)
    const sensitiveButtons = sensitiveEntry.querySelectorAll("button");
    const sensitiveRescanBtn = Array.from(sensitiveButtons).find((b) =>
      /Rescan/i.test(b.textContent ?? ""),
    );
    expect(sensitiveRescanBtn).toBeDisabled();

    // Opening saved snapshot must NOT trigger any network call
    const openBtn = Array.from(sensitiveButtons).find((b) =>
      /Open result/i.test(b.textContent ?? ""),
    );
    expect(openBtn).toBeDefined();
    await user.click(openBtn!);
    expect(scanCalls).toBe(2);
    expect(screen.getByTestId("verdict-header")).toHaveTextContent(/saved history snapshot/i);

    // Rescanning non-sanitized entry executes a fresh backend scan
    const cleanEntry = screen.getByTestId("history-entry-scan-clean-2");
    const cleanRescanBtn = Array.from(cleanEntry.querySelectorAll("button")).find((b) =>
      /Rescan/i.test(b.textContent ?? ""),
    );
    expect(cleanRescanBtn).not.toBeDisabled();
    await user.click(cleanRescanBtn!);
    await waitFor(() => expect(scanCalls).toBe(3));

    // Clear history empties storage and displays empty state
    await user.click(screen.getByRole("button", { name: /Clear history/i }));
    expect(window.localStorage.getItem("webknit_recent_scans_v1")).toBeNull();
    expect(screen.getByText(/No recent scans yet/i)).toBeInTheDocument();
  });

  it(`caps stored browser-local history strictly at ${MAX_RECENT_SCANS} entries`, async () => {
    // Pre-seed 20 valid entries, then add 1 more via live scan and confirm length stays 20
    const seeded = Array.from({ length: MAX_RECENT_SCANS }, (_, i) => {
      const snap = makeScanResponse({
        scan_id: `seed-${i}`,
        submitted_url: `https://site-${i}.example`,
        domain_hostname: `site-${i}.example`,
      });
      return {
        scanId: snap.scan_id,
        displayUrl: snap.submitted_url,
        originalRescanUrl: snap.submitted_url,
        hostname: `site-${i}.example`,
        verdict: snap.final_assessment.verdict,
        verdictLabel: snap.final_assessment.verdict_label,
        checkedAtUtc: snap.checked_at_utc,
        explanationSummary: snap.explanation.text,
        isSanitized: false,
        redactedParameters: [],
        snapshot: snap,
      };
    });
    window.localStorage.setItem("webknit_recent_scans_v1", JSON.stringify(seeded));

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes("/api/v1/capabilities")) {
        return new Response(JSON.stringify(MOCK_CAPABILITIES_DEFAULT), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      return new Response(
        JSON.stringify(
          makeScanResponse({
            scan_id: "newest-21",
            submitted_url: "https://newest.example",
            domain_hostname: "newest.example",
          }),
        ),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    });

    const user = userEvent.setup({ delay: null });
    render(
      <AppProviders>
        <ScannerPage />
      </AppProviders>,
    );

    const input = screen.getByLabelText(/Web address to inspect/i);
    await user.click(input);
    await user.paste("https://newest.example");
    await user.click(screen.getByRole("button", { name: /Scan URL/i }));

    await waitFor(() => {
      const stored = JSON.parse(window.localStorage.getItem("webknit_recent_scans_v1") ?? "[]");
      expect(stored).toHaveLength(MAX_RECENT_SCANS);
      expect(stored[0].scanId).toBe("newest-21");
    });
  });
});
