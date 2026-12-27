import { describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { AppProviders } from "../../../app/providers";
import { ScannerPage } from "../pages/ScannerPage";
import {
  MOCK_CAPABILITIES_DEFAULT,
  MOCK_CAPABILITIES_LIVE_ENABLED,
  makeBatchResponse,
} from "../../../test/fixtures";

describe("Batch scanning and accessibility controls", () => {
  it("enforces max 20 offline batch limit, sends offline-only payloads, preserves order, keeps invalid items visible, and opens item details", async () => {
    const user = userEvent.setup();
    let batchRequests = 0;
    let lastBatchPayload: unknown = null;

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes("/api/v1/capabilities")) {
        return new Response(JSON.stringify(MOCK_CAPABILITIES_LIVE_ENABLED), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (url.includes("/api/v1/scan/batch")) {
        batchRequests += 1;
        lastBatchPayload = JSON.parse(String(init?.body ?? "{}"));
        return new Response(JSON.stringify(makeBatchResponse()), {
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

    // Switch to Batch Scan tab
    await user.click(screen.getByRole("tab", { name: /Batch Scan/i }));
    const textarea = screen.getByLabelText(/Batch web addresses/i);

    // 1) Over offline limit (21 URLs) blocked client-side
    const twentyOneUrls = Array.from({ length: 21 }, (_, i) => `https://item-${i}.example`).join(
      "\n",
    );
    await user.click(textarea);
    await user.paste(twentyOneUrls);
    expect(screen.getByText(/21 \/ 20 URLs detected/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Scan batch/i })).toBeDisabled();
    expect(batchRequests).toBe(0);

    // 2) Submit 3 mixed URLs (including invalid scheme) strictly offline
    await user.clear(textarea);
    await user.click(textarea);
    await user.paste(
      "https://paypal-secure-login.example/verify\njavascript:alert(1)\nhttps://onlinesbi.sbi.bank.in/retail",
    );
    await user.click(screen.getByRole("button", { name: /Scan batch/i }));

    const batchSection = await screen.findByTestId("batch-results-section");
    expect(batchSection).toBeInTheDocument();
    expect(batchRequests).toBe(1);
    expect(lastBatchPayload).toEqual({
      urls: [
        "https://paypal-secure-login.example/verify",
        "javascript:alert(1)",
        "https://onlinesbi.sbi.bank.in/retail",
      ],
      live_checks: {
        dns: false,
        rdap: false,
        tls: false,
        redirect_analysis: false,
        live_page_inspection: false,
        threat_intelligence: false,
      },
      third_party_url_sharing_consent: false,
    });

    // Exact input order preserved and invalid entry stays visible alongside valid ones
    const item0 = screen.getByTestId("batch-item-0");
    const item1 = screen.getByTestId("batch-item-1");
    const item2 = screen.getByTestId("batch-item-2");
    expect(item0).toHaveTextContent("#1");
    expect(item0).toHaveTextContent(/Suspicious explanation for item 1/i);
    expect(item1).toHaveTextContent("#2");
    expect(item1).toHaveTextContent(/UNSUPPORTED_URL_SCHEME/i);
    expect(item2).toHaveTextContent("#3");
    expect(item2).toHaveTextContent(/No strong indicators explanation for item 3/i);

    // Clicking Inspect details displays full ScanResult
    const inspectButtons = screen.getAllByRole("button", { name: /Inspect details/i });
    await user.click(inspectButtons[0]);
    expect(screen.getByTestId("scan-result-region")).toBeInTheDocument();
    expect(screen.getByTestId("explanation-text")).toHaveTextContent(
      "Suspicious explanation for item 1.",
    );
  });

  it("provides accessible landmarks, skip link, and keyboard-dismissible mobile navigation menu", async () => {
    const user = userEvent.setup();
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(JSON.stringify(MOCK_CAPABILITIES_DEFAULT), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      }),
    );

    render(
      <AppProviders>
        <ScannerPage />
      </AppProviders>,
    );

    // Skip link & main landmark
    expect(screen.getByRole("link", { name: /Skip to scanner/i })).toHaveAttribute(
      "href",
      "#main-content",
    );
    expect(screen.getByRole("main")).toHaveAttribute("id", "main-content");

    // Mobile drawer toggles and closes on Escape
    const menuBtn = screen.getByRole("button", { name: /Open navigation menu/i });
    expect(menuBtn).toHaveAttribute("aria-expanded", "false");

    await user.click(menuBtn);
    expect(menuBtn).toHaveAttribute("aria-expanded", "true");
    expect(screen.getByRole("navigation", { name: /Mobile navigation/i })).toBeInTheDocument();

    await user.keyboard("{Escape}");
    await waitFor(() => {
      expect(screen.queryByRole("navigation", { name: /Mobile navigation/i })).not.toBeInTheDocument();
    });
    expect(menuBtn).toHaveAttribute("aria-expanded", "false");
  });
});
