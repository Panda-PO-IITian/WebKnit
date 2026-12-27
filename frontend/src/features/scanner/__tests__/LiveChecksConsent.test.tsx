import { describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { AppProviders } from "../../../app/providers";
import { ScannerPage } from "../pages/ScannerPage";
import {
  MOCK_CAPABILITIES_DEFAULT,
  MOCK_CAPABILITIES_LIVE_ENABLED,
  makeScanResponse,
} from "../../../test/fixtures";

function renderWithCapabilities(
  capabilities = MOCK_CAPABILITIES_DEFAULT,
  onScanPayload?: (payload: unknown) => void,
) {
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    if (url.includes("/api/v1/capabilities")) {
      return new Response(JSON.stringify(capabilities), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }
    if (url.includes("/api/v1/scan")) {
      onScanPayload?.(JSON.parse(String(init?.body ?? "{}")));
      return new Response(JSON.stringify(makeScanResponse()), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }
    return new Response("Not Found", { status: 404 });
  });

  return render(
    <AppProviders>
      <ScannerPage />
    </AppProviders>,
  );
}

describe("Offline-first scanner UI visibility and live-check safety defaults", () => {
  it("hides Advanced Security Checks UI, all six live-check controls, Disabled on server badges, and third-party consent controls", async () => {
    const { container } = renderWithCapabilities(MOCK_CAPABILITIES_DEFAULT);

    expect(screen.getByRole("button", { name: "Advanced Scan" })).toBeDisabled();
    await waitFor(() => {
      expect(screen.getByText(/Offline analysis active/i)).toBeInTheDocument();
    });

    expect(screen.queryByTestId("advanced-options-toggle")).not.toBeInTheDocument();
    expect(screen.queryByText(/Advanced security checks/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/Disabled on server/i)).not.toBeInTheDocument();
    expect(screen.queryByTestId("third-party-consent-checkbox")).not.toBeInTheDocument();
    expect(screen.queryByTestId("active-contact-notice")).not.toBeInTheDocument();

    const checkKeys = [
      "dns",
      "rdap",
      "tls",
      "redirect_analysis",
      "live_page_inspection",
      "threat_intelligence",
    ];
    for (const key of checkKeys) {
      expect(screen.queryByTestId(`live-check-${key}`)).not.toBeInTheDocument();
    }
    expect(container.querySelectorAll('input[type="checkbox"]')).toHaveLength(0);
  });

  it("keeps Standard Scan offline even when the server supports live checks", async () => {
    const user = userEvent.setup({ delay: null });
    const sentPayloads: unknown[] = [];
    renderWithCapabilities(MOCK_CAPABILITIES_LIVE_ENABLED, (p) => sentPayloads.push(p));

    expect(screen.queryByTestId("advanced-options-toggle")).not.toBeInTheDocument();
    expect(screen.queryByTestId("third-party-consent-checkbox")).not.toBeInTheDocument();

    const urlInput = screen.getByLabelText(/Web address to inspect/i);
    await user.click(urlInput);
    await user.paste("https://login.example/reset?token=supersecret123&email=alice@example.com");

    await user.click(screen.getByRole("button", { name: /Scan URL/i }));
    await waitFor(() => expect(sentPayloads).toHaveLength(1));

    expect(sentPayloads[0]).toEqual({
      url: "https://login.example/reset?token=supersecret123&email=alice@example.com",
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
  });
});

it("only requests domain checks for the explicit Advanced Scan submission", async () => {
  const user = userEvent.setup({ delay: null });
  const payloads: unknown[] = [];
  renderWithCapabilities(MOCK_CAPABILITIES_LIVE_ENABLED, p => payloads.push(p));
  const button = screen.getByRole("button", { name: "Advanced Scan" });
  await waitFor(() => expect(button).toBeEnabled());
  const input = screen.getByLabelText(/Web address to inspect/i);
  await user.type(input, "https://example.org/");
  await user.click(button);
  await waitFor(() => expect(payloads).toHaveLength(1));
  expect(payloads[0]).toEqual({
    url: "https://example.org/",
    live_checks: {dns:true, rdap:true, tls:false, redirect_analysis:false, live_page_inspection:false, threat_intelligence:false},
    third_party_url_sharing_consent:false,
  });
  await waitFor(() => expect(button).toBeEnabled());
  await user.click(input);
  await user.keyboard("{Enter}");
  await waitFor(() => expect(payloads).toHaveLength(2));
  expect(payloads[1]).toMatchObject({live_checks:{dns:false,rdap:false}});
});
