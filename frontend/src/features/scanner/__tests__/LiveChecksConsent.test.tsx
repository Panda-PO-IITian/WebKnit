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
  it("shows all six checks but disables unavailable services", async () => {
    renderWithCapabilities(MOCK_CAPABILITIES_DEFAULT);
    await userEvent.click(screen.getByTestId("advanced-options-toggle"));
    expect(screen.getAllByRole("checkbox")).toHaveLength(6);
    screen.getAllByRole("checkbox").forEach(box => expect(box).toBeDisabled());
    expect(screen.getByText("Run Advanced Scan")).toBeDisabled();
  });

  it("keeps Standard Scan offline even when the server supports live checks", async () => {
    const user = userEvent.setup({ delay: null });
    const sentPayloads: unknown[] = [];
    renderWithCapabilities(MOCK_CAPABILITIES_LIVE_ENABLED, (p) => sentPayloads.push(p));

    await user.click(screen.getByTestId("advanced-options-toggle"));
    await user.click(await screen.findByTestId("live-check-dns"));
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
  const button = screen.getByTestId("advanced-options-toggle");
  await waitFor(() => expect(button).toBeEnabled());
  const input = screen.getByLabelText(/Web address to inspect/i);
  expect(button).not.toHaveTextContent(/offline default/i);
  await user.type(input, "example.org/");
  await user.click(button);
  expect(payloads).toHaveLength(0);
  await user.click(screen.getByTestId("live-check-rdap"));
  expect(button).toHaveTextContent("1 selected");
  await user.click(screen.getByText("Run Advanced Scan"));
  await waitFor(() => expect(payloads).toHaveLength(1));
  expect(payloads[0]).toEqual({
    url: "https://example.org/",
    live_checks: {dns:false, rdap:true, tls:false, redirect_analysis:false, live_page_inspection:false, threat_intelligence:false},
    third_party_url_sharing_consent:false,
  });
  await waitFor(() => expect(button).toBeEnabled());
  await user.click(input);
  await user.keyboard("{Enter}");
  await waitFor(() => expect(payloads).toHaveLength(2));
  expect(payloads[1]).toMatchObject({live_checks:{dns:false,rdap:false}});
});

it("requires fresh consent before sharing a URL", async () => {
  const user = userEvent.setup({delay: null});
  const sent: unknown[] = [];
  renderWithCapabilities(MOCK_CAPABILITIES_LIVE_ENABLED, p => sent.push(p));
  const input = screen.getByLabelText(/Web address to inspect/i);
  await user.type(input, "example.org");
  await user.click(screen.getByTestId("advanced-options-toggle"));
  await user.click(screen.getByTestId("live-check-threat_intelligence"));
  const run = screen.getByText("Run Advanced Scan");
  expect(run).toBeDisabled();
  await user.click(screen.getByTestId("third-party-consent-checkbox"));
  expect(run).toBeEnabled();
  await user.type(input, "/");
  expect(run).toBeDisabled();
  expect(sent).toHaveLength(0);
});
