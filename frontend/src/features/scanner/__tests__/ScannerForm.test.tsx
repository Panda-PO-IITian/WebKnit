import { describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { AppProviders } from "../../../app/providers";
import { ScannerPage } from "../pages/ScannerPage";
import { MOCK_CAPABILITIES_DEFAULT, makeScanResponse } from "../../../test/fixtures";

function renderPage() {
  return render(
    <AppProviders>
      <ScannerPage />
    </AppProviders>,
  );
}

function mockFetchHandlers(
  onScan: (init?: RequestInit) => Promise<Response> | Response,
  capabilities = MOCK_CAPABILITIES_DEFAULT,
) {
  return vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    if (url.includes("/api/v1/capabilities")) {
      return new Response(JSON.stringify(capabilities), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }
    if (url.includes("/api/v1/scan")) {
      return onScan(init);
    }
    return new Response("Not Found", { status: 404 });
  });
}

describe("ScannerForm and scan lifecycle", () => {
  it("validates empty, whitespace, and non-HTTP(S) schemes before contacting backend", async () => {
    const user = userEvent.setup();
    const fetchSpy = mockFetchHandlers(() => new Response("{}", { status: 200 }));
    renderPage();

    const input = screen.getByLabelText(/Web address to inspect/i);
    const submitBtn = screen.getByRole("button", { name: /Scan URL/i });

    // Empty submit
    await user.click(submitBtn);
    expect(screen.getByRole("alert")).toHaveTextContent(/Enter a web address/i);

    // Forbidden javascript: scheme
    await user.type(input, "javascript:alert(1)");
    await user.click(submitBtn);
    expect(screen.getByRole("alert")).toHaveTextContent(/Unsupported scheme/i);

    // Clear and test whitespace
    await user.click(screen.getByRole("button", { name: /Clear URL input/i }));
    expect(input).toHaveValue("");
    await user.type(input, "https://example.com/bad path");
    await user.click(submitBtn);
    expect(screen.getByRole("alert")).toHaveTextContent(/cannot contain spaces/i);

    // Backend /api/v1/scan must never have been called
    const scanCalls = fetchSpy.mock.calls.filter(([u]) => String(u).includes("/api/v1/scan"));
    expect(scanCalls).toHaveLength(0);
  });

  it("supports pasting from clipboard, submitting via Enter, and preserves exact user URL without prepending https://", async () => {
    const user = userEvent.setup();
    const readText = vi.fn().mockResolvedValue("example.com/account");
    Object.defineProperty(navigator, "clipboard", {
      value: { readText, writeText: vi.fn() },
      configurable: true,
    });

    let sentBody: unknown = null;
    const responseData = makeScanResponse({
      submitted_url: "example.com/account",
      domain_hostname: "example.com",
      verdict: "no_strong_indicators",
    });
    mockFetchHandlers((init) => {
      sentBody = JSON.parse(String(init?.body ?? "{}"));
      return new Response(JSON.stringify(responseData), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    });

    renderPage();

    await user.click(screen.getByRole("button", { name: /Paste URL from clipboard/i }));
    const input = screen.getByLabelText(/Web address to inspect/i);
    expect(input).toHaveValue("example.com/account");

    await user.type(input, "{Enter}");

    await waitFor(() => {
      expect(screen.getByTestId("scan-result-region")).toBeInTheDocument();
    });

    expect(sentBody).toEqual({
      url: "example.com/account",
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

  it("shows honest indeterminate loading state without fake percentages, prevents duplicate submit, and supports Cancel", async () => {
    const user = userEvent.setup();
    let scanRequestCount = 0;

    mockFetchHandlers((init) => {
      scanRequestCount += 1;
      return new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener("abort", () => {
          reject(new DOMException("Aborted", "AbortError"));
        });
      });
    });

    renderPage();

    const input = screen.getByLabelText(/Web address to inspect/i);
    await user.type(input, "https://paypal-secure-login.example/verify");
    await user.click(screen.getByRole("button", { name: /Scan URL/i }));

    const loading = await screen.findByTestId("scan-loading-indicator");
    expect(loading).toBeInTheDocument();
    // Never displays fake percentages
    expect(loading.textContent).not.toMatch(/\d+\s*%/);

    // Submit button is disabled while scanning (duplicate submit prevented)
    const submitBtn = screen.getByRole("button", { name: /^Scanning\.\.\.$/i });
    expect(submitBtn).toBeDisabled();
    expect(scanRequestCount).toBe(1);

    // Cancel aborts cleanly with no error alert
    await user.click(screen.getByRole("button", { name: /Cancel/i }));
    await waitFor(() => {
      expect(screen.queryByTestId("scan-loading-indicator")).not.toBeInTheDocument();
    });
    expect(screen.queryByTestId("scan-error-alert")).not.toBeInTheDocument();
  });

  it.each<
    {
      name: string;
      status: number;
      headers: Record<string, string>;
      body: string;
      expectedText: RegExp;
    }
  >([
    {
      name: "HTTP 400 validation error",
      status: 400,
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ error: { code: "INVALID_URL", message: "Invalid URL syntax." } }),
      expectedText: /Invalid URL syntax/i,
    },
    {
      name: "HTTP 413 payload too large",
      status: 413,
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ error: { code: "PAYLOAD_TOO_LARGE", message: "Payload exceeds limit." } }),
      expectedText: /Payload exceeds limit/i,
    },
    {
      name: "HTTP 429 rate limit with Retry-After",
      status: 429,
      headers: { "Content-Type": "application/json", "Retry-After": "45" },
      body: JSON.stringify({ error: { code: "RATE_LIMITED", message: "Too many scans right now." } }),
      expectedText: /Suggested wait before retrying: 45 seconds/i,
    },
    {
      name: "HTTP 500 server error",
      status: 500,
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ error: { code: "INTERNAL_ERROR", message: "Unexpected backend failure." } }),
      expectedText: /Unexpected backend failure/i,
    },
    {
      name: "HTTP 503 service unavailable",
      status: 503,
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ error: { code: "MODEL_UNAVAILABLE", message: "Scanner model warming up." } }),
      expectedText: /Scanner model warming up/i,
    },
  ])("handles $name gracefully", async ({ status, headers, body, expectedText }) => {
    const user = userEvent.setup({ delay: null });
    mockFetchHandlers(() => new Response(body, { status, headers }));
    renderPage();

    await user.click(screen.getByLabelText(/Web address to inspect/i));
    await user.paste("https://example.com");
    await user.click(screen.getByRole("button", { name: /Scan URL/i }));

    const alert = await screen.findByTestId("scan-error-alert");
    expect(alert).toHaveTextContent(expectedText);
  });

  it("handles HTTP 422 validation error and request timeout gracefully", async () => {
    const user = userEvent.setup({ delay: null });
    let call = 0;
    mockFetchHandlers(() => {
      call += 1;
      if (call === 1) {
        return new Response(
          JSON.stringify({ error: { code: "VALIDATION_ERROR", message: "Schema validation failed." } }),
          { status: 422, headers: { "Content-Type": "application/json" } },
        );
      }
      return Promise.reject(new DOMException("The operation timed out.", "TimeoutError"));
    });

    renderPage();
    const input = screen.getByLabelText(/Web address to inspect/i);
    await user.click(input);
    await user.paste("https://example.com");
    await user.click(screen.getByRole("button", { name: /Scan URL/i }));

    const alert422 = await screen.findByTestId("scan-error-alert");
    expect(alert422).toHaveTextContent(/Schema validation failed/i);

    await user.click(screen.getByRole("button", { name: /Try again/i }));
    const alertTimeout = await screen.findByTestId("scan-error-alert");
    expect(alertTimeout).toHaveTextContent(/timed out/i);
  });

  it("handles network unreachable errors and partial_success scan results", async () => {
    const user = userEvent.setup();
    let attempt = 0;
    const partialRes = makeScanResponse({
      status: "partial_success",
      verdict: "insufficient_information",
      explanation_text: "Partial offline assessment because one component was unavailable.",
    });

    mockFetchHandlers(() => {
      attempt += 1;
      if (attempt === 1) {
        return Promise.reject(new TypeError("Failed to fetch"));
      }
      return new Response(JSON.stringify(partialRes), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    });

    renderPage();
    await user.type(screen.getByLabelText(/Web address to inspect/i), "https://example.com");
    await user.click(screen.getByRole("button", { name: /Scan URL/i }));

    const alert = await screen.findByTestId("scan-error-alert");
    expect(alert).toHaveTextContent(/Cannot reach WebKnit backend/i);

    // Retry succeeds with partial_success
    await user.click(screen.getByRole("button", { name: /Try again/i }));
    await waitFor(() => {
      expect(screen.getByTestId("scan-result-region")).toBeInTheDocument();
    });
    expect(screen.getByText("Partial result")).toBeInTheDocument();
    expect(screen.getByTestId("explanation-text")).toHaveTextContent(
      "Partial offline assessment because one component was unavailable.",
    );
  });
});
