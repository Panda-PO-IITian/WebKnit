import { describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { ScanResult } from "../components/ScanResult";
import type { FinalVerdictCode } from "../schemas/scanTypes";
import { makeScanResponse, makeUrlhausMalwareLiveBundle } from "../../../test/fixtures";

describe("ScanResult rendering and evidence integrity", () => {
  const allVerdicts: Array<{ verdict: FinalVerdictCode; badgeText: string }> = [
    { verdict: "likely_malicious", badgeText: "Likely Malicious" },
    { verdict: "suspicious", badgeText: "Suspicious" },
    { verdict: "mixed_signals", badgeText: "Mixed Signals" },
    { verdict: "no_strong_indicators", badgeText: "No Strong Indicators" },
    { verdict: "insufficient_information", badgeText: "Insufficient Information" },
    { verdict: "invalid_input", badgeText: "Invalid Address" },
  ];

  it.each(allVerdicts)(
    "renders verdict $verdict accurately with verbatim backend explanation and zero unsafe guarantees",
    ({ verdict, badgeText }) => {
      const exactExplanation = `Exact backend explanation sentence for ${verdict} — rendered verbatim without rewriting.`;
      const result = makeScanResponse({
        verdict,
        explanation_text: exactExplanation,
      });

      const { container } = render(
        <ScanResult
          result={result}
          onCopySummary={vi.fn()}
          onRescan={vi.fn()}
          isScanning={false}
        />,
      );

      expect(screen.getByTestId("verdict-badge")).toHaveTextContent(badgeText);
      expect(screen.getByTestId("explanation-text").textContent).toBe(exactExplanation);

      // Never render unsupported certainty claims
      const bodyText = container.textContent ?? "";
      expect(bodyText).not.toMatch(/100%\s*safe|guaranteed\s*safe|verified\s*safe/i);

      // Never render clickable <a> links to submitted or suspicious URLs
      const anchors = Array.from(container.querySelectorAll("a"));
      for (const a of anchors) {
        expect(a.getAttribute("href") ?? "").not.toContain("paypal-secure-login.example");
      }
    },
  );

  it("clearly distinguishes unavailable, error, not_requested, and negative check states", () => {
    const result = makeScanResponse({
      offline_analysis: false,
      future_security_checks: [
        {
          source_name: "dns",
          check_status: "negative",
          checked: true,
          direction: "reassuring",
          strength: "low",
          provider_version: null,
          timestamp_utc: "2026-11-20T10:30:00Z",
          summary: "Public DNS resolved without restricted IP issues.",
          error_state: null,
          limitations: [],
        },
        {
          source_name: "rdap",
          check_status: "unavailable",
          checked: false,
          direction: "unknown",
          strength: null,
          provider_version: null,
          timestamp_utc: null,
          summary: "RDAP lookup disabled on server.",
          error_state: null,
          limitations: [],
        },
        {
          source_name: "tls",
          check_status: "error",
          checked: true,
          direction: "unknown",
          strength: null,
          provider_version: null,
          timestamp_utc: "2026-11-20T10:30:00Z",
          summary: "TLS handshake timed out.",
          error_state: "TLS_TIMEOUT",
          limitations: [],
        },
        {
          source_name: "redirect_analysis",
          check_status: "not_requested",
          checked: false,
          direction: "unknown",
          strength: null,
          provider_version: null,
          timestamp_utc: null,
          summary: "Not requested.",
          error_state: null,
          limitations: [],
        },
      ],
    });

    render(
      <ScanResult
        result={result}
        onCopySummary={vi.fn()}
        onRescan={vi.fn()}
        isScanning={false}
      />,
    );

    expect(screen.getByTestId("check-status-dns")).not.toHaveTextContent(/Unavailable|Error/i);
    expect(screen.getByTestId("check-status-rdap")).toHaveTextContent(/Unavailable/i);
    expect(screen.getByTestId("check-status-tls")).toHaveTextContent(/Error/i);
    expect(screen.getByTestId("check-status-redirect_analysis")).toHaveTextContent(/Not selected/i);
  });

  it("expands Technical Details and labels raw ML score as benchmark-relative, not a calibrated probability", async () => {
    const user = userEvent.setup();
    const result = makeScanResponse();

    render(
      <ScanResult
        result={result}
        onCopySummary={vi.fn()}
        onRescan={vi.fn()}
        isScanning={false}
      />,
    );

    const toggle = screen.getByTestId("technical-details-toggle");
    expect(toggle).toHaveAttribute("aria-expanded", "false");

    await user.click(toggle);
    expect(toggle).toHaveAttribute("aria-expanded", "true");

    const techContent = screen.getByTestId("technical-details-content");
    expect(techContent).toHaveTextContent(
      /Benchmark-relative model score — not a calibrated probability\./i,
    );
    expect(techContent).toHaveTextContent(/random_forest/i);
    expect(techContent).toHaveTextContent(/risk_policy_v2/i);
  });

  it("preserves URLhaus malware_distribution threat category and never labels it phishing", () => {
    const liveBundle = makeUrlhausMalwareLiveBundle();
    const result = makeScanResponse({
      verdict: "likely_malicious",
      submitted_url: "https://dropper-files.example/payload.exe",
      domain_hostname: "dropper-files.example",
      offline_analysis: false,
      live_security: liveBundle,
      future_security_checks: [
        {
          source_name: "threat_intelligence",
          check_status: "positive",
          checked: true,
          direction: "concerning",
          strength: "strong",
          provider_version: "urlhaus-v1",
          timestamp_utc: "2026-11-20T10:30:00Z",
          summary: "URLhaus reported this address for malware distribution.",
          error_state: null,
          limitations: [],
        },
      ],
      explanation_text:
        "URLhaus reported this address for active malware distribution. Avoid downloading files from dropper-files.example.",
    });

    render(
      <ScanResult
        result={result}
        onCopySummary={vi.fn()}
        onRescan={vi.fn()}
        isScanning={false}
      />,
    );

    const checksCard = screen.getByTestId("security-checks-card");
    expect(checksCard).toHaveTextContent(/URLhaus \(abuse\.ch\)/i);
    expect(checksCard).toHaveTextContent(/Malware distribution/i);
    expect(checksCard).not.toHaveTextContent(/URLhaus.*Phishing/i);
  });
});

it("marks partial domain lookups without implying safety", () => {
  const bundle = makeUrlhausMalwareLiveBundle();
  bundle.requested_checks = ["dns", "rdap"];
  bundle.dns.status = "resolved";
  bundle.rdap.status = "timeout";
  const result = makeScanResponse({offline_analysis:false, live_security:bundle});
  render(<ScanResult result={result} onCopySummary={vi.fn()} onRescan={vi.fn()} isScanning={false} />);
  expect(screen.getByText(/Missing information does not confirm safety/i)).toHaveTextContent(/Registration timeout/i);
});
