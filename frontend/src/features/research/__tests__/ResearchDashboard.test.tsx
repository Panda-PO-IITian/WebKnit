import { describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { AppProviders } from "../../../app/providers";
import ResearchDashboardPage from "../pages/ResearchDashboardPage";
import {
  MOCK_RESEARCH_PCA, MOCK_RESEARCH_CLUSTERING,
  MOCK_BRANDS_LIST,
  MOCK_CURRENT_MODEL,
  MOCK_RESEARCH_DATASET,
  MOCK_RESEARCH_EXPLAINABILITY,
  MOCK_RESEARCH_METRICS,
  MOCK_RESEARCH_MODELS,
  MOCK_RESEARCH_OVERVIEW,
} from "../../../test/researchFixtures";

function setupResearchFetchMock(overrides: Partial<Record<string, () => Response>> = {}) {
  const counts: Record<string, number> = {};

  const spy = vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
    const rawUrl =
      typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    const pathname = new URL(rawUrl, "http://127.0.0.1:8000").pathname;
    counts[pathname] = (counts[pathname] ?? 0) + 1;

    if (overrides[pathname]) {
      return overrides[pathname]!();
    }

    const jsonResp = (data: unknown) =>
      new Response(JSON.stringify(data), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });

    switch (pathname) {
      case "/api/v1/research/pca": return jsonResp(MOCK_RESEARCH_PCA);
      case "/api/v1/research/clustering": return jsonResp(MOCK_RESEARCH_CLUSTERING);
      case "/api/v1/research/overview":
        return jsonResp(MOCK_RESEARCH_OVERVIEW);
      case "/api/v1/research/dataset":
        return jsonResp(MOCK_RESEARCH_DATASET);
      case "/api/v1/research/models":
        return jsonResp(MOCK_RESEARCH_MODELS);
      case "/api/v1/research/metrics":
        return jsonResp(MOCK_RESEARCH_METRICS);
      case "/api/v1/research/explainability":
        return jsonResp(MOCK_RESEARCH_EXPLAINABILITY);
      case "/api/v1/brands":
        return jsonResp(MOCK_BRANDS_LIST);
      case "/api/v1/models/current":
        return jsonResp(MOCK_CURRENT_MODEL);
      default:
        return new Response("Not Found", { status: 404 });
    }
  });

  return { spy, counts };
}

function renderResearchRoute() {
  window.history.replaceState(null, "", "/research");
  return render(
    <AppProviders>
      <MemoryRouter initialEntries={["/research"]}>
        <Routes>
          <Route path="/research" element={<ResearchDashboardPage />} />
          <Route path="/" element={<div data-testid="scanner-home-stub">Scanner Home</div>} />
        </Routes>
      </MemoryRouter>
    </AppProviders>,
  );
}

describe("WebKnit Researcher Dashboard (/research)", () => {
  it("displays seven navigation sections, hides regression, caches fetches, and links back to scanner", async () => {
    const user = userEvent.setup({ delay: null });
    const { counts } = setupResearchFetchMock();

    const { container } = renderResearchRoute();

    expect(screen.getByRole("heading", { name: "WebKnit Research" })).toBeInTheDocument();
    expect(screen.getByText(/Read-only research view/i)).toBeInTheDocument();

    // Exactly 7 visible research sections in both desktop sidebar and mobile strip
    const expectedTabs = [
      "overview",
      "datasets",
      "models",
      "features",
      "domain-intelligence",
      "pca-clustering",
      "findings",
    ];
    for (const id of expectedTabs) {
      expect(screen.getByTestId(`research-tab-${id}`)).toBeInTheDocument();
      expect(screen.getByTestId(`mobile-research-tab-${id}`)).toBeInTheDocument();
    }
    expect(screen.queryByTestId("research-tab-regression")).not.toBeInTheDocument();
    expect(screen.queryByTestId("mobile-research-tab-regression")).not.toBeInTheDocument();

    // Overview KPIs rendered from real API response
    await waitFor(() => {
      expect(screen.getByText("91.87%")).toBeInTheDocument();
    });
    expect(screen.getByText("58")).toBeInTheDocument();
    expect(screen.getByText("36")).toBeInTheDocument();
    expect(screen.getByText(/How to read these numbers/i)).toBeInTheDocument();

    // Hidden experiment terms must not appear anywhere in rendered Overview DOM
    expect(container.textContent).not.toMatch(/RT-IoT2022|Ridge|Lasso|\bOLS\b|4 Tracks/i);

    // Switch to Datasets, then back to Overview — must NOT re-fetch overview or dataset
    await user.click(screen.getByTestId("research-tab-datasets"));
    await waitFor(() => {
      expect(screen.getByText("UCI PhiUSIIL Phishing URL Dataset")).toBeInTheDocument();
    });
    await user.click(screen.getByTestId("research-tab-overview"));
    await user.click(screen.getByTestId("research-tab-datasets"));

    expect(counts["/api/v1/research/overview"]).toBe(1);
    expect(counts["/api/v1/research/dataset"]).toBe(1);
    expect(counts["/api/v1/research/pca"]).toBeUndefined();
    expect(counts["/api/v1/research/clustering"]).toBeUndefined();
    expect(counts["/api/v1/research/regression"]).toBeUndefined();

    await user.click(screen.getByTestId("research-tab-pca-clustering"));
    await waitFor(() => expect(counts["/api/v1/research/clustering"]).toBe(1));
    expect(counts["/api/v1/research/pca"]).toBe(1);
    expect(await screen.findByText("PCA & Unsupervised Clustering")).toBeInTheDocument();
    // Back link navigates cleanly to public scanner route
    await user.click(screen.getByRole("link", { name: /Back to URL Scanner/i }));
    expect(await screen.findByTestId("scanner-home-stub")).toBeInTheDocument();
  });

  it("shows internal splits, six classifiers, confusion matrix and score caveat", async () => {
    const user = userEvent.setup({ delay: null });
    setupResearchFetchMock();
    renderResearchRoute();

    await user.click(screen.getByTestId("research-tab-models"));

    await waitFor(() => {
      expect(screen.getByTestId("model-comparison-table")).toBeInTheDocument();
    });

    // All 6 models rendered
    expect(screen.getByTestId("model-row-logistic_regression")).toBeInTheDocument();
    expect(screen.getByTestId("model-row-decision_tree")).toBeInTheDocument();
    expect(screen.getByTestId("model-row-random_forest")).toBeInTheDocument();
    expect(screen.getByTestId("model-row-knn")).toBeInTheDocument();
    expect(screen.getByTestId("model-row-naive_bayes")).toBeInTheDocument();
    expect(screen.getByTestId("model-row-svm")).toBeInTheDocument();

    expect(screen.getByTestId("model-scope")).toHaveTextContent(
      /Benchmark-relative model score — not a calibrated probability\./i,
    );
    expect(screen.queryByRole("tab", {name: /External URL-Phish/i})).toBeNull();

    const svm = screen.getByTestId("model-row-svm").querySelector("button")!;
    svm.focus();
    await user.keyboard("{Enter}");
    expect(svm).toHaveAttribute("aria-pressed", "true");
    await user.click(screen.getByTestId("model-row-random_forest"));

    // Confusion matrix renders exact TN/FP/FN/TP counts
    const cm = screen.getByTestId("confusion-matrix-grid");
    expect(cm).toHaveTextContent("85,184");
    expect(cm).toHaveTextContent("41,032");

    const validation = screen.getByRole("tab", {name: /Validation/});
    await user.click(validation);
    expect(validation).toHaveAttribute("aria-selected", "true");
  });

  it("renders Feature Analysis, searchable Domain Intelligence, and phishing-focused Findings & Limitations without PCA/Clustering/Regression", async () => {
    const user = userEvent.setup({ delay: null });
    const { counts } = setupResearchFetchMock();
    const { container } = renderResearchRoute();

    // Feature Analysis
    await user.click(screen.getByTestId("research-tab-features"));
    await waitFor(() => {
      expect(screen.getByTestId("feature-importance-chart")).toBeInTheDocument();
    });
    expect(screen.getByTestId("research-section-features")).toHaveTextContent(
      /does not prove that a feature causes phishing/i,
    );
    expect(screen.getByRole("heading", { name: /Why HTTPS/i })).toBeInTheDocument();

    // Expand full feature ranking table
    await user.click(screen.getByTestId("full-feature-ranking-toggle"));
    expect(screen.getAllByText("subdomain_to_host_ratio").length).toBeGreaterThanOrEqual(1);

    // Domain Intelligence search & filtering
    await user.click(screen.getByTestId("research-tab-domain-intelligence"));
    await waitFor(() => {
      expect(screen.getByTestId("brands-directory-table")).toBeInTheDocument();
    });
    const searchInput = screen.getByPlaceholderText(/Search organisation or primary domain/i);
    await user.type(searchInput, "sbi");
    expect(screen.getByText("State Bank of India (SBI)")).toBeInTheDocument();
    expect(screen.queryByText("PayPal")).not.toBeInTheDocument();

    // Findings & Limitations retains phishing findings while excluding PCA/Clustering/Regression
    await user.click(screen.getByTestId("research-tab-findings"));
    await waitFor(() => {
      expect(screen.getByTestId("error-samples-explorer")).toBeInTheDocument();
    });
    const findingsSection = screen.getByTestId("research-section-findings");
    expect(findingsSection).toHaveTextContent(/91\.87%/i);
    expect(findingsSection).not.toHaveTextContent(/30\.35%/i);
    expect(findingsSection).toHaveTextContent(/Domain structure matters/i);
    expect(container.textContent).not.toMatch(
      /RT-IoT2022|Ridge|Lasso|\bOLS\b|regression_lab/i,
    );
    expect(counts["/api/v1/research/pca"]).toBeUndefined();
    expect(counts["/api/v1/research/clustering"]).toBeUndefined();
    expect(counts["/api/v1/research/regression"]).toBeUndefined();
  });

  it("isolates partial endpoint failures (HTTP 503 on /api/v1/brands) without breaking Domain Intelligence summary counts, and supports Retry", async () => {
    const user = userEvent.setup({ delay: null });
    let failBrands = true;

    setupResearchFetchMock({
      "/api/v1/brands": () => {
        if (failBrands) {
          return new Response(
            JSON.stringify({
              error: {
                code: "BRAND_REGISTRY_UNAVAILABLE",
                message: "Brand registry temporarily unavailable.",
              },
            }),
            { status: 503, headers: { "Content-Type": "application/json" } },
          );
        }
        return new Response(JSON.stringify(MOCK_BRANDS_LIST), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      },
    });

    renderResearchRoute();
    await user.click(screen.getByTestId("research-tab-domain-intelligence"));

    // Brand directory shows honest error banner while summary KPI counts still render cleanly
    await waitFor(() => {
      expect(screen.getByText(/Verified brand directory unavailable/i)).toBeInTheDocument();
    });
    expect(screen.getByText("58")).toBeInTheDocument();

    // Retry recovers brand directory cleanly
    failBrands = false;
    await user.click(screen.getByRole("button", { name: /Retry brand directory/i }));
    await waitFor(() => {
      expect(screen.getByTestId("brands-directory-table")).toBeInTheDocument();
    });
    expect(screen.getByText("PayPal")).toBeInTheDocument();
  });

  it("displays partial-artifact warnings honestly when backend returns status='partial'", async () => {
    const user = userEvent.setup({ delay: null });
    setupResearchFetchMock({
      "/api/v1/research/dataset": () =>
        new Response(
          JSON.stringify({
            ...MOCK_RESEARCH_DATASET,
            status: "partial",
            sources: [
              {
                artifact_id: "dataset_catalog",
                status: "available",
                schema_version: "1.0",
                generated_at_utc: "2026-11-20T03:50:00Z",
                note: null,
              },
              {
                artifact_id: "source_lineage",
                status: "unavailable",
                schema_version: null,
                generated_at_utc: null,
                note: "Missing optional artifact",
              },
            ],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        ),
    });

    renderResearchRoute();
    await user.click(screen.getByTestId("research-tab-datasets"));

    await waitFor(() => {
      expect(
        screen.getByText(/Some optional research artifacts are unavailable/i),
      ).toBeInTheDocument();
    });
    expect(screen.getByText("source_lineage")).toBeInTheDocument();
  });
});

it("supports keyboard section selection and linkable research views", async () => {
  setupResearchFetchMock();
  renderResearchRoute();
  const user = userEvent.setup({ delay: null });
  screen.getByTestId("research-tab-overview").focus();
  await user.keyboard("{ArrowDown}");
  expect(screen.getByTestId("research-tab-datasets")).toHaveFocus();
  expect(window.location.hash).toBe("#datasets");
  await user.keyboard("{End}");
  expect(screen.getByTestId("research-tab-findings")).toHaveAttribute("aria-selected", "true");
  await user.keyboard("{Home}");
  expect(screen.getByTestId("research-tab-overview")).toHaveFocus();
});
