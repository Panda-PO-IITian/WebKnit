import { useMemo, useState } from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { Badge } from "../../../../components/ui/Badge";
import { Card } from "../../../../components/ui/Card";
import type { ResourceSlice } from "../../hooks/useResearchStore";
import type {
  BrandListResponse,
  ResearchOverviewResponse,
} from "../../schemas/researchTypes";
import {
  formatInt,
  formatPctValue,
  formatSnakeLabel,
} from "../../utils/researchFormatters";
import { CalloutBanner } from "../common/CalloutBanner";
import { ChartCard } from "../common/ChartCard";
import { MetricCard } from "../common/MetricCard";
import { SectionFrame } from "../common/SectionFrame";
import styles from "../common/research.module.css";

export interface DomainIntelligenceSectionProps {
  overview: ResourceSlice<ResearchOverviewResponse>;
  brands: ResourceSlice<BrandListResponse>;
  onRetryOverview: () => void;
  onRetryBrands: () => void;
}

const ENTITY_DISTINCTIONS = [
  {
    title: "Verified Official Organisation Domain",
    badge: "Reassuring ownership signal",
    tone: "success" as const,
    text: "Exact or official-subdomain match against WebKnit's independently verified registry. Confirms ownership only—never guarantees every hosted page or login session is safe.",
  },
  {
    title: "Lookalike / Impersonation Candidate",
    badge: "Concerning signal",
    tone: "suspicious" as const,
    text: "Unverified hostname imitating a known brand via typosquatting, brand+security wording, or Unicode UTS #39 confusable / mixed-script IDN characters.",
  },
  {
    title: "Brand Mention on Unverified Host",
    badge: "Weak contextual cue",
    tone: "warning" as const,
    text: "A known brand name appearing in a URL path, query parameter, or non-official subdomain is logged separately so benign references (such as articles or help links) are not overstated as domain impersonation.",
  },
  {
    title: "Shared-Hosting Provider Root vs Tenant",
    badge: "Contextual separation",
    tone: "info" as const,
    text: "Distinguishes a provider's own root site from user-controlled tenant pages (such as github.io or web.app), where any third party can publish arbitrary content.",
  },
  {
    title: "Unknown / Unrecognised Domain",
    badge: "Neutral — NOT malicious",
    tone: "neutral" as const,
    text: "Millions of legitimate personal, local, and business websites are absent from WebKnit's curated registry. Absence from the registry never proves a site is malicious.",
  },
];

export function DomainIntelligenceSection({
  overview,
  brands,
  onRetryOverview,
  onRetryBrands,
}: DomainIntelligenceSectionProps) {
  const [searchTerm, setSearchTerm] = useState("");
  const [selectedCategory, setSelectedCategory] = useState("all");

  const ovData = overview.data;
  const brandData = brands.data;

  const categoryCounts = useMemo(() => {
    const counts = new Map<string, number>();
    for (const item of brandData?.items ?? []) {
      counts.set(item.category, (counts.get(item.category) ?? 0) + 1);
    }
    return Array.from(counts.entries())
      .map(([cat, count]) => ({
        categoryKey: cat,
        categoryLabel: formatSnakeLabel(cat),
        count,
      }))
      .sort((a, b) => b.count - a.count);
  }, [brandData]);

  const regionCounts = useMemo(() => {
    const counts = new Map<string, number>();
    for (const item of brandData?.items ?? []) {
      counts.set(item.region, (counts.get(item.region) ?? 0) + 1);
    }
    return Array.from(counts.entries())
      .map(([region, count]) => ({ region: formatSnakeLabel(region), count }))
      .sort((a, b) => b.count - a.count);
  }, [brandData]);

  const filteredBrands = useMemo(() => {
    const q = searchTerm.trim().toLowerCase();
    return (brandData?.items ?? []).filter((item) => {
      if (selectedCategory !== "all" && item.category !== selectedCategory) return false;
      if (!q) return true;
      return (
        item.display_name.toLowerCase().includes(q) ||
        item.primary_domain.toLowerCase().includes(q) ||
        item.legal_entity.toLowerCase().includes(q)
      );
    });
  }, [brandData, searchTerm, selectedCategory]);

  const domainAuditMeta = (ovData?.sources ?? []).filter(
    (s) => s.artifact_id === "domain_intelligence_audit",
  );

  return (
    <SectionFrame
      id="domain-intelligence"
      title="Domain Intelligence & Verified Registry Coverage"
      description="Explore verified domains, lookalike names and shared hosting providers."
      isLoading={
        (overview.status === "loading" || overview.status === "idle") &&
        (brands.status === "loading" || brands.status === "idle")
      }
      error={overview.error && brands.error ? overview.error : null}
      onRetry={() => {
        onRetryOverview();
        onRetryBrands();
      }}
      artifactStatus={ovData?.status}
      sources={domainAuditMeta}
    >
      <div className={styles.kpiGrid}>
        <MetricCard
          label="Active Verified Organisations"
          value={formatInt(
            ovData?.verified_brand_count ?? brandData?.total_verified_organizations,
          )}
          badgeText={brandData?.registry_version ? `v${brandData.registry_version}` : undefined}
          badgeTone="info"
          caption={
            brandData?.last_updated
              ? `Registry last updated ${brandData.last_updated}`
              : "Independently verified organisations only."
          }
        />
        <MetricCard
          label="Verified Official Domains"
          value={formatInt(ovData?.verified_official_domain_count)}
          caption="Includes exact domains, official login portals, and RBI .bank.in migrations."
        />
        <MetricCard
          label="Shared-Hosting Providers"
          value={formatInt(ovData?.shared_hosting_provider_count)}
          caption="Tracked separately to distinguish platform roots from user-controlled tenants."
        />
        <MetricCard
          label="Benign FP Test Battery"
          value={formatPctValue(ovData?.key_findings?.domain_intelligence_false_positive_rate_pct)}
          badgeText="Domain checks"
          badgeTone="success"
          caption="False alarms among legitimate examples in the domain verification test."
        />
      </div>

      {/* Distinction Matrix */}
      <Card padding="md">
        <div className={styles.cardHeader}>
          <div>
            <h3 className={styles.cardTitle}>
              Five Domain Intelligence Distinctions Preserved by WebKnit
            </h3>
            <p className={styles.cardSub}>
              Domain evidence stays strictly independent of the ML classifier so conflicting signals
              can be reasoned about honestly.
            </p>
          </div>
          <Badge tone="neutral">Offline UTS #39 + PSL</Badge>
        </div>

        <div className={styles.twoCol}>
          {ENTITY_DISTINCTIONS.map((item) => (
            <Card key={item.title} padding="sm">
              <div
                style={{
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  gap: "8px",
                  flexWrap: "wrap",
                  marginBottom: "6px",
                }}
              >
                <strong style={{ fontSize: "var(--text-sm)", color: "var(--color-navy)" }}>
                  {item.title}
                </strong>
                <Badge tone={item.tone}>{item.badge}</Badge>
              </div>
              <p style={{ fontSize: "var(--text-xs)", color: "var(--color-text-secondary)", lineHeight: 1.55 }}>
                {item.text}
              </p>
            </Card>
          ))}
        </div>
      </Card>

      {brands.error ? (
        <CalloutBanner tone="danger" title="Verified brand directory unavailable">
          <span>
            The directory could not load ({brands.error.message}). Summary counts from
            research overview remain visible above.{" "}
          </span>
          <button
            type="button"
            onClick={onRetryBrands}
            style={{ textDecoration: "underline", fontWeight: 600, color: "inherit" }}
          >
            Retry brand directory
          </button>
        </CalloutBanner>
      ) : (
        brandData && (
          <>
            <div className={styles.twoCol}>
              <ChartCard
                title="Verified Organisations by Sector Category"
                subtitle={`Distribution of all ${formatInt(brandData.total_verified_organizations)} active organisations across ${categoryCounts.length} categories`}
                ariaLabel="Horizontal bar chart showing the number of verified organisations per sector category in WebKnit's brand registry."
                hasData={categoryCounts.length > 0}
                testId="brand-category-chart"
              >
                <ResponsiveContainer width="100%" height={340}>
                  <BarChart
                    data={categoryCounts}
                    layout="vertical"
                    margin={{ top: 8, right: 20, left: 16, bottom: 8 }}
                  >
                    <CartesianGrid strokeDasharray="3 3" stroke="#E5EAF2" horizontal={false} />
                    <XAxis type="number" allowDecimals={false} tick={{ fontSize: 11, fill: "#4B5C77" }} />
                    <YAxis
                      type="category"
                      dataKey="categoryLabel"
                      width={165}
                      tick={{ fontSize: 11, fill: "#17243D" }}
                    />
                    <Tooltip
                      formatter={(v: unknown) => [formatInt(Number(v)), "Organisations"]}
                      contentStyle={{ borderRadius: 10, borderColor: "#E5EAF2", fontSize: 12 }}
                    />
                    <Bar
                      dataKey="count"
                      name="Organisations"
                      fill="#20B8D4"
                      radius={[0, 4, 4, 0]}
                      isAnimationActive={false}
                    />
                  </BarChart>
                </ResponsiveContainer>
              </ChartCard>

              <Card padding="md">
                <div className={styles.cardHeader}>
                  <div>
                    <h3 className={styles.cardTitle}>Geographic Coverage &amp; Capabilities</h3>
                    <p className={styles.cardSub}>
                      Balanced coverage across Indian banking/payments/public portals and global
                      platforms
                    </p>
                  </div>
                </div>

                <div className={styles.tableWrap} style={{ marginBottom: "var(--space-4)" }}>
                  <table className={styles.dataTable}>
                    <thead>
                      <tr>
                        <th>Region</th>
                        <th className={styles.numCell}>Verified Organisations</th>
                      </tr>
                    </thead>
                    <tbody>
                      {regionCounts.map((r) => (
                        <tr key={r.region}>
                          <td>
                            <strong>{r.region}</strong>
                          </td>
                          <td className={styles.numCell}>{formatInt(r.count)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>

                <div className={styles.proseList}>
                  <div className={styles.proseListItem}>
                    <span className={styles.bulletDot} aria-hidden="true" />
                    <span>
                      <strong>Exact &amp; Official Subdomain Matching:</strong> Strict DNS label
                      boundary checks prevent substring spoofing (e.g., <code>paypal.evil.com</code>{" "}
                      never matches <code>paypal.com</code>).
                    </span>
                  </div>
                  <div className={styles.proseListItem}>
                    <span className={styles.bulletDot} aria-hidden="true" />
                    <span>
                      <strong>Lookalike &amp; UTS #39 IDN Detection:</strong> Evaluates bounded
                      edit-distance typosquatting, brand-token impersonation, Punycode decoding,
                      mixed scripts, and Unicode confusable skeletons offline.
                    </span>
                  </div>
                  <div className={styles.proseListItem}>
                    <span className={styles.bulletDot} aria-hidden="true" />
                    <span>
                      <strong>Coverage.</strong> The directory lists verified organisations. Shared hosting is
                      tracked separately because different organisations can use the same provider.
                    </span>
                  </div>
                </div>
              </Card>
            </div>

            <Card padding="md">
              <div className={styles.cardHeader}>
                <div>
                  <h3 className={styles.cardTitle}>
                    Active Verified Organisations Directory ({filteredBrands.length} of{" "}
                    {brandData.total_verified_organizations})
                  </h3>
                  <p className={styles.cardSub}>
                    Only verified organisations and their confirmed domains are listed.
                  </p>
                </div>
              </div>

              <div className={styles.controlBar} style={{ marginBottom: "var(--space-4)" }}>
                <label htmlFor="brand-search-input" className="sr-only">
                  Filter verified organisations by name or domain
                </label>
                <input
                  id="brand-search-input"
                  type="search"
                  className={styles.searchInput}
                  placeholder="Search organisation or primary domain..."
                  value={searchTerm}
                  onChange={(e) => setSearchTerm(e.target.value)}
                />

                <label htmlFor="brand-category-select" className="sr-only">
                  Filter by category
                </label>
                <select
                  id="brand-category-select"
                  className={styles.selectInput}
                  value={selectedCategory}
                  onChange={(e) => setSelectedCategory(e.target.value)}
                >
                  <option value="all">All categories ({brandData.categories_available.length})</option>
                  {brandData.categories_available.map((cat) => (
                    <option key={cat} value={cat}>
                      {formatSnakeLabel(cat)}
                    </option>
                  ))}
                </select>
              </div>

              <div className={styles.tableWrap}>
                <table className={styles.dataTable} data-testid="brands-directory-table">
                  <thead>
                    <tr>
                      <th>Organisation</th>
                      <th>Primary Domain</th>
                      <th className={styles.numCell}>Official Domains</th>
                      <th>Category</th>
                      <th>Region</th>
                      <th>User Content?</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredBrands.map((b) => (
                      <tr key={b.brand_id}>
                        <td>
                          <strong>{b.display_name}</strong>
                          <div style={{ fontSize: "0.7rem", color: "var(--color-text-muted)" }}>
                            {b.legal_entity}
                          </div>
                        </td>
                        <td className={styles.monoWrap}>{b.primary_domain}</td>
                        <td className={styles.numCell}>{b.official_domain_count}</td>
                        <td>
                          <Badge tone="neutral">{formatSnakeLabel(b.category)}</Badge>
                        </td>
                        <td>{formatSnakeLabel(b.region)}</td>
                        <td>
                          <Badge tone={b.hosts_user_generated_content ? "warning" : "neutral"}>
                            {b.hosts_user_generated_content ? "Hosts UGC" : "No"}
                          </Badge>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </Card>
          </>
        )
      )}

      <CalloutBanner tone="neutral" title="Coverage Boundaries">
        WebKnit&apos;s verified registry covers{" "}
        {formatInt(ovData?.verified_brand_count ?? brandData?.total_verified_organizations)} curated
        high-target organisations—it does not list every legitimate website on the internet. An
        unrecognised domain is never assumed malicious, and a verified official domain never
        guarantees that every hosted page or session is safe.
      </CalloutBanner>
    </SectionFrame>
  );
}
