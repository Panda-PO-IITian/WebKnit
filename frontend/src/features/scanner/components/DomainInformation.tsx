import { Globe2 } from "lucide-react";
import { Badge } from "../../../components/ui/Badge";
import { Card } from "../../../components/ui/Card";
import type { DomainEvidenceBlock } from "../schemas/scanTypes";
import styles from "./result.module.css";

export interface DomainInformationProps {
  domainEvidence: DomainEvidenceBlock;
}

export function DomainInformation({ domainEvidence }: DomainInformationProps) {
  if (domainEvidence.status === "unavailable" || domainEvidence.status === "error") {
    return (
      <Card padding="md" data-testid="domain-information-card">
        <div className={styles.cardHeader}>
          <div className={styles.cardTitleGroup}>
            <Globe2 size={19} aria-hidden="true" color="#356DF3" />
            <h3 className={styles.cardTitle}>Domain &amp; brand identity</h3>
          </div>
          <Badge tone="warning">Unavailable</Badge>
        </div>
        <p className={styles.kvSubnote}>
          {domainEvidence.error_message ||
            "Domain and brand verification was unavailable during this scan."}
        </p>
      </Card>
    );
  }

  const dom = domainEvidence.domain_analysis;
  const official = domainEvidence.official_domain;
  const brand = domainEvidence.brand_analysis;
  const hosting = domainEvidence.hosting_analysis;
  const idn = domainEvidence.idn_analysis;

  const isOfficialVerified = official?.status === "verified";
  const impersonations = brand?.possible_impersonations ?? [];
  const lookalikes = brand?.possible_lookalikes ?? [];

  return (
    <Card padding="md" data-testid="domain-information-card">
      <div className={styles.cardHeader}>
        <div className={styles.cardTitleGroup}>
          <Globe2 size={19} aria-hidden="true" color="#356DF3" />
          <h3 className={styles.cardTitle}>Domain &amp; brand identity</h3>
        </div>
        {isOfficialVerified ? (
          <Badge tone="success">Verified organisation</Badge>
        ) : impersonations.length > 0 || lookalikes.length > 0 ? (
          <Badge tone="suspicious">Imitation warning</Badge>
        ) : (
          <Badge tone="neutral">Not in brand registry</Badge>
        )}
      </div>

      <dl className={styles.kvList}>
        <div className={styles.kvRow}>
          <dt className={styles.kvLabel}>Main hostname</dt>
          <dd className={`${styles.kvValue} wk-mono`}>
            {dom?.unicode_hostname || dom?.ascii_hostname || "—"}
          </dd>
          {dom && dom.unicode_hostname !== dom.ascii_hostname && (
            <span className={styles.kvSubnote}>ASCII Punycode: {dom.ascii_hostname}</span>
          )}
        </div>

        <div className={styles.kvRow}>
          <dt className={styles.kvLabel}>Registrable domain</dt>
          <dd className={`${styles.kvValue} wk-mono`}>
            {dom?.is_ip ? "Direct IP address (no domain name)" : dom?.registrable_domain || "—"}
          </dd>
        </div>

        <div className={styles.kvRow}>
          <dt className={styles.kvLabel}>Brand registry match</dt>
          {isOfficialVerified && official ? (
            <>
              <dd className={styles.kvValue}>
                {official.display_name} ({official.matched_domain})
              </dd>
              <span className={styles.kvSubnote}>
                {official.hosts_user_generated_content
                  ? "This official platform hosts user-contributed content; matching the domain does not guarantee every hosted page is safe."
                  : "Matching an official organisation domain is reassuring for ownership, though it does not guarantee every individual page is safe."}
              </span>
            </>
          ) : (
            <>
              <dd className={styles.kvValue}>Not listed in WebKnit&apos;s verified brand registry</dd>
              <span className={styles.kvSubnote}>
                Many legitimate websites are not in the registry—absence alone does not mean a
                website is malicious.
              </span>
            </>
          )}
        </div>

        {(impersonations.length > 0 || lookalikes.length > 0) && (
          <div className={styles.kvRow}>
            <dt className={styles.kvLabel}>Possible brand imitation</dt>
            <dd className={styles.kvValue}>
              {[...impersonations, ...lookalikes]
                .slice(0, 3)
                .map((cand) => `${cand.display_name} (official: ${cand.official_reference_domain})`)
                .join("; ")}
            </dd>
            <span className={styles.kvSubnote}>
              {(impersonations[0] || lookalikes[0]).detail}
            </span>
          </div>
        )}

        {hosting && hosting.is_shared_hosting && (
          <div className={styles.kvRow}>
            <dt className={styles.kvLabel}>Hosting platform</dt>
            <dd className={styles.kvValue}>
              {hosting.provider_name || "Shared hosting platform"}{" "}
              {hosting.hosting_classification === "user_controlled_tenant"
                ? "(user-controlled tenant)"
                : ""}
            </dd>
            <span className={styles.kvSubnote}>
              Shared-hosting platforms host independent user pages; the hosting provider alone
              neither proves legitimacy nor proves malicious intent.
            </span>
          </div>
        )}

        {idn && (idn.is_idn || idn.has_mixed_scripts || idn.is_confusable_with_verified_brand) && (
          <div className={styles.kvRow}>
            <dt className={styles.kvLabel}>Internationalised characters (IDN)</dt>
            <dd className={styles.kvValue}>
              {idn.is_confusable_with_verified_brand
                ? "Lookalike characters detected"
                : idn.has_mixed_scripts
                  ? "Mixed alphabet scripts detected"
                  : "Internationalised domain name"}
            </dd>
            <span className={styles.kvSubnote}>
              Scripts observed: {idn.scripts_detected.join(", ") || "Unknown"}
            </span>
          </div>
        )}
      </dl>
    </Card>
  );
}
