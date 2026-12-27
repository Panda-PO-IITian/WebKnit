import { DatabaseZap, EyeOff, Scale, ShieldAlert } from "lucide-react";
import { Badge } from "../../components/ui/Badge";
import { Card } from "../../components/ui/Card";
import styles from "../how-it-works/sections.module.css";

const PRIVACY_PILLARS = [
  {
    title: "Offline analysis by default",
    text: "Standard scans inspect URL structure and domain identity locally on the backend without connecting to the destination website or transmitting the URL to external APIs.",
    icon: EyeOff,
  },
  {
    title: "No automatic external lookups",
    text: "Advanced Scan shares the hostname with DNS resolvers and the registered domain with a registration service. The path and query stay with WebKnit. Standard scans use no external lookups.",
    icon: ShieldAlert,
  },
  {
    title: "No server-side scan history & automatic redaction",
    text: "WebKnit does not store submitted URLs in a server database. Optional browser-local history is capped at 20 snapshots and strips sensitive parameters (such as tokens, keys, or passwords) before saving.",
    icon: DatabaseZap,
  },
  {
    title: "Honest security boundaries",
    text: "No automated scanner can guarantee that a website is completely safe or malicious. WebKnit reports what the available evidence shows—including gaps and conflicting signals.",
    icon: Scale,
  },
] as const;

export default function PrivacyInformation() {
  return (
    <section id="privacy" className={styles.section} aria-labelledby="privacy-heading">
      <div className="wk-container">
        <div className={styles.sectionHeader}>
          <span className={styles.sectionEyebrow}>Trust &amp; Privacy</span>
          <h2 id="privacy-heading" className={styles.sectionTitle}>
            Built to inform you—not track your links
          </h2>
          <p className={styles.sectionLead}>
            Submitted links often come from private messages or account notifications. WebKnit
            treats every URL conservatively by default.
          </p>
        </div>

        <div className={styles.privacyGrid}>
          {PRIVACY_PILLARS.map((pillar) => {
            const Icon = pillar.icon;
            return (
              <Card key={pillar.title} padding="md" className={styles.privacyCard}>
                <span className={styles.privacyIcon} aria-hidden="true">
                  <Icon size={19} />
                </span>
                <div>
                  <h3 className={styles.privacyTitle}>{pillar.title}</h3>
                  <p className={styles.privacyText}>{pillar.text}</p>
                </div>
              </Card>
            );
          })}
        </div>

        <div id="about">
          <Card padding="lg" className={styles.aboutCard}>
            <div className={styles.aboutTop}>
              <h3 className={styles.aboutTitle}>About WebKnit</h3>
              <Badge tone="info">Statistical ML + Evidence Synthesis</Badge>
            </div>
            <p className={styles.aboutText}>
              WebKnit is a phishing URL detection and Statistical Machine Learning research
              platform. Its public scanner separates URL pattern classification and independent
              organisation and lookalike domain verification into distinct evidence layers before
              synthesizing a single plain-English explanation for every scan.
            </p>
            <div className={styles.aboutMetaList}>
              <span>36 URL lexical features</span>
              <span>Independent domain &amp; brand verification</span>
              <span>Offline-first privacy defaults</span>
              <span>Plain-English evidence synthesis</span>
            </div>
          </Card>
        </div>
      </div>
    </section>
  );
}
