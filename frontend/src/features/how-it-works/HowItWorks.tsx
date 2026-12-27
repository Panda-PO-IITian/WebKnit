import {
  Cpu,
  FileSearch,
  Globe,
  Lock,
  MessageSquareText,
  Radar,
  ScanSearch,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import { Card } from "../../components/ui/Card";
import styles from "./sections.module.css";

const STEPS = [
  {
    number: "01",
    title: "Paste a link or batch of URLs",
    description:
      "Enter a single web address or switch to Batch Scan (up to 20 URLs per batch). WebKnit validates syntax locally before contacting the scanning service.",
    icon: ScanSearch,
  },
  {
    number: "02",
    title: "Independent evidence checks run",
    description:
      "WebKnit evaluates 36 URL lexical features alongside independent brand and lookalike domain checks offline—without opening or connecting to the submitted website.",
    icon: FileSearch,
  },
  {
    number: "03",
    title: "Review one clear explanation",
    description:
      "Rather than showing a bare risk score, WebKnit synthesizes supporting, reassuring, and conflicting signals into a single plain-English verdict and practical guidance.",
    icon: MessageSquareText,
  },
] as const;

const CAPABILITIES = [
  {
    title: "URL Structure & ML Pattern Analysis",
    description:
      "Inspects 36 lexical, character, and path features offline using WebKnit's Statistical Machine Learning classifier without opening the submitted destination.",
    icon: Cpu,
  },
  {
    title: "Domain & Brand Impersonation Checks",
    description:
      "Distinguishes verified official organisation domains from lookalike hostnames, punycode tricks, misleading subdomains, and multi-tenant shared hosting.",
    icon: ShieldCheck,
  },
  {
    title: "Offline-First Link Safety",
    description:
      "Evaluates submitted addresses locally without fetching, rendering, or executing the destination webpage—preventing unsolicited redirects or tracking calls.",
    icon: Globe,
  },
  {
    title: "Optional domain checks",
    description:
      "Advanced Scan shares the hostname with DNS resolvers and the registered domain with a registration service. The path and query stay with WebKnit. Standard scans use no external lookups.",
    icon: Radar,
  },
  {
    title: "Transparent Conflict Recognition",
    description:
      "Highlights mixed signals and evidence limits honestly instead of forcing false certainty when URL structure and domain ownership disagree.",
    icon: Sparkles,
  },
  {
    title: "Privacy-Respecting Browser History",
    description:
      "Stores up to 20 recent scan snapshots solely in your browser and automatically redacts tokens, session IDs, and credential-like query parameters.",
    icon: Lock,
  },
] as const;

export default function HowItWorks() {
  return (
    <section
      id="how-it-works"
      className={`${styles.section} ${styles.sectionAlt}`}
      aria-labelledby="how-it-works-heading"
    >
      <div className="wk-container">
        <div className={styles.sectionHeader}>
          <span className={styles.sectionEyebrow}>How WebKnit works</span>
          <h2 id="how-it-works-heading" className={styles.sectionTitle}>
            Clear evidence, step by step
          </h2>
          <p className={styles.sectionLead}>
            Every scan combines independent URL-structure classification and domain-identity
            verification so you can see what triggered an alert and why.
          </p>
        </div>

        <div className={styles.stepsGrid}>
          {STEPS.map((step) => {
            const Icon = step.icon;
            return (
              <Card key={step.number} padding="md" className={styles.stepCard}>
                <div className={styles.stepTopRow}>
                  <span className={styles.stepNum}>Step {step.number}</span>
                  <span className={styles.stepIconWrap} aria-hidden="true">
                    <Icon size={19} />
                  </span>
                </div>
                <h3 className={styles.stepTitle}>{step.title}</h3>
                <p className={styles.stepDesc}>{step.description}</p>
              </Card>
            );
          })}
        </div>

        <div className={styles.capHeader}>
          <h3 className={styles.capTitle}>What WebKnit checks for you</h3>
          <p className={styles.sectionLead}>
            Built around real, verifiable analysis layers—never hidden heuristics or fabricated
            percentages.
          </p>
        </div>

        <div className={styles.capGrid}>
          {CAPABILITIES.map((cap) => {
            const Icon = cap.icon;
            return (
              <Card key={cap.title} padding="md" className={styles.capCard}>
                <span className={styles.capIcon} aria-hidden="true">
                  <Icon size={18} />
                </span>
                <h4 className={styles.capCardTitle}>{cap.title}</h4>
                <p className={styles.capCardDesc}>{cap.description}</p>
              </Card>
            );
          })}
        </div>
      </div>
    </section>
  );
}
