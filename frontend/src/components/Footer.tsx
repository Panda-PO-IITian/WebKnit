import { Link, useInRouterContext } from "react-router-dom";
import { BrandLogo } from "./BrandLogo";
import styles from "./layout.module.css";

export interface FooterProps {
  appVersion?: string | null;
  policyVersion?: string | null;
}

export function Footer({ appVersion, policyVersion }: FooterProps) {
  const inRouter = useInRouterContext();

  return (
    <footer className={styles.footer}>
      <div className="wk-container">
        <div className={styles.footerTop}>
          <div className={styles.footerBrandCol}>
            <BrandLogo size="sm" />
            <p className={styles.footerTagline}>
              WebKnit inspects URL structure and verified domain identity offline to deliver clear,
              evidence-backed phishing assessments without exaggerated safety guarantees.
            </p>
          </div>

          <nav className={styles.footerNav} aria-label="Footer navigation">
            {inRouter ? (
              <>
                <Link to="/" className={styles.footerLink}>
                  Scanner
                </Link>
                <Link to="/#how-it-works" className={styles.footerLink}>
                  How it works
                </Link>
                <Link to="/#privacy" className={styles.footerLink}>
                  Privacy
                </Link>
                <Link to="/#about" className={styles.footerLink}>
                  About
                </Link>
                <Link to="/research" className={styles.footerLink}>
                  Research
                </Link>
              </>
            ) : (
              <>
                <a href="#scanner" className={styles.footerLink}>
                  Scanner
                </a>
                <a href="#how-it-works" className={styles.footerLink}>
                  How it works
                </a>
                <a href="#privacy" className={styles.footerLink}>
                  Privacy
                </a>
                <a href="#about" className={styles.footerLink}>
                  About
                </a>
                <a href="/research" className={styles.footerLink}>
                  Research
                </a>
              </>
            )}
          </nav>
        </div>

        <div className={styles.footerBottom}>
          <p>
            WebKnit — Evidence-based URL security assessment. Scans do not guarantee page safety.
          </p>
          <div style={{ display: "flex", gap: "8px", flexWrap: "wrap" }}>
            {appVersion && <span className={styles.versionPill}>API v{appVersion}</span>}
            {policyVersion && <span className={styles.versionPill}>{policyVersion}</span>}
          </div>
        </div>
      </div>
    </footer>
  );
}
