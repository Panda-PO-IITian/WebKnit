import type { ReactNode } from "react";
import { Footer } from "../components/Footer";
import { Navbar } from "../components/Navbar";
import styles from "../components/layout.module.css";

export interface PublicLayoutProps {
  children: ReactNode;
  appVersion?: string | null;
  policyVersion?: string | null;
  onStartScanning?: () => void;
  skipLabel?: string;
}

export function PublicLayout({
  children,
  appVersion,
  policyVersion,
  onStartScanning,
  skipLabel = "Skip to scanner",
}: PublicLayoutProps) {
  return (
    <div className={styles.shell}>
      <a href="#main-content" className="skip-link">
        {skipLabel}
      </a>
      <Navbar onStartScanning={onStartScanning} />
      <main id="main-content" className={styles.main}>
        {children}
      </main>
      <Footer appVersion={appVersion} policyVersion={policyVersion} />
    </div>
  );
}
