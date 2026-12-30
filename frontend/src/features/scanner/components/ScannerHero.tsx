import { Layers, Link2, Lock, ShieldCheck } from "lucide-react";
import { Card } from "../../../components/ui/Card";
import type { CapabilitiesResponse, LiveCheckOptions } from "../schemas/scanTypes";
import { BatchScannerForm } from "./BatchScannerForm";
import { ScannerForm } from "./ScannerForm";
import styles from "./scanner.module.css";

export interface ScannerHeroProps {
  mode: "single" | "batch";
  onModeChange: (next: "single" | "batch") => void;
  url: string;
  onChangeUrl: (next: string) => void;
  batchText: string;
  onChangeBatchText: (next: string) => void;
  capabilities: CapabilitiesResponse | null;
  backendReachable: boolean | null;
  onRetry?: () => void;
  isScanning: boolean;
  onSubmitSingle: (url: string, checks?: LiveCheckOptions, consent?: boolean) => void;
  onSubmitBatch: (urls: string[]) => void;
  onPasteNotice?: (msg: string) => void;
}

export function ScannerHero({
  mode,
  onModeChange,
  url,
  onChangeUrl,
  batchText,
  onChangeBatchText,
  capabilities,
  backendReachable,
  onRetry,
  isScanning,
  onSubmitSingle,
  onSubmitBatch,
  onPasteNotice,
}: ScannerHeroProps) {
  const maxUrlLen = capabilities?.max_url_length ?? 2048;
  const maxBatch = capabilities?.max_batch_size_offline ?? 20;

  return (
    <section id="scanner" className={styles.heroSection} aria-labelledby="hero-heading">
      <div className={styles.heroBackdrop} aria-hidden="true">
        <img
          src="/illustrations/network-mesh.svg"
          alt=""
          className={styles.heroMeshImg}
          width={1160}
          height={290}
        />
      </div>

      <div className={`wk-container ${styles.heroInner}`}>
        <div className={`${styles.heroCopy} wk-animate-enter`}>
          <span className={styles.heroEyebrow}>
            <ShieldCheck size={14} aria-hidden="true" />
            Evidence-based URL security analysis
          </span>
          <h1 id="hero-heading" className={styles.heroTitle}>
            Before you click, let&apos;s take a closer look.
          </h1>
          <p className={styles.heroSubtitle}>
            Check a link for phishing signs. Get a risk assessment and practical steps before you open it.
          </p>
        </div>

        <div className={`${styles.scannerWrap} wk-animate-enter`}>
          <Card elevated padding="none" className={styles.scannerCard}>
            <div className={styles.scannerTopBar}>
              <div className={styles.modeTabs} role="tablist" aria-label="Scanner mode"
                onKeyDown={(event) => {
                  if (!["ArrowLeft", "ArrowRight", "Home", "End"].includes(event.key) || isScanning) return;
                  event.preventDefault();
                  const single = event.key === "Home" || (event.key !== "End" && mode === "batch");
                  onModeChange(single ? "single" : "batch");
                  event.currentTarget.querySelectorAll("button")[single ? 0 : 1]?.focus();
                }}>
                <button
                  type="button"
                  role="tab"
                  aria-selected={mode === "single"}
                  className={`${styles.modeTab} ${mode === "single" ? styles.modeTabActive : ""}`}
                  onClick={() => onModeChange("single")}
                  disabled={isScanning}
                >
                  <Link2 size={15} aria-hidden="true" />
                  Single URL
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={mode === "batch"}
                  className={`${styles.modeTab} ${mode === "batch" ? styles.modeTabActive : ""}`}
                  onClick={() => onModeChange("batch")}
                  disabled={isScanning}
                >
                  <Layers size={15} aria-hidden="true" />
                  Batch Scan
                </button>
              </div>

              <div className={styles.modeStatusPill} aria-live="polite">
                <span
                  className={`${styles.statusDot} ${
                    backendReachable !== true ? styles.statusDotOffline : styles.statusDotOk
                  }`}
                  aria-hidden="true"
                />
                {backendReachable === null ? "Connecting to scanner…" : backendReachable ? (
                  "Offline analysis active"
                ) : (
                  <>Checks unavailable
                    <button type="button" style={{textDecoration:"underline",cursor:"pointer"}} onClick={onRetry}>
                      Retry connection
                    </button>
                  </>
                )}
              </div>
            </div>

            {mode === "single" ? (
              <ScannerForm
                url={url}
                onChangeUrl={onChangeUrl}
                capabilities={backendReachable === false ? null : capabilities}
                onSubmit={onSubmitSingle}
                isScanning={isScanning}
                maxUrlLength={maxUrlLen}
                onPasteNotice={onPasteNotice}
              />
            ) : (
              <BatchScannerForm
                batchText={batchText}
                onChangeBatchText={onChangeBatchText}
                onSubmit={onSubmitBatch}
                isScanning={isScanning}
                maxBatchSize={maxBatch}
                liveModeActive={false}
              />
            )}
          </Card>

          <div className={styles.privacyFootbar}>
            <span className={styles.privacyFootItem}>
              <Lock size={13} aria-hidden="true" />
              No server-side scan history retained
            </span>
            <span className={styles.privacyFootItem}>
              Standard and batch scans never visit the site
            </span>
            <span className={styles.privacyFootItem}>
              A low risk score cannot guarantee safety
            </span>
          </div>
        </div>
      </div>
    </section>
  );
}
