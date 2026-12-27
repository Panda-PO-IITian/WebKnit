import { AdvancedScanOptions } from "./AdvancedScanOptions";
import { DEFAULT_LIVE_CHECK_OPTIONS, type LiveCheckOptions, type CapabilitiesResponse } from "../schemas/scanTypes";
import { detectSensitiveUrlParameters } from "../utils/urlRedaction";
import { useState, type FormEvent } from "react";
import { AlertCircle, ClipboardPaste, Globe, Search, X } from "lucide-react";
import { Button } from "../../../components/ui/Button";
import { validateUrlClientSide } from "../utils/scanFormatter";
import styles from "./scanner.module.css";

export interface ScannerFormProps {
  url: string;
  onChangeUrl: (next: string) => void;
  capabilities?: CapabilitiesResponse | null;
  onSubmit: (url: string, checks?: LiveCheckOptions, consent?: boolean) => void;
  isScanning: boolean;
  maxUrlLength: number;
  onPasteNotice?: (msg: string) => void;
}

export function ScannerForm({
  url,
  onChangeUrl,
  onSubmit,
  capabilities = null,
  isScanning,
  maxUrlLength,
  onPasteNotice,
}: ScannerFormProps) {
  const [validationError, setValidationError] = useState<string | null>(null);

  const [open, setOpen] = useState(false);
  const [checks, setChecks] = useState<LiveCheckOptions>(DEFAULT_LIVE_CHECK_OPTIONS);
  const [consent, setConsent] = useState(false);
  const selected = Object.keys(checks).filter(k => checks[k as keyof LiveCheckOptions]);
  const ready = selected.length > 0 && selected.every(k =>
    capabilities?.live_checks.some(c => c.check_name === k && c.available)
  ) && (!checks.threat_intelligence || consent);
  const assumeHttps = !/^https?:\/\//i.test(url.trim());
  const advancedUrl = assumeHttps ? "https://" + url.trim().replace(/^\/\//, "") : url.trim();
  const reset = () => {
    setConsent(false);
    setChecks(DEFAULT_LIVE_CHECK_OPTIONS);
    setOpen(false);
  };

  const handleSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (isScanning) return;

    const trimmed = url.trim();
    const err = validateUrlClientSide(trimmed, maxUrlLength);
    if (err) {
      setValidationError(err);
      return;
    }

    setValidationError(null);
    const button = (event.nativeEvent as SubmitEvent).submitter;
    if (button?.getAttribute("value") === "advanced") {
      if (!open || !ready) return;
      const issue = validateUrlClientSide(advancedUrl, maxUrlLength);
      if (issue) return setValidationError(issue);
      onSubmit(advancedUrl, checks, checks.threat_intelligence && consent);
    } else {
      onSubmit(trimmed);
    }
    reset();
  };

  const handlePaste = async () => {
    try {
      if (navigator.clipboard && typeof navigator.clipboard.readText === "function") {
        const pasted = await navigator.clipboard.readText();
        if (pasted.trim()) {
          setConsent(false);
          onChangeUrl(pasted.trim());
          setValidationError(null);
          onPasteNotice?.("Pasted web address from clipboard.");
          return;
        }
      }
      onPasteNotice?.("Clipboard is empty or inaccessible—press Ctrl+V directly inside the box.");
    } catch {
      onPasteNotice?.("Clipboard access was blocked—press Ctrl+V directly inside the input.");
    }
  };

  const handleClear = () => {
    setConsent(false);
    onChangeUrl("");
    setValidationError(null);
    document.getElementById("scanner-url-input")?.focus();
  };

  return (
    <form onSubmit={handleSubmit} noValidate>
      <div className={styles.urlFieldGroup}>
        <label htmlFor="scanner-url-input" className={styles.inputLabel}>
          Web address to inspect
        </label>

        <div className={styles.inputBar}>
          <div
            className={`${styles.inputShell} ${validationError ? styles.inputShellError : ""}`}
          >
            <Globe size={20} aria-hidden="true" className={styles.inputIcon} />
            <input
              id="scanner-url-input"
              name="url"
              type="text"
              inputMode="url"
              autoComplete="off"
              autoCapitalize="none"
              spellCheck={false}
              placeholder="https://example.com"
              className={styles.urlInput}
              value={url}
              onChange={(event) => {
                setConsent(false);
                onChangeUrl(event.target.value);
                if (validationError) setValidationError(null);
              }}
              aria-invalid={Boolean(validationError)}
              aria-describedby={validationError ? "scanner-url-error" : "scanner-url-hint"}
            />

            <div className={styles.inputInlineActions}>
              {url.length > 0 && (
                <button
                  type="button"
                  className={styles.inlineActionBtn}
                  onClick={handleClear}
                  disabled={isScanning}
                  aria-label="Clear URL input"
                >
                  <X size={14} aria-hidden="true" />
                  Clear
                </button>
              )}
              <button
                type="button"
                className={styles.inlineActionBtn}
                onClick={handlePaste}
                disabled={isScanning}
                aria-label="Paste URL from clipboard"
              >
                <ClipboardPaste size={14} aria-hidden="true" />
                Paste
              </button>
            </div>
          </div>

          <Button
            type="submit"
            aria-label={isScanning ? undefined : "Standard Scan URL"}
            variant="primary"
            size="lg"
            disabled={isScanning}
            className={styles.submitBtn}
          >
            <Search size={18} aria-hidden="true" />
            {isScanning ? "Scanning..." : "Standard Scan"}
          </Button>
        </div>

        <AdvancedScanOptions
          open={open} onToggleOpen={next => next ? setOpen(true) : reset()}
          capabilities={capabilities} options={checks} onChangeOptions={setChecks}
          thirdPartyConsent={consent} onChangeThirdPartyConsent={setConsent}
          sensitiveParameters={detectSensitiveUrlParameters(advancedUrl)} disabled={isScanning}
        />
        {open && (
          <div className={styles.domainOption}>
            <div id="domain-notice">
              {assumeHttps && <strong>Advanced Scan will use HTTPS when the scheme is missing. </strong>}
              Only selected checks run. Use public links without private data.
            </div>
            <button type="submit" value="advanced" disabled={!ready || isScanning}
              aria-describedby="domain-notice" className={styles.domainButton}>
              Run Advanced Scan
            </button>
          </div>
        )}
        <p id="scanner-url-hint" className="sr-only">
          Enter an HTTP or HTTPS web address and press Enter for a Standard Scan.
        </p>

        {validationError && (
          <p id="scanner-url-error" className={styles.validationError} role="alert">
            <AlertCircle size={16} aria-hidden="true" style={{ flexShrink: 0, marginTop: "2px" }} />
            <span>{validationError}</span>
          </p>
        )}
      </div>
    </form>
  );
}
