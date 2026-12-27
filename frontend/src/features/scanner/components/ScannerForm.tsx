import { useState, type FormEvent } from "react";
import { AlertCircle, ClipboardPaste, Globe, Search, X } from "lucide-react";
import { Button } from "../../../components/ui/Button";
import { validateUrlClientSide } from "../utils/scanFormatter";
import styles from "./scanner.module.css";

export interface ScannerFormProps {
  url: string;
  onChangeUrl: (next: string) => void;
  advancedAvailable?: boolean;
  onSubmit: (url: string, advanced?: boolean) => void;
  isScanning: boolean;
  maxUrlLength: number;
  onPasteNotice?: (msg: string) => void;
}

export function ScannerForm({
  url,
  onChangeUrl,
  onSubmit,
  advancedAvailable = false,
  isScanning,
  maxUrlLength,
  onPasteNotice,
}: ScannerFormProps) {
  const [validationError, setValidationError] = useState<string | null>(null);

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
    // Do NOT silently prepend https:// — pass exact trimmed URL so backend remains authority
    const button = (event.nativeEvent as SubmitEvent).submitter;
    if (advancedAvailable && button?.getAttribute("value") === "advanced") {
      onSubmit(trimmed, true);
    } else {
      onSubmit(trimmed);
    }
  };

  const handlePaste = async () => {
    try {
      if (navigator.clipboard && typeof navigator.clipboard.readText === "function") {
        const pasted = await navigator.clipboard.readText();
        if (pasted.trim()) {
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

        <div className={styles.domainOption}>
          <div id="domain-notice">
            <strong>{advancedAvailable ? "Add domain checks" : "Advanced Scan unavailable"}</strong>{" "}
            {advancedAvailable
              ? "Advanced Scan shares the hostname with DNS resolvers and the domain with a registration service. Allow a few seconds. Avoid private names."
              : "You can still check URL patterns and domain identity offline."}
          </div>
          <button type="submit" value="advanced" disabled={!advancedAvailable || isScanning}
            aria-describedby="domain-notice" className={styles.domainButton}>
            Advanced Scan
          </button>
        </div>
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
