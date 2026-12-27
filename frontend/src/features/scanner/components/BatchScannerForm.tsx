import { useMemo, useState, type FormEvent } from "react";
import { AlertCircle, Layers, X } from "lucide-react";
import { Badge } from "../../../components/ui/Badge";
import { Button } from "../../../components/ui/Button";
import styles from "./scanner.module.css";

export interface BatchScannerFormProps {
  batchText: string;
  onChangeBatchText: (next: string) => void;
  onSubmit: (urls: string[]) => void;
  isScanning: boolean;
  maxBatchSize: number;
  liveModeActive: boolean;
}

export function parseBatchLines(text: string): string[] {
  return text
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
}

export function BatchScannerForm({
  batchText,
  onChangeBatchText,
  onSubmit,
  isScanning,
  maxBatchSize,
  liveModeActive,
}: BatchScannerFormProps) {
  const [validationError, setValidationError] = useState<string | null>(null);

  const detectedUrls = useMemo(() => parseBatchLines(batchText), [batchText]);
  const exceedsLimit = detectedUrls.length > maxBatchSize;

  const handleSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (isScanning) return;

    if (detectedUrls.length === 0) {
      setValidationError("Enter at least one web address (one URL per line).");
      return;
    }

    if (detectedUrls.length > maxBatchSize) {
      setValidationError(
        `You entered ${detectedUrls.length} URLs, which exceeds the ${
          liveModeActive ? "live-enabled" : "offline"
        } batch limit of ${maxBatchSize}.`,
      );
      return;
    }

    setValidationError(null);
    onSubmit(detectedUrls);
  };

  return (
    <form onSubmit={handleSubmit} noValidate>
      <div className={styles.urlFieldGroup}>
        <label htmlFor="batch-urls-input" className={styles.inputLabel}>
          Batch web addresses (one URL per line)
        </label>

        <textarea
          id="batch-urls-input"
          className={styles.batchTextarea}
          value={batchText}
          onChange={(event) => {
            onChangeBatchText(event.target.value);
            if (validationError) setValidationError(null);
          }}
          placeholder={"https://www.paypal.com/login\nhttps://example.com/articles/security-guide\nhttps://paypal-secure-login.example/verify"}
          aria-invalid={Boolean(validationError) || exceedsLimit}
          aria-describedby={validationError ? "batch-urls-error" : "batch-urls-limit-note"}
        />

        <div className={styles.batchMetaRow}>
          <div id="batch-urls-limit-note" style={{ display: "flex", gap: "8px", flexWrap: "wrap", alignItems: "center" }}>
            <Badge tone={exceedsLimit ? "danger" : detectedUrls.length > 0 ? "info" : "neutral"}>
              {detectedUrls.length} / {maxBatchSize} URLs detected
            </Badge>
            <span style={{ fontSize: "var(--text-xs)", color: "var(--color-text-secondary)" }}>
              {liveModeActive
                ? `Live-enabled batch limit: ${maxBatchSize} URLs`
                : `Offline batch limit: ${maxBatchSize} URLs`}
            </span>
          </div>

          <div className={styles.batchActions}>
            {batchText.length > 0 && (
              <Button
                variant="secondary"
                size="md"
                disabled={isScanning}
                onClick={() => {
                  onChangeBatchText("");
                  setValidationError(null);
                }}
              >
                <X size={15} aria-hidden="true" />
                Clear
              </Button>
            )}
            <Button
              type="submit"
              variant="primary"
              size="md"
              disabled={isScanning || exceedsLimit}
            >
              <Layers size={16} aria-hidden="true" />
              {isScanning ? "Scanning batch..." : "Scan batch"}
            </Button>
          </div>
        </div>

        {validationError && (
          <p id="batch-urls-error" className={styles.validationError} role="alert">
            <AlertCircle size={16} aria-hidden="true" style={{ flexShrink: 0, marginTop: "2px" }} />
            <span>{validationError}</span>
          </p>
        )}
      </div>
    </form>
  );
}
