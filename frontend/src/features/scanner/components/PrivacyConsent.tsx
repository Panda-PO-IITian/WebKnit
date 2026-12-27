import { AlertTriangle, ShieldAlert } from "lucide-react";
import { Badge } from "../../../components/ui/Badge";
import type { ThreatIntelProviderCapability } from "../schemas/scanTypes";
import styles from "./scanner.module.css";

export interface PrivacyConsentProps {
  consentChecked: boolean;
  onConsentChange: (checked: boolean) => void;
  providers: ThreatIntelProviderCapability[];
  threatIntelServerEnabled: boolean;
  sensitiveParameters: string[];
  disabled?: boolean;
}

export function PrivacyConsent({
  consentChecked,
  onConsentChange,
  providers,
  threatIntelServerEnabled,
  sensitiveParameters,
  disabled = false,
}: PrivacyConsentProps) {
  const active = providers.filter(p => p.available);
  const hostOnly = active.length === 1 && active[0].provider_id === "cloudflare_security";
  const anyProviderAvailable = providers.some((p) => p.available);

  return (
    <div className={styles.consentCard} data-testid="third-party-consent-box">
      <label className={styles.consentLabel}>
        <input
          type="checkbox"
          className={styles.checkboxInput}
          checked={consentChecked}
          disabled={disabled}
          onChange={(event) => onConsentChange(event.target.checked)}
          data-testid="third-party-consent-checkbox"
        />
        <span>
          {hostOnly ? "I agree to share the hostname with Cloudflare Security DNS for this lookup."
            : "I agree to share this web address with the enabled external security providers for a threat lookup."}
        </span>
      </label>

      <p className={styles.consentSubtext}>
        {hostOnly ? "The path and query stay private for this check. A normal DNS answer cannot guarantee page safety."
          : "The selected providers can receive the address without its fragment."}
      </p>

      {!consentChecked && (
        <div className={`${styles.noticeBox} ${styles.noticeWarning}`} role="note">
          <AlertTriangle size={16} aria-hidden="true" style={{ flexShrink: 0, marginTop: "2px" }} />
          <span>
            External threat-intelligence lookup will not contact third-party providers until you
            explicitly check the consent box above.
          </span>
        </div>
      )}

      {sensitiveParameters.length > 0 && (
        <div
          className={`${styles.noticeBox} ${styles.noticeWarning}`}
          role="alert"
          data-testid="sensitive-url-warning"
        >
          <ShieldAlert size={16} aria-hidden="true" style={{ flexShrink: 0, marginTop: "2px" }} />
          <span>
            <strong>Privacy protection:</strong> This address appears to contain sensitive
            parameter(s) (<code>{sensitiveParameters.join(", ")}</code>). WebKnit&apos;s backend
            privacy gate will withhold third-party URL sharing to protect tokens or personal data.
          </span>
        </div>
      )}

      {providers.length > 0 && (
        <div className={styles.providerPills} aria-label="Configured threat intelligence providers">
          {active.map((provider) => (
            <Badge
              key={provider.provider_id}
              tone={provider.available ? "info" : "neutral"}
            >
              {provider.provider_name}:{" "}
              {provider.available
                ? "Available"
                : !provider.adapter_implemented
                  ? "Disabled by policy"
                  : provider.enabled_in_config && !provider.credentials_configured
                    ? "Credentials not configured"
                    : "Disabled on server"}
            </Badge>
          ))}
        </div>
      )}

      {!threatIntelServerEnabled || !anyProviderAvailable ? (
        <p className={styles.consentSubtext}>
          This server currently has external threat-intelligence providers disabled or unconfigured.
          WebKnit will report that status honestly instead of running an external lookup.
        </p>
      ) : null}
    </div>
  );
}
