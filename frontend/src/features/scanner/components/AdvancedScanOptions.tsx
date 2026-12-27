import { Info, SlidersHorizontal } from "lucide-react";
import { Accordion } from "../../../components/ui/Accordion";
import { Badge } from "../../../components/ui/Badge";
import type {
  CapabilitiesResponse,
  LiveCheckCapabilityItem,
  LiveCheckOptions,
} from "../schemas/scanTypes";
import { anyLiveCheckEnabled } from "../utils/scanFormatter";
import { PrivacyConsent } from "./PrivacyConsent";
import styles from "./scanner.module.css";

interface CheckDescriptor {
  key: keyof LiveCheckOptions;
  label: string;
  description: string;
}

const CHECK_DESCRIPTORS: readonly CheckDescriptor[] = [
  {
    key: "dns",
    label: "DNS analysis",
    description: "Sends the hostname to DNS resolvers to check public records.",
  },
  {
    key: "rdap",
    label: "Domain registration",
    description: "Shares the domain with a registration service to check domain age.",
  },
  {
    key: "tls",
    label: "TLS certificate",
    description: "Connects to the host to check its HTTPS certificate.",
  },
  {
    key: "redirect_analysis",
    label: "Redirect analysis",
    description: "Follows validated redirects (up to 5 hops) to see where the address leads.",
  },
  {
    key: "live_page_inspection",
    label: "Static page inspection",
    description: "Contacts the website and inspects limited static HTML without running scripts.",
  },
  {
    key: "threat_intelligence",
    label: "External threat intelligence",
    description: "Checks reputation with an external provider after separate consent.",
  },
];

export interface AdvancedScanOptionsProps {
  options: LiveCheckOptions;
  onChangeOptions: (next: LiveCheckOptions) => void;
  thirdPartyConsent: boolean;
  onChangeThirdPartyConsent: (checked: boolean) => void;
  capabilities: CapabilitiesResponse | null;
  sensitiveParameters: string[];
  disabled?: boolean;
  open?: boolean;
  onToggleOpen?: (nextOpen: boolean) => void;
}

export function AdvancedScanOptions({
  options,
  onChangeOptions,
  thirdPartyConsent,
  onChangeThirdPartyConsent,
  capabilities,
  sensitiveParameters,
  disabled = false,
  open,
  onToggleOpen,
}: AdvancedScanOptionsProps) {
  const capByName = new Map<string, LiveCheckCapabilityItem>(
    (capabilities?.live_checks ?? []).map((item) => [item.check_name, item]),
  );

  const selectedCount = Object.values(options).filter(Boolean).length;
  const contactsTargetSite = options.tls || options.redirect_analysis || options.live_page_inspection;

  const toggleCheck = (key: keyof LiveCheckOptions) => {
    const nextVal = !options[key];
    const nextOpts = { ...options, [key]: nextVal };
    onChangeOptions(nextOpts);
    if (key === "threat_intelligence" && !nextVal) {
      onChangeThirdPartyConsent(false);
    }
  };

  return (
    <div className={styles.advancedWrap}>
      <Accordion
        title="Advanced Scan"
        subtitle={
          selectedCount > 0
            ? `${selectedCount} optional check${selectedCount === 1 ? "" : "s"} selected`
            : "Choose optional security checks for this scan"
        }
        icon={<SlidersHorizontal size={17} aria-hidden="true" color="#356DF3" />}
        badge={
          selectedCount > 0 ? (
            <Badge tone="info">{selectedCount} selected</Badge>
          ) : (
            <Badge tone="neutral">Offline default</Badge>
          )
        }
        open={open}
        onToggle={onToggleOpen}
        triggerTestId="advanced-options-toggle"
      >
        {!capabilities && <p role="status">Check availability could not be confirmed. Try again shortly.</p>}
        <div className={styles.checksGrid}>
          {CHECK_DESCRIPTORS.map((item) => {
            const checked = options[item.key];
            const serverCap = capByName.get(item.key);
            const serverUnavailable = !serverCap?.available;

            return (
              <label
                key={item.key}
                className={`${styles.checkOption} ${checked ? styles.checkOptionSelected : ""} ${
                  serverUnavailable ? styles.checkOptionUnavailable : ""
                }`}
              >
                <input
                  type="checkbox"
                  className={styles.checkboxInput}
                  checked={checked}
                  disabled={disabled || serverUnavailable}
                  onChange={() => toggleCheck(item.key)}
                  data-testid={`live-check-${item.key}`}
                />
                <div className={styles.checkBody}>
                  <div className={styles.checkHeader}>
                    <span className={styles.checkTitle}>{item.label}</span>
                    {serverCap && !serverCap.available && (
                      <Badge tone="neutral">Disabled on server</Badge>
                    )}
                    {serverCap && serverCap.available && (
                      <Badge tone="success">Available</Badge>
                    )}
                  </div>
                  <p className={styles.checkDesc}>{item.description}</p>
                  {serverCap && !serverCap.available && serverCap.unavailable_reason && (
                    <p className={styles.checkNote}>{serverCap.unavailable_reason}</p>
                  )}
                </div>
              </label>
            );
          })}
        </div>

        {contactsTargetSite && (
          <div
            className={`${styles.noticeBox} ${styles.noticeInfo}`}
            role="note"
            data-testid="active-contact-notice"
          >
            <Info size={16} aria-hidden="true" style={{ flexShrink: 0, marginTop: "2px" }} />
            <span>
              <strong>Website contact:</strong> TLS connects to the host. Redirect and page checks
              request the URL, including its path and query, and may follow redirects. Scripts do not run.
            </span>
          </div>
        )}

        {options.threat_intelligence && (
          <PrivacyConsent
            consentChecked={thirdPartyConsent}
            onConsentChange={onChangeThirdPartyConsent}
            providers={capabilities?.threat_intel_providers ?? []}
            threatIntelServerEnabled={Boolean(capabilities?.threat_intel_enabled)}
            sensitiveParameters={sensitiveParameters}
            disabled={disabled}
          />
        )}

        {anyLiveCheckEnabled(options) && capabilities && !capabilities.active_checks_enabled && (
          <div className={`${styles.noticeBox} ${styles.noticeWarning}`} role="note">
            <Info size={16} aria-hidden="true" style={{ flexShrink: 0, marginTop: "2px" }} />
            <span>
              Live network checks are currently disabled in this server&apos;s configuration. You
              may still submit the scan—offline URL pattern and domain checks will complete
              normally while live checks will transparently show as unavailable.
            </span>
          </div>
        )}
      </Accordion>
    </div>
  );
}
