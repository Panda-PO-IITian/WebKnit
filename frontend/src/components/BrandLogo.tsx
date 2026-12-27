import styles from "./layout.module.css";

export interface BrandLogoProps {
  size?: "sm" | "md";
  showWordmark?: boolean;
}

/**
 * Original WebKnit brand emblem — interlocking woven double-link knot with connected
 * inspection nodes (crisp inline SVG at every viewport density).
 */
export function BrandLogo({ size = "md", showWordmark = true }: BrandLogoProps) {
  const px = size === "sm" ? 30 : 36;
  return (
    <span className={styles.brandLockup}>
      <svg
        width={px}
        height={px}
        viewBox="0 0 40 40"
        fill="none"
        aria-hidden="true"
        className={styles.brandSvg}
      >
        <defs>
          <linearGradient id="wkLogoGradA" x1="4" y1="6" x2="36" y2="34" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stopColor="#356DF3" />
            <stop offset="100%" stopColor="#20B8D4" />
          </linearGradient>
          <linearGradient id="wkLogoGradB" x1="34" y1="6" x2="6" y2="34" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stopColor="#17243D" />
            <stop offset="100%" stopColor="#356DF3" />
          </linearGradient>
        </defs>
        <rect
          x="2"
          y="2"
          width="36"
          height="36"
          rx="10"
          fill="#F0F5FF"
          stroke="#DCE7FE"
          strokeWidth="1.25"
        />
        <path
          d="M11.5 14.5C11.5 11.4624 13.9624 9 17 9H21C24.0376 9 26.5 11.4624 26.5 14.5V16.5C26.5 19.5376 24.0376 22 21 22H18.5"
          stroke="url(#wkLogoGradB)"
          strokeWidth="2.75"
          strokeLinecap="round"
        />
        <path
          d="M28.5 25.5C28.5 28.5376 26.0376 31 23 31H19C15.9624 31 13.5 28.5376 13.5 25.5V23.5C13.5 20.4624 15.9624 18 19 18H21.5"
          stroke="url(#wkLogoGradA)"
          strokeWidth="2.75"
          strokeLinecap="round"
        />
        <circle cx="11.5" cy="14.5" r="2.6" fill="#17243D" />
        <circle cx="28.5" cy="25.5" r="2.6" fill="#20B8D4" />
        <circle cx="20" cy="20" r="2.2" fill="#356DF3" />
      </svg>
      {showWordmark && (
        <span className={size === "sm" ? styles.wordmarkSm : styles.wordmark}>WebKnit</span>
      )}
    </span>
  );
}
