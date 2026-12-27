import type { HTMLAttributes, ReactNode } from "react";
import styles from "./ui.module.css";

export type BadgeTone = "danger" | "suspicious" | "warning" | "success" | "info" | "neutral";

export interface BadgeProps extends HTMLAttributes<HTMLSpanElement> {
  tone?: BadgeTone;
  children: ReactNode;
}

export function Badge({ tone = "neutral", children, className = "", ...rest }: BadgeProps) {
  const toneClass = styles[`badge-${tone}`];
  return (
    <span className={`${styles.badge} ${toneClass} ${className}`.trim()} {...rest}>
      {children}
    </span>
  );
}
