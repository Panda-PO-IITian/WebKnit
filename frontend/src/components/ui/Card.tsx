import type { HTMLAttributes, ReactNode } from "react";
import styles from "./ui.module.css";

export interface CardProps extends HTMLAttributes<HTMLDivElement> {
  padding?: "sm" | "md" | "lg" | "none";
  elevated?: boolean;
  interactive?: boolean;
  children: ReactNode;
}

export function Card({
  padding = "md",
  elevated = false,
  interactive = false,
  className = "",
  children,
  ...rest
}: CardProps) {
  const padClass = padding === "none" ? "" : styles[`card-pad-${padding}`];
  const elevClass = elevated ? styles["card-elevated"] : "";
  const interClass = interactive ? styles["card-interactive"] : "";
  return (
    <div
      className={`${styles.card} ${padClass} ${elevClass} ${interClass} ${className}`.trim()}
      {...rest}
    >
      {children}
    </div>
  );
}
