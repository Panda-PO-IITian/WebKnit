import type { ButtonHTMLAttributes, ReactNode } from "react";
import styles from "./ui.module.css";

export type ButtonVariant = "primary" | "secondary" | "ghost" | "danger-outline";
export type ButtonSize = "sm" | "md" | "lg";

export interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant;
  size?: ButtonSize;
  children: ReactNode;
}

export function Button({
  variant = "primary",
  size = "md",
  className = "",
  type = "button",
  children,
  ...rest
}: ButtonProps) {
  const variantClass =
    variant === "primary"
      ? styles["btn-primary"]
      : variant === "secondary"
        ? styles["btn-secondary"]
        : variant === "danger-outline"
          ? styles["btn-danger-outline"]
          : styles["btn-ghost"];

  const sizeClass =
    size === "sm" ? styles["btn-sm"] : size === "lg" ? styles["btn-lg"] : styles["btn-md"];

  return (
    <button
      type={type}
      className={`${styles.btn} ${variantClass} ${sizeClass} ${className}`.trim()}
      {...rest}
    >
      {children}
    </button>
  );
}
