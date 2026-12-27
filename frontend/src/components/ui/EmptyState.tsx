import type { ReactNode } from "react";
import styles from "./ui.module.css";

export interface EmptyStateProps {
  icon?: ReactNode;
  title: string;
  description: string;
}

export function EmptyState({ icon, title, description }: EmptyStateProps) {
  return (
    <div className={styles["empty-state"]}>
      {icon && <div className={styles["empty-state-icon"]}>{icon}</div>}
      <p className={styles["empty-state-title"]}>{title}</p>
      <p className={styles["empty-state-desc"]}>{description}</p>
    </div>
  );
}
