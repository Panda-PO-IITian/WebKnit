import { CheckCircle2 } from "lucide-react";
import styles from "./ui.module.css";

export interface ToastMessage {
  id: number;
  text: string;
}

export function ToastRegion({ toasts }: { toasts: ToastMessage[] }) {
  if (toasts.length === 0) return null;
  return (
    <div className={styles["toast-region"]} role="status" aria-live="polite">
      {toasts.map((toast) => (
        <div key={toast.id} className={styles["toast-item"]}>
          <CheckCircle2 size={16} aria-hidden="true" color="#20B8D4" />
          <span>{toast.text}</span>
        </div>
      ))}
    </div>
  );
}
