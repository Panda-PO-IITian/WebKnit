import { useId, useState, type ReactNode } from "react";
import { ChevronDown } from "lucide-react";
import styles from "./ui.module.css";

export interface AccordionProps {
  title: string;
  subtitle?: string;
  icon?: ReactNode;
  badge?: ReactNode;
  defaultOpen?: boolean;
  open?: boolean;
  onToggle?: (nextOpen: boolean) => void;
  children: ReactNode;
  className?: string;
  triggerTestId?: string;
}

export function Accordion({
  title,
  subtitle,
  icon,
  badge,
  defaultOpen = false,
  open: controlledOpen,
  onToggle,
  children,
  className = "",
  triggerTestId,
}: AccordionProps) {
  const [internalOpen, setInternalOpen] = useState(defaultOpen);
  const isOpen = controlledOpen !== undefined ? controlledOpen : internalOpen;
  const panelId = useId();

  const handleClick = () => {
    const next = !isOpen;
    if (controlledOpen === undefined) {
      setInternalOpen(next);
    }
    onToggle?.(next);
  };

  return (
    <div className={`${styles.accordion} ${className}`.trim()}>
      <button
        type="button"
        className={styles["accordion-trigger"]}
        aria-expanded={isOpen}
        aria-controls={panelId}
        onClick={handleClick}
        data-testid={triggerTestId}
      >
        <span className={styles["accordion-title-group"]}>
          {icon}
          <span>
            <span>{title}</span>
            {subtitle && (
              <>
                <br />
                <span className={styles["accordion-subtitle"]}>{subtitle}</span>
              </>
            )}
          </span>
          {badge}
        </span>
        <ChevronDown
          size={18}
          aria-hidden="true"
          className={`${styles["accordion-chevron"]} ${isOpen ? styles["accordion-chevron-open"] : ""}`}
        />
      </button>
      {isOpen && (
        <div id={panelId} className={styles["accordion-panel"]}>
          {children}
        </div>
      )}
    </div>
  );
}
