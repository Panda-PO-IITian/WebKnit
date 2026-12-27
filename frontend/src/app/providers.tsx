import { createContext, useCallback, useContext, useRef, useState, type ReactNode } from "react";
import { ToastRegion, type ToastMessage } from "../components/ui/Toast";

interface ToastContextValue {
  showToast: (text: string) => void;
}

const ToastContext = createContext<ToastContextValue>({
  showToast: () => {},
});

export function useToast() {
  return useContext(ToastContext);
}

export function AppProviders({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<ToastMessage[]>([]);
  const nextId = useRef(1);

  const showToast = useCallback((text: string) => {
    const id = nextId.current++;
    setToasts((prev) => [...prev.slice(-2), { id, text }]);
    window.setTimeout(() => {
      setToasts((prev) => prev.filter((item) => item.id !== id));
    }, 3200);
  }, []);

  return (
    <ToastContext.Provider value={{ showToast }}>
      {children}
      <ToastRegion toasts={toasts} />
    </ToastContext.Provider>
  );
}
