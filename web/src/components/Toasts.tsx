import { useCallback, useEffect, useRef, useState } from "react";
import type { ToastAction, ToastTone } from "../context";
import { AlertIcon, CloseIcon, ShieldIcon } from "./Icons";

interface Toast {
  id: number;
  text: string;
  tone: ToastTone;
  action: ToastAction | null;
}

/** How long a toast stays: errors and toasts with an action (Undo) longer. */
const durationOf = (tone: ToastTone, action: ToastAction | null): number => (tone === "error" || action !== null ? 8000 : 4000);

export function useToasts() {
  const [toasts, setToasts] = useState<Toast[]>([]);
  const nextId = useRef(1);
  const timers = useRef(new Map<number, number>());

  const dismiss = useCallback((id: number) => {
    const t = timers.current.get(id);
    if (t !== undefined) window.clearTimeout(t);
    timers.current.delete(id);
    setToasts((list) => list.filter((x) => x.id !== id));
  }, []);

  const notify = useCallback(
    (text: string, tone: ToastTone = "info", action: ToastAction | null = null) => {
      const id = nextId.current++;
      setToasts((list) => [...list.filter((x) => x.text !== text), { id, text, tone, action }].slice(-3));
      timers.current.set(id, window.setTimeout(() => dismiss(id), durationOf(tone, action)));
    },
    [dismiss],
  );

  useEffect(() => {
    const map = timers.current;
    return () => map.forEach((t) => window.clearTimeout(t));
  }, []);

  return { toasts, notify, dismiss };
}

export function ToastRegion({ toasts, dismiss }: { toasts: Toast[]; dismiss: (id: number) => void }) {
  const polite = toasts.filter((t) => t.tone !== "error");
  const alerts = toasts.filter((t) => t.tone === "error");
  return (
    <div className="toasts">
      <div role="status" aria-live="polite" className="toast-stack">
        {polite.map((t) => (
          <ToastView key={t.id} toast={t} dismiss={dismiss} />
        ))}
      </div>
      <div role="alert" aria-live="assertive" className="toast-stack">
        {alerts.map((t) => (
          <ToastView key={t.id} toast={t} dismiss={dismiss} />
        ))}
      </div>
    </div>
  );
}

function ToastView({ toast, dismiss }: { toast: Toast; dismiss: (id: number) => void }) {
  return (
    <div className={`toast toast-${toast.tone}`}>
      {toast.tone === "error" ? <AlertIcon /> : <ShieldIcon />}
      <span className="toast-text">{toast.text}</span>
      {toast.action !== null ? (
        <button
          type="button"
          className="button button-sm toast-action"
          onClick={() => {
            dismiss(toast.id);
            toast.action?.onSelect();
          }}
        >
          {toast.action.label}
        </button>
      ) : null}
      <button type="button" className="icon-button icon-button-sm" onClick={() => dismiss(toast.id)} aria-label="Dismiss">
        <CloseIcon />
      </button>
    </div>
  );
}
