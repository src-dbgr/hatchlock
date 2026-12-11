import { useCallback, useEffect, useRef, useState } from "react";
import type { ToastAction, ToastTone } from "../context";
import { useI18n } from "../i18n";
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
  const durations = useRef(new Map<number, number>());

  const dismiss = useCallback((id: number) => {
    const t = timers.current.get(id);
    if (t !== undefined) window.clearTimeout(t);
    timers.current.delete(id);
    durations.current.delete(id);
    setToasts((list) => list.filter((x) => x.id !== id));
  }, []);

  const start = useCallback(
    (id: number) => {
      const ms = durations.current.get(id);
      if (ms === undefined) return;
      window.clearTimeout(timers.current.get(id));
      timers.current.set(id, window.setTimeout(() => dismiss(id), ms));
    },
    [dismiss],
  );

  const notify = useCallback(
    (text: string, tone: ToastTone = "info", action: ToastAction | null = null) => {
      const id = nextId.current++;
      setToasts((list) => [...list.filter((x) => x.text !== text), { id, text, tone, action }].slice(-3));
      durations.current.set(id, durationOf(tone, action));
      start(id);
    },
    [start],
  );

  /** While the pointer or the focus is on a toast, it stays; it gets its full time again afterwards. */
  const pause = useCallback((id: number) => {
    window.clearTimeout(timers.current.get(id));
    timers.current.delete(id);
  }, []);

  useEffect(() => {
    const map = timers.current;
    return () => map.forEach((t) => window.clearTimeout(t));
  }, []);

  return { toasts, notify, dismiss, pause, resume: start };
}

interface RegionProps {
  toasts: Toast[];
  dismiss: (id: number) => void;
  pause?: (id: number) => void;
  resume?: (id: number) => void;
}

export function ToastRegion({ toasts, dismiss, pause = () => undefined, resume = () => undefined }: RegionProps) {
  const polite = toasts.filter((t) => t.tone !== "error");
  const alerts = toasts.filter((t) => t.tone === "error");
  const view = (t: Toast) => <ToastView key={t.id} toast={t} dismiss={dismiss} pause={pause} resume={resume} />;
  return (
    <div className="toasts">
      <div role="status" aria-live="polite" className="toast-stack">
        {polite.map(view)}
      </div>
      <div role="alert" aria-live="assertive" className="toast-stack">
        {alerts.map(view)}
      </div>
    </div>
  );
}

function ToastView({ toast, dismiss, pause, resume }: { toast: Toast; dismiss: (id: number) => void; pause: (id: number) => void; resume: (id: number) => void }) {
  const { t } = useI18n();
  const hovered = useRef(false);
  const focused = useRef(false);
  const update = () => {
    if (hovered.current || focused.current) pause(toast.id);
    else resume(toast.id);
  };
  return (
    <div
      className={`toast toast-${toast.tone}`}
      onMouseEnter={() => {
        hovered.current = true;
        update();
      }}
      onMouseLeave={() => {
        hovered.current = false;
        update();
      }}
      onFocus={() => {
        focused.current = true;
        update();
      }}
      onBlur={(e) => {
        if (e.currentTarget.contains(e.relatedTarget as Node | null)) return;
        focused.current = false;
        update();
      }}
    >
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
      <button type="button" className="icon-button icon-button-sm" onClick={() => dismiss(toast.id)} aria-label={t("app.toast.dismiss")}>
        <CloseIcon />
      </button>
    </div>
  );
}
