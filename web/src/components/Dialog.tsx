import { useEffect, useId, useRef, useState, type KeyboardEvent, type MouseEvent, type ReactNode } from "react";
import { useI18n } from "../i18n";
import { CloseIcon } from "./Icons";

const FOCUSABLE =
  'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

/**
 * Whether a control can take the focus as shown: rendered (not in a hidden view or a closed
 * <details>). Without layout (checkVisibility missing, as in jsdom) the markup decides.
 */
function shown(el: HTMLElement): boolean {
  if (typeof el.checkVisibility === "function") return el.checkVisibility();
  return el.closest("[hidden], details:not([open]) > :not(summary)") === null;
}

interface DialogProps {
  title: string;
  description?: ReactNode;
  onClose: () => void;
  /** While busy, Escape and the close button do nothing. */
  busy?: boolean;
  tone?: "default" | "danger";
  /**
   * The form holds input the user would lose. Escape, the close button and a click on
   * the backdrop then ask before discarding instead of closing right away.
   */
  dirty?: boolean;
  /**
   * Identifies the dialog's current view (step). When it changes, focus moves to the
   * element marked with data-autofocus in the new view, like on the first open.
   */
  viewKey?: string;
  children: ReactNode;
}

/**
 * Modal dialog on top of the native <dialog> element (showModal makes the rest of the
 * page inert). Adds an explicit Tab focus trap, Escape and backdrop-click handling, a
 * "discard changes?" question for dirty forms and initial focus on the element marked
 * with data-autofocus.
 */
export function Dialog({ title, description, onClose, busy = false, tone = "default", dirty = false, viewKey, children }: DialogProps) {
  const { t } = useI18n();
  const ref = useRef<HTMLDialogElement>(null);
  const titleId = useId();
  const descId = useId();
  const askId = useId();
  const [asking, setAsking] = useState(false);
  const keepRef = useRef<HTMLButtonElement>(null);
  // A click counts as a backdrop click only if it also started on the backdrop (not a text selection drag).
  const downOnBackdrop = useRef(false);

  const requestClose = () => {
    if (busy) return;
    if (dirty) setAsking(true);
    else onClose();
  };

  useEffect(() => {
    if (asking) keepRef.current?.focus();
  }, [asking]);

  useEffect(() => {
    if (!dirty) setAsking(false);
  }, [dirty]);

  const outside = (e: MouseEvent<HTMLDialogElement>): boolean => {
    if (e.target !== ref.current || !ref.current) return false;
    const r = ref.current.getBoundingClientRect();
    return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
  };

  useEffect(() => {
    const dialog = ref.current;
    if (!dialog) return;
    const previous = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    if (!dialog.open) dialog.showModal();
    return () => {
      if (dialog.open) dialog.close();
      if (previous?.isConnected) previous.focus();
    };
  }, []);

  // Initial focus on open, and again whenever the view changes.
  useEffect(() => {
    ref.current?.querySelector<HTMLElement>("[data-autofocus]")?.focus();
  }, [viewKey]);

  const onKeyDown = (e: KeyboardEvent<HTMLDialogElement>) => {
    if (e.key !== "Tab" || !ref.current) return;
    const items = [...ref.current.querySelectorAll<HTMLElement>(FOCUSABLE)].filter(shown);
    const first = items[0];
    const last = items[items.length - 1];
    if (!first || !last) return;
    if (e.shiftKey && document.activeElement === first) {
      e.preventDefault();
      last.focus();
    } else if (!e.shiftKey && document.activeElement === last) {
      e.preventDefault();
      first.focus();
    }
  };

  return (
    <dialog
      ref={ref}
      className={`dialog dialog-${tone}`}
      aria-labelledby={titleId}
      aria-describedby={description ? descId : undefined}
      onKeyDown={onKeyDown}
      onCancel={(e) => {
        e.preventDefault();
        // Escape while asking means "keep editing".
        if (asking) setAsking(false);
        else requestClose();
      }}
      onMouseDown={(e) => {
        downOnBackdrop.current = outside(e);
      }}
      onClick={(e) => {
        if (downOnBackdrop.current && outside(e)) requestClose();
        downOnBackdrop.current = false;
      }}
    >
      <div className="dialog-head">
        <h2 id={titleId}>{title}</h2>
        <button type="button" className="icon-button" onClick={requestClose} disabled={busy} aria-label={t("dialog.close")}>
          <CloseIcon />
        </button>
      </div>
      {asking ? (
        <div className="discard-ask warning" role="alertdialog" aria-labelledby={askId}>
          <p id={askId}>{t("dialog.discardQuestion")}</p>
          <div className="dialog-actions">
            <button ref={keepRef} type="button" className="button" onClick={() => setAsking(false)}>
              {t("dialog.keepEditing")}
            </button>
            <button type="button" className="button button-danger" onClick={onClose}>
              {t("dialog.discard")}
            </button>
          </div>
        </div>
      ) : null}
      {description ? (
        <div id={descId} className="dialog-desc" hidden={asking}>
          {description}
        </div>
      ) : null}
      <div className="dialog-body" hidden={asking}>
        {children}
      </div>
    </dialog>
  );
}

interface ConfirmDialogProps {
  title: string;
  children: ReactNode;
  confirmLabel: string;
  tone?: "default" | "danger";
  onConfirm: () => Promise<void>;
  onClose: () => void;
}

export function ConfirmDialog({ title, children, confirmLabel, tone = "default", onConfirm, onClose }: ConfirmDialogProps) {
  const [busy, setBusy] = useState(false);
  const { t } = useI18n();
  return (
    <Dialog title={title} onClose={onClose} busy={busy} tone={tone} description={children}>
      <div className="dialog-actions">
        <button type="button" className="button" onClick={onClose} disabled={busy} data-autofocus>
          {t("common.cancel")}
        </button>
        <button
          type="button"
          className={tone === "danger" ? "button button-danger" : "button button-primary"}
          disabled={busy}
          onClick={() => {
            setBusy(true);
            onConfirm().finally(() => setBusy(false));
          }}
        >
          {busy ? <span className="spinner" aria-hidden="true" /> : null}
          {confirmLabel}
        </button>
      </div>
    </Dialog>
  );
}
