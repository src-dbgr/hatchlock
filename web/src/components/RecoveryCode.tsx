import { useId, useRef, useState, type FormEvent, type ReactNode } from "react";
import { ApiError, hasReason } from "../api/client";
import type { RecoveryOffer } from "../api/types";
import { useI18n } from "../i18n";
import { AlertIcon } from "./Icons";

/** What the recovery code is for and how to keep it (concept 5.4): shown before every new code. */
export function RecoveryCodeExplanation() {
  const { t, rich } = useI18n();
  return (
    <div className="recovery-explanation">
      <p>{rich("auth.recovery.explainForgot", { onlyWayBack: <strong>{t("auth.recovery.onlyWayBack")}</strong> })}</p>
      <p>{rich("auth.recovery.explainKeep", { writeOnPaper: <strong>{t("auth.recovery.writeOnPaper")}</strong> })}</p>
      <p className="small muted">{t("auth.recovery.explainPrint")}</p>
    </div>
  );
}

/** The 11 groups of a code (without the prefix). */
export function codeGroups(code: string): string[] {
  return code.replace(/^spmr1:/, "").split("-");
}

/**
 * The code as one sheet: the vault name, the date and the number, and the 11 groups. The print view
 * shows only this sheet (styles: @media print).
 */
export function RecoveryCodeSheet({ offer, vaultName }: { offer: RecoveryOffer; vaultName: string }) {
  const { t, rich } = useI18n();
  const today = new Date().toISOString().slice(0, 10);
  return (
    <section className="recovery-sheet" aria-label={t("auth.recovery.code")}>
      <p className="recovery-sheet-head small">
        {rich("auth.recovery.sheetHead", { sequence: String(offer.sequence), name: <strong>{vaultName}</strong>, date: today })}
      </p>
      <ol className="recovery-groups mono" aria-label={t("auth.recovery.groups")}>
        {codeGroups(offer.code).map((group, i) => (
          <li key={i}>
            <span className="recovery-group-number" aria-hidden="true">
              {i + 1}
            </span>
            <span className="recovery-group" aria-label={t("auth.recovery.groupChars", { number: String(i + 1), chars: [...group].join(" ") })}>
              {group}
            </span>
          </li>
        ))}
      </ol>
      <p className="recovery-sheet-foot small muted">{t("auth.recovery.sheetFoot")}</p>
    </section>
  );
}

/**
 * Shows a new code, then asks for two of its groups (the code is hidden meanwhile, so the user types
 * them from what they wrote down) and hands them to `onCommit`. A mismatch (400
 * RECOVERY_CODE_CONFIRMATION) is shown inline and asks again; any other error goes to `onError`.
 */
export function RecoveryCodeSteps({
  offer,
  vaultName,
  onCommit,
  onCancel,
  onError,
  cancelLabel,
  commitLabel,
  busyLabel,
  lead,
}: {
  offer: RecoveryOffer;
  vaultName: string;
  onCommit: (groups: [string, string]) => Promise<void>;
  onCancel: () => void;
  onError: (err: unknown) => void;
  cancelLabel?: string;
  commitLabel?: string;
  busyLabel?: string;
  lead?: ReactNode;
}) {
  const { t, rich } = useI18n();
  const [step, setStep] = useState<"show" | "confirm">("show");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const first = useRef<HTMLInputElement>(null);
  const second = useRef<HTMLInputElement>(null);
  const firstId = useId();
  const secondId = useId();
  const errorId = useId();

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (busy) return;
    const a = first.current?.value ?? "";
    const b = second.current?.value ?? "";
    if (a.trim() === "" || b.trim() === "") {
      setError(t("auth.recovery.typeBoth"));
      (a.trim() === "" ? first : second).current?.focus();
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await onCommit([a, b]);
    } catch (err) {
      setBusy(false);
      if (hasReason(err, "RECOVERY_CODE_CONFIRMATION")) {
        // the server names the group (or both) that differ, by number only
        setError(t("auth.recovery.lookAgain", { message: (err as ApiError).message }));
        window.setTimeout(() => first.current?.focus(), 0);
      } else if (err instanceof ApiError && err.status === 400 && err.reason !== "RE_ENTRY_REQUIRED" && err.reason !== "PASSPHRASE_BREACHED") {
        // input the server refused (e.g. a master passphrase too short): its text, in the current language.
        // A leaked passphrase goes to onError: only another passphrase helps, so the screen goes back to it.
        setError(err.message);
      } else {
        onError(err);
      }
    }
  };

  if (step === "show") {
    return (
      <div className="recovery-steps">
        {lead}
        <RecoveryCodeExplanation />
        <RecoveryCodeSheet offer={offer} vaultName={vaultName} />
        <div className="dialog-actions recovery-actions">
          <button type="button" className="button" onClick={onCancel}>
            {cancelLabel ?? t("common.cancel")}
          </button>
          <button type="button" className="button" onClick={() => window.print()}>
            {t("auth.recovery.print")}
          </button>
          <button type="button" className="button button-primary" onClick={() => setStep("confirm")} data-autofocus>
            {t("auth.recovery.writtenDown")}
          </button>
        </div>
      </div>
    );
  }
  return (
    <form className="recovery-steps" onSubmit={(e) => void submit(e)} noValidate aria-busy={busy}>
      <p>
        {rich("auth.recovery.confirmLead", {
          first: <strong>{offer.groups[0]}</strong>,
          second: <strong>{offer.groups[1]}</strong>,
        })}
      </p>
      <div className="recovery-confirm">
        <div className="field">
          <label htmlFor={firstId}>{t("auth.recovery.group", { number: String(offer.groups[0]) })}</label>
          <input
            ref={first}
            id={firstId}
            className="input mono"
            autoComplete="off"
            autoCapitalize="off"
            autoCorrect="off"
            spellCheck={false}
            maxLength={12}
            disabled={busy}
            autoFocus
            aria-invalid={error !== null || undefined}
            aria-describedby={error ? errorId : undefined}
            onInput={() => setError(null)}
          />
        </div>
        <div className="field">
          <label htmlFor={secondId}>{t("auth.recovery.group", { number: String(offer.groups[1]) })}</label>
          <input
            ref={second}
            id={secondId}
            className="input mono"
            autoComplete="off"
            autoCapitalize="off"
            autoCorrect="off"
            spellCheck={false}
            maxLength={12}
            disabled={busy}
            aria-invalid={error !== null || undefined}
            aria-describedby={error ? errorId : undefined}
            onInput={() => setError(null)}
          />
        </div>
      </div>
      {error ? (
        <p id={errorId} className="form-error" role="alert">
          <AlertIcon className="icon-inline" /> {error}
        </p>
      ) : null}
      <div className="dialog-actions recovery-actions">
        <button type="button" className="button" onClick={() => setStep("show")} disabled={busy}>
          {t("auth.recovery.showAgain")}
        </button>
        <button type="submit" className="button button-primary" disabled={busy}>
          {busy ? <span className="spinner" aria-hidden="true" /> : null}
          {busy ? (busyLabel ?? t("common.saving")) : (commitLabel ?? t("auth.recovery.save"))}
        </button>
      </div>
      {busy ? (
        <p className="muted small" role="status">
          {t("auth.recovery.savingSlow")}
        </p>
      ) : null}
    </form>
  );
}
