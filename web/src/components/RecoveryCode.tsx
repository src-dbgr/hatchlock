import { useId, useRef, useState, type FormEvent, type ReactNode } from "react";
import { ApiError, hasReason } from "../api/client";
import type { RecoveryOffer } from "../api/types";
import { AlertIcon } from "./Icons";

/** Said when a code shown was discarded before it was saved: the sheet must not be kept. */
export const DESTROY_THE_SHEET = "Destroy the sheet you just wrote; it does not open the vault.";

/** What the recovery code is for and how to keep it (concept 5.4): shown before every new code. */
export function RecoveryCodeExplanation() {
  return (
    <div className="recovery-explanation">
      <p>
        If you ever forget your master passphrase, this code is the <strong>only way back</strong> into this vault. There
        is no reset by e-mail: without the code, a forgotten master passphrase means every password in the vault is lost
        for good.
      </p>
      <p>
        <strong>Write it on paper by hand</strong> and keep it somewhere safe and offline, like a spare house key: with
        your important documents, for example, but not next to your computer or in your laptop bag. Not in a photo, a
        note app, a cloud document or an e-mail. Anyone with the code and a copy of your vault file can open the vault.
      </p>
      <p className="small muted">
        Printing leaves copies outside Hatchlock: in the print queue, in the printer&apos;s memory, and a network or cloud
        printer passes it on. If you print it, use a printer connected directly to this computer, and never “Save as
        PDF”.
      </p>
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
  const today = new Date().toISOString().slice(0, 10);
  return (
    <section className="recovery-sheet" aria-label="Recovery code">
      <p className="recovery-sheet-head small">
        Hatchlock recovery code {offer.sequence} of the vault “<strong>{vaultName}</strong>”, {today}
      </p>
      <ol className="recovery-groups mono" aria-label="The 11 groups of the code">
        {codeGroups(offer.code).map((group, i) => (
          <li key={i}>
            <span className="recovery-group-number" aria-hidden="true">
              {i + 1}
            </span>
            <span className="recovery-group" aria-label={`Group ${i + 1}: ${[...group].join(" ")}`}>
              {group}
            </span>
          </li>
        ))}
      </ol>
      <p className="recovery-sheet-foot small muted">
        Type it in any case; O counts as 0, I and L as 1. Keep this sheet offline. A sheet with a lower number no longer
        opens the vault. Printed: only on a printer connected directly to the computer; “Save as PDF” would put the code on the disk.
      </p>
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
  cancelLabel = "Cancel",
  commitLabel = "Save the recovery code",
  busyLabel = "Saving…",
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
      setError("Type both groups.");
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
        setError(`${(err as ApiError).message} Look at the code again if you need to.`);
        window.setTimeout(() => first.current?.focus(), 0);
      } else if (err instanceof ApiError && err.kind === "invalid" && err.reason === null) {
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
            {cancelLabel}
          </button>
          <button type="button" className="button" onClick={() => window.print()}>
            Print
          </button>
          <button type="button" className="button button-primary" onClick={() => setStep("confirm")} data-autofocus>
            I have written it down
          </button>
        </div>
      </div>
    );
  }
  return (
    <form className="recovery-steps" onSubmit={(e) => void submit(e)} noValidate aria-busy={busy}>
      <p>
        To confirm that you have it, type groups <strong>{offer.groups[0]}</strong> and <strong>{offer.groups[1]}</strong> of
        your recovery code as you wrote them down.
      </p>
      <div className="recovery-confirm">
        <div className="field">
          <label htmlFor={firstId}>Group {offer.groups[0]}</label>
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
          <label htmlFor={secondId}>Group {offer.groups[1]}</label>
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
          Show the code again
        </button>
        <button type="submit" className="button button-primary" disabled={busy}>
          {busy ? <span className="spinner" aria-hidden="true" /> : null}
          {busy ? busyLabel : commitLabel}
        </button>
      </div>
      {busy ? (
        <p className="muted small" role="status">
          Saving – this takes a moment.
        </p>
      ) : null}
    </form>
  );
}
