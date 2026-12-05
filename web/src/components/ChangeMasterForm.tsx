import { useId, useRef, useState, type FormEvent } from "react";
import { api, ApiError, hasReason, UNLOCK_FAILURE_MESSAGES, unlockFailure } from "../api/client";
import { useApp } from "../context";
import { readKeyFileInput } from "../lib/keyFileInput";
import { keyFileName } from "./KeyFile";
import { NewPassphraseFields, useNewPassphrase } from "./NewPassphraseFields";
import { PassphraseInput } from "./PassphraseInput";

type ErrorField = "current" | "next" | "keyFile" | null;

/** Also the server's message for the reason SAME_MASTER (docs/API.md). */
export const SAME_MASTER_MESSAGE = "The new master passphrase is the same as the current one.";

/** POST /api/vault/master: current master, new master twice, key file if needed. Passwords do not change. */
export function ChangeMasterForm({
  onBack,
  onDone,
  onBusyChange,
  onDirtyChange,
}: {
  onBack: () => void;
  onDone: () => void;
  onBusyChange: (busy: boolean) => void;
  /** Whether any passphrase field holds text (the dialog asks before discarding). */
  onDirtyChange?: (dirty: boolean) => void;
}) {
  const { info, notify, handleError } = useApp();
  const current = useRef<HTMLInputElement>(null);
  const passphrase = useNewPassphrase();
  const { first, second } = passphrase;
  const fileInput = useRef<HTMLInputElement>(null);
  const [error, setError] = useState<{ field: ErrorField; message: string } | null>(null);
  const [busy, setBusyState] = useState(false);
  const [sending, setSending] = useState(false); // the request runs (not just the strength check)
  const [forcePicker, setForcePicker] = useState(false);
  const fileId = useId();
  const errorId = useId();
  const needsPicker = (info.keyFile.required && !info.keyFile.preloaded) || forcePicker;
  const min = info.minMasterLength;

  const submitting = useRef(false);
  const setBusy = (value: boolean) => {
    setBusyState(value);
    onBusyChange(value);
  };

  const fail = (field: ErrorField, message: string) => {
    setError({ field, message });
    const target = field === "current" ? current : field === "keyFile" ? fileInput : first;
    window.setTimeout(() => target.current?.focus(), 0);
  };

  const reportDirty = () => onDirtyChange?.([current, first, second].some((r) => (r.current?.value ?? "") !== ""));

  // Shown while typing: the new passphrase equals the current one as typed in this form (the same
  // NFC rule as the server's SAME_MASTER). It compares the two fields with each other, never with
  // the stored master, so it reveals nothing; the server checks again on submit.
  const [sameAsCurrent, setSameAsCurrent] = useState(false);
  const compareWithCurrent = () => {
    const cur = current.current?.value ?? "";
    const next = first.current?.value ?? "";
    setSameAsCurrent(cur !== "" && next !== "" && next.normalize("NFC") === cur.normalize("NFC"));
  };

  const update = () => {
    if (error?.field === "next") setError(null);
    compareWithCurrent();
    reportDirty();
  };

  const clearAll = () => {
    if (current.current) current.current.value = "";
    setSameAsCurrent(false);
    passphrase.clear();
    onDirtyChange?.(false);
  };

  const clearCurrent = () => {
    if (current.current) current.current.value = "";
    setSameAsCurrent(false);
    reportDirty();
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (submitting.current) return; // no second submit while the first is checked or sent
    const cur = current.current?.value ?? "";
    if (cur === "") return fail("current", "Enter your current master passphrase.");
    submitting.current = true;
    setBusy(true); // before awaiting the check: the fields cannot change meanwhile
    const stop = (field: ErrorField, message: string) => {
      submitting.current = false;
      setBusy(false);
      fail(field, message);
    };
    const checked = await passphrase.check(min);
    if (!checked.ok) return stop("next", checked.problem.message);
    const next = checked.passphrase; // exactly the value that was checked is sent
    // Same rule as the server (SAME_MASTER): equal after the NFC normalisation the key derivation applies.
    if (next.normalize("NFC") === cur.normalize("NFC")) return stop("next", SAME_MASTER_MESSAGE);

    setError(null);
    let keyFile: Uint8Array | null = null;
    try {
      if (needsPicker) {
        const read = await readKeyFileInput(fileInput.current);
        if (read === "missing" || read === "invalid") {
          return stop("keyFile", read === "missing" ? "Choose your key file." : "This does not look like a key file.");
        }
        keyFile = read;
      }
      // The inputs keep their values while the request runs (they are disabled), so that a
      // failure clears only the field that was wrong.
      setSending(true);
      await api.changeMaster(keyFile, cur, next);
      submitting.current = false;
      clearAll();
      notify("Master passphrase changed. Your passwords stay the same.", "success");
      onDone();
    } catch (err) {
      submitting.current = false;
      setSending(false);
      setBusy(false);
      const failure = unlockFailure(err);
      if (hasReason(err, "SAME_MASTER")) fail("next", SAME_MASTER_MESSAGE);
      else if (failure === "wrongMaster") {
        clearCurrent();
        fail("current", "The current master passphrase is wrong.");
      } else if (failure !== null) {
        if (fileInput.current) fileInput.current.value = "";
        setForcePicker(true);
        fail("keyFile", UNLOCK_FAILURE_MESSAGES[failure]);
      } else if (err instanceof ApiError && err.kind === "invalid") fail("next", err.message);
      else {
        clearAll();
        handleError(err);
      }
    } finally {
      keyFile?.fill(0);
    }
  };

  return (
    <form onSubmit={(e) => void submit(e)} noValidate aria-busy={busy}>
      <p className="small muted dialog-lead">
        Your passwords stay the same: only the encryption of the vault changes. Afterwards, unlock with the new
        passphrase.
      </p>
      <PassphraseInput
        label="Current master passphrase"
        inputRef={current}
        disabled={busy}
        autoFocus
        invalid={error?.field === "current"}
        onInput={() => {
          if (error?.field === "current") setError(null);
          compareWithCurrent();
          reportDirty();
        }}
      />
      <NewPassphraseFields
        model={passphrase}
        min={min}
        onInput={update}
        disabled={busy}
        firstLabel="New master passphrase"
        secondLabel="Repeat new master passphrase"
        errorId={error ? errorId : undefined}
      />
      <div role="status" aria-live="polite">
        {sameAsCurrent && error?.message !== SAME_MASTER_MESSAGE ? (
          <p className="warning">This is your current master passphrase. Choose a different one.</p>
        ) : null}
      </div>
      {needsPicker ? (
        <div className="field">
          <label htmlFor={fileId}>Key file</label>
          <input
            ref={fileInput}
            id={fileId}
            className="input file-input"
            type="file"
            accept=".key,text/plain"
            disabled={busy}
            aria-invalid={error?.field === "keyFile" || undefined}
            onChange={() => {
              if (error?.field === "keyFile") setError(null);
            }}
          />
          <p className="field-hint">
            This vault is protected with a key file – choose its key file (saved as{" "}
            <span className="mono">{keyFileName(info.vault.name)}</span>). It stays the same.
          </p>
        </div>
      ) : null}
      {error ? (
        <p id={errorId} className="form-error" role="alert">
          {error.message}
        </p>
      ) : null}
      {sending ? (
        <p className="muted small" role="status">
          Re-encrypting the vault with Argon2id – this takes a few seconds.
        </p>
      ) : null}
      <div className="dialog-actions">
        <button type="button" className="button" onClick={onBack} disabled={busy}>
          Back
        </button>
        <button type="submit" className="button button-primary" disabled={busy || passphrase.suggesting || sameAsCurrent}>
          {sending ? <span className="spinner" aria-hidden="true" /> : null}
          {sending ? "Changing…" : "Change master passphrase"}
        </button>
      </div>
    </form>
  );
}
