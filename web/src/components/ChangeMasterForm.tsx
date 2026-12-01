import { useId, useRef, useState, type FormEvent } from "react";
import { api, ApiError, UNLOCK_FAILURE_MESSAGES, unlockFailure } from "../api/client";
import { useApp } from "../context";
import { readKeyFileInput } from "../lib/keyFileInput";
import { EMPTY_STATS, newPassphraseProblem, passphraseStats, type PassphraseStats } from "../lib/passphrase";
import { keyFileName } from "./KeyFile";
import { NewPassphraseFields } from "./NewPassphraseFields";
import { PassphraseInput } from "./PassphraseInput";

type ErrorField = "current" | "next" | "keyFile" | null;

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
  const first = useRef<HTMLInputElement>(null);
  const second = useRef<HTMLInputElement>(null);
  const fileInput = useRef<HTMLInputElement>(null);
  const [stats, setStats] = useState<PassphraseStats>(EMPTY_STATS);
  const [error, setError] = useState<{ field: ErrorField; message: string } | null>(null);
  const [busy, setBusyState] = useState(false);
  const [forcePicker, setForcePicker] = useState(false);
  const fileId = useId();
  const errorId = useId();
  const needsPicker = (info.keyFile.required && !info.keyFile.preloaded) || forcePicker;
  const min = info.minMasterLength;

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

  const update = () => {
    setStats(passphraseStats(first.current?.value ?? "", second.current?.value ?? ""));
    if (error?.field === "next") setError(null);
    reportDirty();
  };

  const clearAll = () => {
    for (const r of [current, first, second]) if (r.current) r.current.value = "";
    setStats(EMPTY_STATS);
    onDirtyChange?.(false);
  };

  const clearCurrent = () => {
    if (current.current) current.current.value = "";
    reportDirty();
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const cur = current.current?.value ?? "";
    const a = first.current?.value ?? "";
    const b = second.current?.value ?? "";
    if (cur === "") return fail("current", "Enter your current master passphrase.");
    const problem = newPassphraseProblem(a, b, min);
    if (problem !== null) {
      if (problem.kind === "mismatch" && second.current) {
        second.current.value = "";
        setStats(passphraseStats(a, ""));
      }
      return fail("next", problem.message);
    }
    if (a === cur) return fail("next", "The new passphrase is the same as the current one.");

    setBusy(true);
    setError(null);
    let keyFile: Uint8Array | null = null;
    try {
      if (needsPicker) {
        const read = await readKeyFileInput(fileInput.current);
        if (read === "missing" || read === "invalid") {
          setBusy(false);
          return fail("keyFile", read === "missing" ? "Choose your key file." : "This does not look like a key file.");
        }
        keyFile = read;
      }
      // The inputs keep their values while the request runs (they are disabled), so that a
      // failure clears only the field that was wrong.
      await api.changeMaster(keyFile, cur, a);
      clearAll();
      notify("Master passphrase changed. Your passwords stay the same.", "success");
      onDone();
    } catch (err) {
      setBusy(false);
      const failure = unlockFailure(err);
      if (failure === "wrongMaster") {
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
          reportDirty();
        }}
      />
      <NewPassphraseFields
        first={first}
        second={second}
        stats={stats}
        min={min}
        onInput={update}
        disabled={busy}
        firstLabel="New master passphrase"
        secondLabel="Repeat new master passphrase"
        errorId={error ? errorId : undefined}
      />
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
      {busy ? (
        <p className="muted small" role="status">
          Re-encrypting the vault with Argon2id – this takes a few seconds.
        </p>
      ) : null}
      <div className="dialog-actions">
        <button type="button" className="button" onClick={onBack} disabled={busy}>
          Back
        </button>
        <button type="submit" className="button button-primary" disabled={busy}>
          {busy ? <span className="spinner" aria-hidden="true" /> : null}
          {busy ? "Changing…" : "Change master passphrase"}
        </button>
      </div>
    </form>
  );
}
