import { useId, useRef, useState, type FormEvent } from "react";
import { api, ApiError, UNLOCK_FAILURE_MESSAGES, unlockFailure } from "../api/client";
import { Brand } from "../components/Brand";
import { LockIcon, ShieldIcon } from "../components/Icons";
import { PassphraseInput } from "../components/PassphraseInput";
import { VaultSwitcher } from "../components/VaultSwitcher";
import { useApp } from "../context";
import { takeTrimmedKeyFile } from "../lib/unlockFrame";

/** A key file is small ("spmk1:" + 48 characters); anything much larger is the wrong file. */
const MAX_KEY_FILE_SIZE = 4096;

export function Unlock({ notice, onUnlocked, onNoVault }: { notice: string | null; onUnlocked: () => void; onNoVault: () => void }) {
  const { info, handleError } = useApp();
  const input = useRef<HTMLInputElement>(null);
  const fileInput = useRef<HTMLInputElement>(null);
  const fileId = useId();
  const fileHintId = useId();
  const [error, setError] = useState<string | null>(null);
  const [errorField, setErrorField] = useState<"passphrase" | "keyFile" | null>(null);
  const [busy, setBusy] = useState(false);
  // Show the picker also when a preloaded key file turned out wrong or the server asks for one.
  const [forcePicker, setForcePicker] = useState(false);
  const needsPicker = (info.keyFile.required && !info.keyFile.preloaded) || forcePicker;

  const fail = (message: string, field: "passphrase" | "keyFile") => {
    setError(message);
    setErrorField(field);
    // focus after re-enabling the inputs
    window.setTimeout(() => (field === "keyFile" ? fileInput.current : input.current)?.focus(), 0);
  };

  const readKeyFile = async (): Promise<Uint8Array<ArrayBuffer> | null | "invalid"> => {
    if (!needsPicker) return null;
    const file = fileInput.current?.files?.[0];
    if (!file) return "invalid";
    if (file.size > MAX_KEY_FILE_SIZE) return "invalid";
    return takeTrimmedKeyFile(new Uint8Array(await file.arrayBuffer()));
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const field = input.current;
    if (!field || field.value === "") {
      fail("Enter your master passphrase.", "passphrase");
      return;
    }
    setBusy(true);
    setError(null);
    setErrorField(null);
    let keyFile: Uint8Array<ArrayBuffer> | null = null;
    try {
      const read = await readKeyFile();
      if (read === "invalid") {
        setBusy(false);
        const chosen = fileInput.current?.files?.length ?? 0;
        fail(chosen > 0 ? "This does not look like a key file." : "Choose your key file.", "keyFile");
        return;
      }
      keyFile = read;
      const sending = api.unlock(field.value, keyFile);
      field.value = "";
      await sending;
      onUnlocked();
    } catch (err) {
      setBusy(false);
      const failure = unlockFailure(err);
      if (failure === "wrongMaster") {
        fail(UNLOCK_FAILURE_MESSAGES.wrongMaster, "passphrase");
      } else if (failure === "wrongKeyFile" || failure === "keyFileRequired") {
        if (fileInput.current) fileInput.current.value = "";
        setForcePicker(true);
        fail(UNLOCK_FAILURE_MESSAGES[failure], "keyFile");
      } else if (err instanceof ApiError && err.status === 409) {
        onNoVault();
      } else if (err instanceof ApiError && err.kind === "invalid") {
        fail(err.message, "passphrase");
      } else {
        handleError(err);
      }
    } finally {
      keyFile?.fill(0);
    }
  };

  return (
    <main className="auth-page">
      <div className="auth-brand">
        <Brand />
        <VaultSwitcher unlocked={false} />
      </div>
      <section className="card auth-card" aria-labelledby="unlock-title">
        <div className="auth-icon">
          <LockIcon />
        </div>
        <h1 id="unlock-title">
          Unlock <span className="vault-name">{info.vault.name}</span>
        </h1>
        {notice ? (
          <p className="notice" role="status">
            {notice}
          </p>
        ) : (
          <p className="muted">Enter your master passphrase to continue.</p>
        )}
        <form onSubmit={submit} noValidate aria-busy={busy}>
          <PassphraseInput
            label="Master passphrase"
            inputRef={input}
            disabled={busy}
            autoFocus
            invalid={errorField === "passphrase"}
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
                aria-describedby={fileHintId}
                aria-invalid={errorField === "keyFile" || undefined}
                onChange={() => {
                  if (errorField === "keyFile") {
                    setError(null);
                    setErrorField(null);
                  }
                }}
              />
              <p id={fileHintId} className="field-hint">
                This vault is protected with a key file – choose <span className="mono">seed-perm.key</span>.
              </p>
            </div>
          ) : info.keyFile.required && info.keyFile.preloaded ? (
            <p className="keyfile-note small">
              <ShieldIcon className="icon-inline" /> Key file loaded from the start command
            </p>
          ) : null}
          {error ? (
            <p className="form-error" role="alert">
              {error}
            </p>
          ) : null}
          <button type="submit" className="button button-primary button-block" disabled={busy}>
            {busy ? <span className="spinner" aria-hidden="true" /> : null}
            {busy ? "Unlocking…" : "Unlock"}
          </button>
        </form>
      </section>
    </main>
  );
}
