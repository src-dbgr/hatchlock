import { useId, useRef, useState, type FormEvent } from "react";
import { api, ApiError, UNLOCK_FAILURE_MESSAGES, unlockFailure } from "../api/client";
import { AuthFooter } from "../components/AppVersion";
import { Brand } from "../components/Brand";
import { ConfirmDialog } from "../components/Dialog";
import { LockIcon, PowerIcon, ShieldIcon } from "../components/Icons";
import { PassphraseInput } from "../components/PassphraseInput";
import { ReadOnlyBanner } from "../components/ReadOnly";
import { keyFileName } from "../components/KeyFile";
import { VaultSwitcher } from "../components/VaultSwitcher";
import { useApp } from "../context";
import { readKeyFileInput } from "../lib/keyFileInput";

export function Unlock({
  notice,
  onUnlocked,
  onNoVault,
  onForgot,
}: {
  notice: string | null;
  onUnlocked: () => void;
  onNoVault: () => void;
  /** "Forgot your master passphrase?": the recover flow with the recovery code. */
  onForgot: () => void;
}) {
  const { info, handleError, quit } = useApp();
  const [quitting, setQuitting] = useState(false);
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
    const read = await readKeyFileInput(fileInput.current);
    return read === "missing" ? "invalid" : read;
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
      // The input keeps the passphrase while the request runs (it is disabled), so that a
      // key file problem only asks for the key file; it is cleared on every other outcome.
      await api.unlock(field.value, keyFile);
      field.value = "";
      onUnlocked();
    } catch (err) {
      setBusy(false);
      const failure = unlockFailure(err);
      if (failure !== "wrongKeyFile" && failure !== "keyFileRequired") field.value = "";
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
        <ReadOnlyBanner readOnly={info.readOnly} noRecoveryCode={info.format === 6 && !info.slots.recovery} />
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
                This vault is protected with a key file – choose its key file (saved as{" "}
                <span className="mono">{keyFileName(info.vault.name)}</span>).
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
        {info.slots.recovery && info.readOnly === null ? (
          <p className="center small forgot">
            <button type="button" className="link-button" onClick={onForgot} disabled={busy}>
              Forgot your master passphrase?
            </button>
          </p>
        ) : null}
        <div className="auth-footer">
          <button type="button" className="button button-ghost button-sm" onClick={() => setQuitting(true)} disabled={busy}>
            <PowerIcon /> Quit the app
          </button>
        </div>
      </section>
      {quitting ? (
        <ConfirmDialog title="Quit the app?" confirmLabel="Quit" onClose={() => setQuitting(false)} onConfirm={quit}>
          <p>The app stops. Start it again when you need your passwords.</p>
        </ConfirmDialog>
      ) : null}
      <AuthFooter version={info.version} />
    </main>
  );
}
