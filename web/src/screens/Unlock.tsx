import { useRef, useState, type FormEvent } from "react";
import { api, ApiError } from "../api/client";
import { Brand } from "../components/Brand";
import { LockIcon } from "../components/Icons";
import { PassphraseInput } from "../components/PassphraseInput";
import { useApp } from "../context";

export function Unlock({ notice, onUnlocked, onNoVault }: { notice: string | null; onUnlocked: () => void; onNoVault: () => void }) {
  const { handleError } = useApp();
  const input = useRef<HTMLInputElement>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const field = input.current;
    if (!field || field.value === "") {
      setError("Enter your master passphrase.");
      field?.focus();
      return;
    }
    setBusy(true);
    setError(null);
    const sending = api.unlock(field.value);
    field.value = "";
    try {
      await sending;
      onUnlocked();
    } catch (err) {
      setBusy(false);
      if (err instanceof ApiError && err.kind === "wrongPassphrase") {
        setError("Wrong master passphrase");
        // focus after re-enabling the input
        window.setTimeout(() => input.current?.focus(), 0);
      } else if (err instanceof ApiError && err.status === 409) {
        onNoVault();
      } else {
        handleError(err);
      }
    }
  };

  return (
    <main className="auth-page">
      <div className="auth-brand">
        <Brand />
      </div>
      <section className="card auth-card" aria-labelledby="unlock-title">
        <div className="auth-icon">
          <LockIcon />
        </div>
        <h1 id="unlock-title">Unlock vault</h1>
        {notice ? (
          <p className="notice" role="status">
            {notice}
          </p>
        ) : (
          <p className="muted">Enter your master passphrase to continue.</p>
        )}
        <form onSubmit={submit} noValidate aria-busy={busy}>
          <PassphraseInput label="Master passphrase" inputRef={input} disabled={busy} autoFocus invalid={error !== null} />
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
