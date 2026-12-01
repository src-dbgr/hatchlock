import { useId, useRef, useState, type FormEvent } from "react";
import { api, ApiError } from "../api/client";
import { Brand } from "../components/Brand";
import { ChevronIcon, ShieldIcon } from "../components/Icons";
import { KeyFileExplainer, KeyFileSetup } from "../components/KeyFile";
import { NewPassphraseFields } from "../components/NewPassphraseFields";
import { VaultSwitcher, type SwitcherHandle } from "../components/VaultSwitcher";
import { useApp } from "../context";
import { EMPTY_STATS, newPassphraseProblem, passphraseStats, type PassphraseStats } from "../lib/passphrase";
import { keyFileBytesFromText } from "../lib/unlockFrame";

export function CreateVault({ onCreated }: { onCreated: () => void }) {
  const { info, handleError } = useApp();
  const first = useRef<HTMLInputElement>(null);
  const second = useRef<HTMLInputElement>(null);
  // Only derived numbers live in state, never the passphrase itself.
  const [stats, setStats] = useState<PassphraseStats>(EMPTY_STATS);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  // Key file (optional): section open, key file in use, confirmed key text (null until "saved").
  const [keyOpen, setKeyOpen] = useState(false);
  const [useKeyFile, setUseKeyFile] = useState(false);
  const [keyText, setKeyText] = useState<string | null>(null);
  const keySectionId = useId();
  const switcher = useRef<SwitcherHandle>(null);
  const errorId = useId();
  const min = info.minMasterLength;

  const update = () => {
    const a = first.current?.value ?? "";
    const b = second.current?.value ?? "";
    setStats(passphraseStats(a, b));
    setError(null);
  };

  const clearInputs = () => {
    if (first.current) first.current.value = "";
    if (second.current) second.current.value = "";
    setStats(EMPTY_STATS);
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const a = first.current?.value ?? "";
    const b = second.current?.value ?? "";
    const problem = newPassphraseProblem(a, b, min);
    if (problem !== null) {
      setError(problem.message);
      if (problem.kind === "mismatch") {
        if (second.current) second.current.value = "";
        second.current?.focus();
        setStats((s) => ({ ...s, matches: false, confirmTouched: false }));
      }
      return;
    }
    if (useKeyFile && keyText === null) {
      setError("Save the key file and tick “I have saved the key file” first.");
      return;
    }
    setBusy(true);
    const keyBytes = useKeyFile && keyText !== null ? keyFileBytesFromText(keyText) : null;
    const sending = api.createVault(a, keyBytes);
    clearInputs();
    try {
      await sending;
      onCreated();
    } catch (err) {
      setBusy(false);
      if (err instanceof ApiError && (err.kind === "invalid" || err.kind === "other")) {
        setError(err.message);
        first.current?.focus();
      } else {
        handleError(err);
      }
    } finally {
      keyBytes?.fill(0);
    }
  };

  return (
    <main className="auth-page">
      <div className="auth-brand">
        <Brand />
        <VaultSwitcher unlocked={false} ref={switcher} />
      </div>
      <section className="card auth-card" aria-labelledby="create-title">
        <h1 id="create-title">
          Create vault <span className="vault-name">“{info.vault.name}”</span>
        </h1>
        <p className="muted small create-back">
          Nothing is saved until you create it.{" "}
          <button type="button" className="link-button" onClick={() => switcher.current?.open()} disabled={busy}>
            Choose another vault
          </button>
        </p>
        <p className="muted">
          Choose one master passphrase. It opens the vault; the passwords are generated from the vault's own random
          key, so changing the master passphrase later changes no password. Nobody can recover it for you, so pick
          something you will remember.
        </p>
        <form onSubmit={submit} noValidate aria-busy={busy}>
          <NewPassphraseFields
            first={first}
            second={second}
            stats={stats}
            min={min}
            onInput={update}
            disabled={busy}
            autoFocus
            errorId={error ? errorId : undefined}
          />
          <section className={`keyfile-section${keyOpen ? " is-open" : ""}`}>
            <button
              type="button"
              className="disclosure"
              aria-expanded={keyOpen}
              aria-controls={keySectionId}
              onClick={() => setKeyOpen((o) => !o)}
            >
              <ShieldIcon />
              <span className="disclosure-label">Add a key file (optional)</span>
              {useKeyFile ? <span className="badge">On</span> : null}
              <ChevronIcon className="disclosure-chevron" />
            </button>
            <div id={keySectionId} className="keyfile-body" hidden={!keyOpen}>
              <KeyFileExplainer />
              {useKeyFile ? (
                <>
                  <KeyFileSetup onReady={setKeyText} disabled={busy} />
                  <button type="button" className="button button-sm button-ghost" onClick={() => setUseKeyFile(false)} disabled={busy}>
                    Don’t use a key file
                  </button>
                </>
              ) : (
                <button type="button" className="button button-sm" onClick={() => setUseKeyFile(true)} disabled={busy}>
                  Create key file
                </button>
              )}
            </div>
          </section>
          {error ? (
            <p id={errorId} className="form-error" role="alert">
              {error}
            </p>
          ) : null}
          <button
            type="submit"
            className="button button-primary button-block"
            disabled={busy || (useKeyFile && keyText === null)}
          >
            {busy ? <span className="spinner" aria-hidden="true" /> : null}
            {busy ? "Creating vault…" : "Create vault"}
          </button>
          {busy ? (
            <p className="muted small center" role="status">
              Deriving the key with Argon2id ({info.kdf.memoryMiB} MiB) – this takes a moment.
            </p>
          ) : null}
        </form>
      </section>
    </main>
  );
}
