import { useId, useRef, useState, type FormEvent } from "react";
import { api, ApiError, hasReason } from "../api/client";
import type { RecoveryOffer } from "../api/types";
import { AuthFooter } from "../components/AppVersion";
import { Brand } from "../components/Brand";
import { ChevronIcon, ShieldIcon } from "../components/Icons";
import { KeyFileExplainer, KeyFileSetup } from "../components/KeyFile";
import { NewPassphraseFields, useNewPassphrase } from "../components/NewPassphraseFields";
import { RecoveryCodeSteps } from "../components/RecoveryCode";
import { VaultSwitcher, type SwitcherHandle } from "../components/VaultSwitcher";
import { useApp } from "../context";
import { useApiKeepAlive } from "../lib/useKeepAlive";
import { DESTROY_THE_SHEET } from "./RecoveryCodeRequired";
import { keyFileBytesFromText } from "../lib/unlockFrame";

export function CreateVault({ onCreated }: { onCreated: () => void }) {
  const { info, handleError } = useApp();
  // while the code is written down, the user's activity keeps the server's idle lock from discarding it
  useApiKeepAlive(api.ping, handleError);
  // Only derived numbers live in state, never the passphrase itself.
  const passphrase = useNewPassphrase();
  const { first, second } = passphrase;
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const submitting = useRef(false);
  // Key file (optional): section open, key file in use, confirmed key text (null until "saved").
  const [keyOpen, setKeyOpen] = useState(false);
  const [useKeyFile, setUseKeyFile] = useState(false);
  const [keyText, setKeyText] = useState<string | null>(null);
  const keySectionId = useId();
  const switcher = useRef<SwitcherHandle>(null);
  const errorId = useId();
  const min = info.minMasterLength;

  // Step 2: the recovery code (concept 13.1). The vault is created only with it, in one step, after
  // the user typed two of its groups; until then nothing is saved. The checked passphrase waits here.
  const [offer, setOffer] = useState<RecoveryOffer | null>(null);
  const [offerNotice, setOfferNotice] = useState<string | null>(null);
  const checkedPassphrase = useRef<string | null>(null);

  const backToMaster = (message: string | null = null) => {
    checkedPassphrase.current = null;
    setOffer(null);
    setOfferNotice(null);
    submitting.current = false;
    setBusy(false);
    setError(message);
    window.setTimeout(() => first.current?.focus(), 0);
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (submitting.current) return; // no second submit while the first is checked or sent
    submitting.current = true;
    setBusy(true); // before awaiting the check: the fields cannot change meanwhile
    const checked = await passphrase.check(min);
    const stop = (message: string, focus: typeof first | null) => {
      submitting.current = false;
      setBusy(false);
      setError(message);
      if (focus) window.setTimeout(() => focus.current?.focus(), 0); // once enabled again
    };
    if (!checked.ok) return stop(checked.problem.message, checked.problem.kind === "mismatch" ? second : first);
    if (useKeyFile && keyText === null) return stop("Save the key file and tick “I have saved the key file” first.", null);
    try {
      const next = await api.newRecoveryCode(null);
      checkedPassphrase.current = checked.passphrase; // exactly the value that was checked is sent
      setOffer(next);
    } catch (err) {
      submitting.current = false;
      setBusy(false);
      if (err instanceof ApiError && (err.kind === "invalid" || err.kind === "other")) setError(err.message);
      else handleError(err);
    }
  };

  const create = async (groups: [string, string]) => {
    const master = checkedPassphrase.current;
    if (master === null) return;
    const keyBytes = useKeyFile && keyText !== null ? keyFileBytesFromText(keyText) : null;
    try {
      await api.createVault(master, keyBytes, groups);
    } finally {
      keyBytes?.fill(0);
    }
    checkedPassphrase.current = null;
    passphrase.clear();
    onCreated();
  };

  const createFailed = async (err: unknown) => {
    if (hasReason(err, "RECOVERY_CODE_EXPIRED")) {
      // the app locked meanwhile (idle): the code shown was discarded and opens nothing
      try {
        setOffer(await api.newRecoveryCode(null));
        setOfferNotice(`The app was locked meanwhile, so the code shown before was discarded. ${DESTROY_THE_SHEET} This is a new one: write down this one.`);
      } catch (next) {
        handleError(next);
      }
    } else if (err instanceof ApiError && (err.kind === "invalid" || err.kind === "other")) {
      backToMaster(err.message);
    } else {
      backToMaster(null);
      handleError(err);
    }
  };

  if (offer !== null) {
    return (
      <main className="auth-page">
        <div className="auth-brand">
          <Brand />
        </div>
        <section className="card auth-card recovery-card" aria-labelledby="create-code-title">
          <h1 id="create-code-title">Your recovery code</h1>
          {offerNotice ? (
            <p className="notice" role="status">
              {offerNotice}
            </p>
          ) : null}
          <RecoveryCodeSteps
            key={offer.code}
            offer={offer}
            vaultName={info.vault.name}
            onCommit={create}
            onCancel={() => backToMaster()}
            onError={(err) => void createFailed(err)}
            cancelLabel="Back"
            commitLabel="Create vault"
            busyLabel="Creating vault…"
          />
        </section>
        <AuthFooter version={info.version} />
      </main>
    );
  }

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
          key, so changing the master passphrase later changes no password. Pick something you will remember: if you
          forget it, the recovery code you get in the next step is the only way back.
        </p>
        <form onSubmit={submit} noValidate aria-busy={busy}>
          <NewPassphraseFields
            model={passphrase}
            min={min}
            onInput={() => setError(null)}
            disabled={busy}
            autoFocus
            errorId={error ? errorId : undefined}
            keyFileNote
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
            {busy ? "Preparing…" : "Next: your recovery code"}
          </button>
        </form>
      </section>
      <AuthFooter version={info.version} />
    </main>
  );
}
