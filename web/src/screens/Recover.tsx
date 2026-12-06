import { useId, useRef, useState, type FormEvent } from "react";
import { api, ApiError, hasReason } from "../api/client";
import type { KeyFileChoice, RecoveryOffer } from "../api/types";
import { AuthFooter } from "../components/AppVersion";
import { Brand } from "../components/Brand";
import { AlertIcon, KeyIcon } from "../components/Icons";
import { keyFileName } from "../components/KeyFile";
import { KeyFilePicker, useReEntryKeyFile } from "../components/KeyFilePicker";
import { NewPassphraseFields, useNewPassphrase } from "../components/NewPassphraseFields";
import { OldCopies } from "../components/OldCopies";
import { RecoveryCodeSteps } from "../components/RecoveryCode";
import { useApp } from "../context";
import { useApiKeepAlive } from "../lib/useKeepAlive";

type Step = "code" | "master" | "newCode" | "done";

/**
 * "Forgot your master passphrase?" (concept 13.5): the recovery code opens the restricted state
 * RECOVERING, in which only this flow can go on. The user sets a new master passphrase (and keeps or
 * removes the key file), gets a new recovery code and confirms two of its groups; both are saved in
 * one step at the end. Cancelling at any point locks the vault: nothing changed, the old code still
 * works. `interrupted`: the page was reloaded while RECOVERING; the new code is gone, so the flow
 * starts again.
 */
export function Recover({ interrupted, onCancel, onDone }: { interrupted: boolean; onCancel: (notice: string | null) => void; onDone: () => void }) {
  const { info, notify, handleError } = useApp();
  // the user writes the new code down here: their activity keeps the server's idle lock away
  useApiKeepAlive(api.ping, handleError);
  const [step, setStep] = useState<Step>("code");
  const [offer, setOffer] = useState<RecoveryOffer | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [restarting, setRestarting] = useState(interrupted);
  const codeInput = useRef<HTMLInputElement>(null);
  const codeId = useId();
  const codeHintId = useId();
  const errorId = useId();
  const passphrase = useNewPassphrase();
  const keyFile = useReEntryKeyFile();
  const [removeKeyFile, setRemoveKeyFile] = useState(false);
  const removeId = useId();
  const master = useRef<string | null>(null);
  const choice = useRef<KeyFileChoice>({ kind: "none" });
  const [copies, setCopies] = useState<readonly string[]>([]);
  const hasKeyFile = info.keyFile.required;

  /** Leaves the flow: the vault is locked, nothing was saved. */
  const cancel = async (notice: string | null = "Nothing was changed. Your recovery code and master passphrase still work.") => {
    wipe();
    try {
      await api.lock();
    } catch (err) {
      if (!(err instanceof ApiError && err.kind === "locked")) {
        handleError(err);
        return;
      }
    }
    onCancel(notice);
  };

  const wipe = () => {
    master.current = null;
    if (choice.current.kind === "file") choice.current.bytes.fill(0);
    choice.current = { kind: "none" };
    passphrase.clear();
    setOffer(null);
  };

  const restart = async () => {
    setBusy(true);
    try {
      await api.lock();
    } catch (err) {
      if (!(err instanceof ApiError && err.kind === "locked")) handleError(err);
    }
    setBusy(false);
    setRestarting(false);
  };

  const submitCode = async (e: FormEvent) => {
    e.preventDefault();
    const input = codeInput.current;
    const typed = input?.value ?? "";
    if (typed.trim() === "") {
      setError("Type your recovery code.");
      input?.focus();
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const next = await api.recoverStart(typed);
      if (input) input.value = "";
      setOffer(next);
      setStep("master");
    } catch (err) {
      if (hasReason(err, "RECOVERY_CODE_TYPO") || hasReason(err, "WRONG_RECOVERY_CODE") || hasReason(err, "NO_RECOVERY_CODE")
          || hasReason(err, "VAULT_READ_ONLY")) {
        setError((err as ApiError).message);
        window.setTimeout(() => input?.focus(), 0);
      } else if (err instanceof ApiError && err.kind === "invalid") {
        setError(err.message);
      } else {
        handleError(err);
      }
    } finally {
      setBusy(false);
    }
  };

  const submitMaster = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    const checked = await passphrase.check(info.minMasterLength);
    if (!checked.ok) {
      setBusy(false);
      setError(checked.problem.message);
      return;
    }
    let next: KeyFileChoice = { kind: "none" };
    if (hasKeyFile && !removeKeyFile) {
      const read = await keyFile.read();
      if (!read.ok) {
        setBusy(false);
        setError(read.message);
        return;
      }
      next = read.bytes !== null ? { kind: "file", bytes: read.bytes } : info.keyFile.preloaded ? { kind: "preloaded" } : { kind: "none" };
      if (next.kind === "none") {
        setBusy(false);
        setError("Choose the vault's key file, or remove it from the vault.");
        return;
      }
    }
    master.current = checked.passphrase;
    choice.current = next;
    setBusy(false);
    setStep("newCode");
  };

  const finish = async (groups: [string, string]) => {
    const next = master.current;
    if (next === null) return;
    await api.recoverFinish(choice.current, next, groups);
    wipe();
    notify("Your new master passphrase and your new recovery code are set up. Your passwords stay the same.", "success");
    try {
      setCopies(await api.oldCopies());
    } catch {
      setCopies([]); // e.g. locked meanwhile: the recovery itself succeeded
    }
    setStep("done");
  };

  const finishFailed = (err: unknown) => {
    if (err instanceof ApiError && err.kind === "invalid") {
      // e.g. the new master is too short after all: back to it, the flow goes on
      setError(err.message);
      setStep("master");
    } else {
      wipe();
      handleError(err);
    }
  };

  const title =
    step === "done" ? "Your vault is open again" : step === "newCode" ? "Your new recovery code" : step === "master" ? "Choose a new master passphrase" : "Forgot your master passphrase?";

  return (
    <main className="auth-page">
      <div className="auth-brand">
        <Brand />
      </div>
      <section className="card auth-card recovery-card" aria-labelledby="recover-title">
        <div className="auth-icon">
          <KeyIcon />
        </div>
        <h1 id="recover-title">{title}</h1>

        {restarting ? (
          <>
            <p className="notice" role="status">
              The recovery was interrupted before it was finished. Nothing was changed; start again with your recovery code.
            </p>
            <div className="dialog-actions">
              <button type="button" className="button" onClick={() => void cancel(null)} disabled={busy}>
                Cancel
              </button>
              <button type="button" className="button button-primary" onClick={() => void restart()} disabled={busy} autoFocus>
                Start again
              </button>
            </div>
          </>
        ) : step === "code" ? (
          <form onSubmit={(e) => void submitCode(e)} noValidate aria-busy={busy}>
            <p className="muted">
              Your recovery code opens the vault <span className="vault-name">{info.vault.name}</span> once, to set a new master
              passphrase. You then get a new recovery code. Until both are set up at the end, nothing changes.
            </p>
            <div className="field">
              <label htmlFor={codeId}>Recovery code</label>
              <input
                ref={codeInput}
                id={codeId}
                className="input mono"
                autoComplete="off"
                autoCapitalize="characters"
                spellCheck={false}
                disabled={busy}
                autoFocus
                placeholder="spmr1:XXXXX-XXXXX-…"
                aria-describedby={error ? `${codeHintId} ${errorId}` : codeHintId}
                aria-invalid={error !== null || undefined}
                onInput={() => setError(null)}
              />
              <p id={codeHintId} className="field-hint">
                The 11 groups from your sheet. Case, spaces and hyphens do not matter; O counts as 0, I and L as 1. If you have
                several sheets, use the one with the highest number.
              </p>
            </div>
            {error ? (
              <p id={errorId} className="form-error" role="alert">
                {error}
              </p>
            ) : null}
            <div className="dialog-actions">
              <button type="button" className="button" onClick={() => onCancel(null)} disabled={busy}>
                Back
              </button>
              <button type="submit" className="button button-primary" disabled={busy}>
                {busy ? <span className="spinner" aria-hidden="true" /> : null}
                {busy ? "Checking…" : "Continue"}
              </button>
            </div>
          </form>
        ) : step === "master" ? (
          <form onSubmit={(e) => void submitMaster(e)} noValidate aria-busy={busy}>
            <p className="muted">
              The recovery code is right. Choose a new master passphrase. Your passwords stay the same; the old master passphrase
              will no longer open this vault.
            </p>
            <NewPassphraseFields
              model={passphrase}
              min={info.minMasterLength}
              onInput={() => setError(null)}
              disabled={busy}
              autoFocus
              firstLabel="New master passphrase"
              secondLabel="Repeat new master passphrase"
              errorId={error ? errorId : undefined}
            />
            {hasKeyFile ? (
              <div className="field">
                {!removeKeyFile && keyFile.needed ? (
                  <KeyFilePicker
                    inputRef={keyFile.inputRef}
                    disabled={busy}
                    invalid={false}
                    hint={
                      <>
                        This vault is protected with a key file and keeps it: choose it (saved as{" "}
                        <span className="mono">{keyFileName(info.vault.name)}</span>).
                      </>
                    }
                  />
                ) : null}
                <label className="check" htmlFor={removeId}>
                  <input id={removeId} type="checkbox" checked={removeKeyFile} disabled={busy} onChange={(e) => setRemoveKeyFile(e.target.checked)} />
                  <span>Remove the key file from this vault</span>
                </label>
                {removeKeyFile ? (
                  <p className="warning small">
                    <AlertIcon /> The vault will then be protected by your master passphrase only. A stolen vault file can be
                    attacked by guessing the passphrase.
                  </p>
                ) : null}
              </div>
            ) : null}
            {error ? (
              <p id={errorId} className="form-error" role="alert">
                {error}
              </p>
            ) : null}
            <div className="dialog-actions">
              <button type="button" className="button" onClick={() => void cancel()} disabled={busy}>
                Cancel
              </button>
              <button type="submit" className="button button-primary" disabled={busy || passphrase.suggesting}>
                Next: your new recovery code
              </button>
            </div>
          </form>
        ) : step === "newCode" && offer !== null ? (
          <RecoveryCodeSteps
            key={offer.code}
            offer={offer}
            vaultName={info.vault.name}
            onCommit={finish}
            onCancel={() => void cancel()}
            onError={finishFailed}
            commitLabel="Save and open the vault"
            busyLabel="Saving…"
            lead={
              <p className="small muted">
                It replaces your current recovery code, which stops working once the new one is set up.
              </p>
            }
          />
        ) : step === "done" ? (
          <>
            <p>
              The new master passphrase and recovery code are set up. Your old master passphrase and your old recovery code no
              longer open this vault file. Copies of the file made before still open with the old master passphrase (and, if
              they were made after the vault had a recovery code, with the old recovery code).
            </p>
            {copies.length > 0 ? <OldCopies initial={copies} afterChange /> : null}
            <div className="dialog-actions">
              <button type="button" className="button button-primary" onClick={onDone} autoFocus>
                Open the vault
              </button>
            </div>
          </>
        ) : null}
      </section>
      <AuthFooter version={info.version} />
    </main>
  );
}
