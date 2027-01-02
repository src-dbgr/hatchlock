import { useEffect, useId, useRef, useState, type FormEvent } from "react";
import { api, ApiError, UNLOCK_FAILURE_MESSAGES, unlockFailure } from "../api/client";
import { AuthFooter } from "../components/AppVersion";
import { Brand } from "../components/Brand";
import { ConfirmDialog } from "../components/Dialog";
import { AlertIcon, LockIcon, PowerIcon, ShieldIcon } from "../components/Icons";
import { PassphraseInput } from "../components/PassphraseInput";
import { ReadOnlyBanner } from "../components/ReadOnly";
import { keyFileName } from "../components/KeyFile";
import { VaultSwitcher } from "../components/VaultSwitcher";
import { useApp } from "../context";
import { useI18n } from "../i18n";
import { readKeyFileInput } from "../lib/keyFileInput";
import type { RekeyRecord } from "../lib/rekeyRecord";

export function Unlock({
  notice,
  rekeyed,
  onUnlocked,
  onNoVault,
  onForgot,
}: {
  notice: string | null;
  /** The vault took another computer's re-key over, or may have: then only that one's master passphrase opens it. */
  rekeyed: RekeyRecord | null;
  onUnlocked: () => void;
  onNoVault: () => void;
  /** "Forgot your master passphrase?": the recover flow with the recovery code. */
  onForgot: () => void;
}) {
  const { info, handleError, quit, refreshInfo } = useApp();
  const { t, rich } = useI18n();
  // After a lock the state is still the one of the open vault: what the lock screen says is asked for.
  const outdated = info.state === "UNLOCKED";
  useEffect(() => {
    if (outdated) void refreshInfo();
  }, [outdated, refreshInfo]);
  const waiting = outdated ? null : (info.waitingMaster ?? null);
  const [quitting, setQuitting] = useState(false);
  const input = useRef<HTMLInputElement>(null);
  const fileInput = useRef<HTMLInputElement>(null);
  const fileId = useId();
  const fileHintId = useId();
  const errorId = useId();
  const [error, setError] = useState<string | null>(null);
  const [errorField, setErrorField] = useState<"passphrase" | "keyFile" | null>(null);
  const [busy, setBusy] = useState(false);
  // Show the picker also when a preloaded key file turned out wrong or the server asks for one.
  const [forcePicker, setForcePicker] = useState(false);
  const needsOwn = (info.keyFile.required && !info.keyFile.preloaded) || forcePicker;
  /** The picker is only there for the new master passphrase of another computer. */
  const forNew = !needsOwn && waiting?.keyFile === true;
  const needsPicker = needsOwn || forNew;

  const fail = (message: string, field: "passphrase" | "keyFile") => {
    setError(message);
    setErrorField(field);
    // focus after re-enabling the inputs
    window.setTimeout(() => (field === "keyFile" ? fileInput.current : input.current)?.focus(), 0);
  };

  const readKeyFile = async (): Promise<Uint8Array<ArrayBuffer> | null | "invalid"> => {
    if (!needsPicker) return null;
    const read = await readKeyFileInput(fileInput.current);
    // only the new master passphrase of another computer needs it: the one of this vault does without
    if (read === "missing" && forNew) return null;
    return read === "missing" ? "invalid" : read;
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const field = input.current;
    if (!field || field.value === "") {
      fail(t("auth.unlock.enterMaster"), "passphrase");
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
        fail(chosen > 0 ? t("auth.keyFile.notAKeyFile") : t("auth.keyFile.choose"), "keyFile");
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
        fail(waiting?.keyFile ? t("sync.unlock.wrongOrNoKeyFile") : UNLOCK_FAILURE_MESSAGES.wrongMaster, "passphrase");
      } else if (failure === "wrongKeyFile" || failure === "keyFileRequired") {
        if (fileInput.current) fileInput.current.value = "";
        // a file chosen for the new passphrase says nothing about this vault's own: that field may be left empty again
        if (!forNew || keyFile === null) setForcePicker(true);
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
        <h1 id="unlock-title">{rich("auth.unlock.title", { name: <span className="vault-name">{info.vault.name}</span> })}</h1>
        {rekeyed !== null && rekeyed.changed !== null ? (
          <p className="warning small" role="status">
            <AlertIcon /> <span>{t(rekeyed.decision === "rekey" ? "rekey.unknown.locked" : rekeyed.changed === "taken" ? "sync.rekey.lockedTaken" : "sync.rekey.lockedUnknown")}</span>
          </p>
        ) : null}
        {notice ? (
          <p className="notice" role="status">
            {notice}
          </p>
        ) : (
          <p className="muted">{t("auth.unlock.lead")}</p>
        )}
        <ReadOnlyBanner readOnly={info.readOnly} />
        {waiting !== null ? (
          <p className="notice" role="status">
            {t(waiting.keyFile ? "sync.unlock.waitingKeyFile" : "sync.unlock.waiting")}
          </p>
        ) : null}
        <form onSubmit={submit} noValidate aria-busy={busy}>
          <PassphraseInput
            label={t("auth.master.label")}
            inputRef={input}
            disabled={busy}
            autoFocus
            invalid={errorField === "passphrase"}
            describedBy={errorField === "passphrase" && error ? errorId : undefined}
          />
          {needsPicker ? (
            <div className="field">
              <label htmlFor={fileId}>{t(forNew ? "sync.unlock.keyFile" : "auth.keyFile.label")}</label>
              <input
                ref={fileInput}
                id={fileId}
                className="input file-input"
                type="file"
                accept=".key,text/plain"
                disabled={busy}
                aria-describedby={errorField === "keyFile" && error ? `${fileHintId} ${errorId}` : fileHintId}
                aria-invalid={errorField === "keyFile" || undefined}
                onChange={() => {
                  if (errorField === "keyFile") {
                    setError(null);
                    setErrorField(null);
                  }
                }}
              />
              <p id={fileHintId} className="field-hint">
                {forNew ? t("sync.unlock.keyFileHint") : rich("auth.keyFile.hint", { fileName: <span className="mono">{keyFileName(info.vault.name)}</span> })}
              </p>
            </div>
          ) : null}
          {!needsOwn && info.keyFile.required && info.keyFile.preloaded ? (
            <p className="keyfile-note small">
              <ShieldIcon className="icon-inline" /> {t("auth.unlock.keyFilePreloaded")}
            </p>
          ) : null}
          {error ? (
            <p id={errorId} className="form-error" role="alert">
              {error}
            </p>
          ) : null}
          <button type="submit" className="button button-primary button-block" disabled={busy}>
            {busy ? <span className="spinner" aria-hidden="true" /> : null}
            {busy ? t("auth.unlock.unlocking") : t("auth.unlock.submit")}
          </button>
        </form>
        {info.slots.recovery && info.readOnly === null ? (
          <p className="center small forgot">
            <button type="button" className="link-button" onClick={onForgot} disabled={busy}>
              {t("auth.master.forgot")}
            </button>
          </p>
        ) : null}
        <div className="auth-footer">
          <button type="button" className="button button-ghost button-sm" onClick={() => setQuitting(true)} disabled={busy}>
            <PowerIcon /> {t("auth.unlock.quit")}
          </button>
        </div>
      </section>
      {quitting ? (
        <ConfirmDialog title={t("auth.unlock.quitTitle")} confirmLabel={t("auth.unlock.quitConfirm")} onClose={() => setQuitting(false)} onConfirm={quit}>
          <p>{t("auth.unlock.quitBody")}</p>
        </ConfirmDialog>
      ) : null}
      <AuthFooter version={info.version} />
    </main>
  );
}
