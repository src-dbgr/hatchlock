import { useId, useRef, useState, type FormEvent } from "react";
import { api, ApiError, hasReason, UNLOCK_FAILURE_MESSAGES, unlockFailure } from "../api/client";
import { AuthFooter } from "../components/AppVersion";
import { Brand } from "../components/Brand";
import { ConfirmDialog } from "../components/Dialog";
import { KeyIcon, LockIcon, PowerIcon, ShieldIcon } from "../components/Icons";
import { PassphraseInput } from "../components/PassphraseInput";
import { ReadOnlyBanner } from "../components/ReadOnly";
import { keyFileName } from "../components/KeyFile";
import { VaultSwitcher } from "../components/VaultSwitcher";
import { useApp } from "../context";
import { useI18n } from "../i18n";
import { readKeyFileInput } from "../lib/keyFileInput";
import { askPasskey, passkeysSupported } from "../lib/passkey";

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
  const { t, rich } = useI18n();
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
  const { master: hasMaster, passkeys } = info.slots;
  const canUsePasskeys = passkeysSupported();
  const passkeyButton = useRef<HTMLButtonElement>(null);
  const [asking, setAsking] = useState(false); // the browser asks for the passkey
  const [passkeyError, setPasskeyError] = useState<string | null>(null);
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
      fail(t("auth.unlock.enterMaster"), "passphrase");
      return;
    }
    setBusy(true);
    setError(null);
    setErrorField(null);
    setPasskeyError(null);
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

  /** Only after a click: the browser never asks for a passkey by itself (and Safari wants a gesture). */
  const withPasskey = async () => {
    setBusy(true);
    setAsking(true);
    setPasskeyError(null);
    setError(null);
    setErrorField(null);
    try {
      await api.unlockWithPasskey(await askPasskey());
      onUnlocked();
    } catch (err) {
      setBusy(false);
      setAsking(false);
      if (hasReason(err, "NO_VAULT") || hasReason(err, "VAULT_TOO_NEW")) onNoVault();
      else if (err instanceof ApiError && err.kind === "invalid") {
        setPasskeyError(err.message);
        window.setTimeout(() => passkeyButton.current?.focus(), 0);
      } else handleError(err);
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
        {notice ? (
          <p className="notice" role="status">
            {notice}
          </p>
        ) : (
          <p className="muted">
            {t(!hasMaster ? "passkey.unlock.lead" : passkeys > 0 && canUsePasskeys ? "passkey.unlock.leadBoth" : "auth.unlock.lead")}
          </p>
        )}
        <ReadOnlyBanner readOnly={info.readOnly} />
        {passkeys > 0 && canUsePasskeys ? (
          <div className="unlock-passkey">
            <button
              ref={passkeyButton}
              type="button"
              className="button button-primary button-block"
              onClick={() => void withPasskey()}
              disabled={busy}
              autoFocus
            >
              {asking ? <span className="spinner" aria-hidden="true" /> : <KeyIcon />}
              {t(asking ? "passkey.unlock.waiting" : "passkey.unlock.submit")}
            </button>
            {passkeyError ? (
              <p className="form-error" role="alert">
                {passkeyError}
              </p>
            ) : null}
            {hasMaster ? <p className="unlock-or small muted">{t("passkey.unlock.or")}</p> : null}
          </div>
        ) : !hasMaster ? (
          <p className="warning" role="alert">
            {t("passkey.error.unsupported")}
          </p>
        ) : null}
        {hasMaster ? (
          <form onSubmit={submit} noValidate aria-busy={busy && !asking}>
            <PassphraseInput
              label={t("auth.master.label")}
              inputRef={input}
              disabled={busy}
              autoFocus={passkeys === 0 || !canUsePasskeys}
              invalid={errorField === "passphrase"}
              describedBy={errorField === "passphrase" && error ? errorId : undefined}
            />
            {needsPicker ? (
              <div className="field">
                <label htmlFor={fileId}>{t("auth.keyFile.label")}</label>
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
                  {rich("auth.keyFile.hint", { fileName: <span className="mono">{keyFileName(info.vault.name)}</span> })}
                </p>
              </div>
            ) : info.keyFile.required && info.keyFile.preloaded ? (
              <p className="keyfile-note small">
                <ShieldIcon className="icon-inline" /> {t("auth.unlock.keyFilePreloaded")}
              </p>
            ) : null}
            {error ? (
              <p id={errorId} className="form-error" role="alert">
                {error}
              </p>
            ) : null}
            <button type="submit" className={`button button-block${passkeys > 0 && canUsePasskeys ? "" : " button-primary"}`} disabled={busy}>
              {busy && !asking ? <span className="spinner" aria-hidden="true" /> : null}
              {busy && !asking ? t("auth.unlock.unlocking") : t("auth.unlock.submit")}
            </button>
          </form>
        ) : null}
        {info.slots.recovery && info.readOnly === null ? (
          <p className="center small forgot">
            <button type="button" className="link-button" onClick={onForgot} disabled={busy}>
              {t(hasMaster ? "auth.master.forgot" : "passkey.unlock.notWorking")}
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
