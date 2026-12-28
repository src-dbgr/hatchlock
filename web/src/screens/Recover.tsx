import { useId, useRef, useState, type FormEvent } from "react";
import { api, ApiError, hasReason, UNLOCK_FAILURE_MESSAGES } from "../api/client";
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
import { useI18n } from "../i18n";
import { useApiKeepAlive } from "../lib/useKeepAlive";
import { leakCheckNotice } from "../lib/leakCheck";
import { askPasskey, passkeysSupported } from "../lib/passkey";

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
  const { t, rich } = useI18n();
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
  /** No master passphrase from now on: offered only on a vault with passkeys, and only after one of them opened it. */
  const [withoutMaster, setWithoutMaster] = useState(false);
  const methodName = useId();
  const master = useRef<string | null>(null);
  const choice = useRef<KeyFileChoice>({ kind: "none" });
  const [copies, setCopies] = useState<readonly string[]>([]);
  const hasKeyFile = info.keyFile.required;

  /** Leaves the flow: the vault is locked, nothing was saved. */
  const cancel = async (notice: string | null = t("auth.recover.cancelled")) => {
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
      setError(t("auth.recover.typeCode"));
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
    if (withoutMaster) {
      try {
        await api.testPasskey(await askPasskey());
        master.current = null;
        setStep("newCode");
      } catch (err) {
        if (err instanceof ApiError && err.kind === "invalid") setError(err.message);
        else handleError(err);
      } finally {
        setBusy(false);
      }
      return;
    }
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
        setError(t("auth.recover.chooseKeyFileOrRemove"));
        return;
      }
    }
    master.current = checked.passphrase;
    if (choice.current.kind === "file" && choice.current !== next) choice.current.bytes.fill(0); // from an earlier try
    choice.current = next;
    setBusy(false);
    setStep("newCode");
  };

  const finish = async (groups: [string, string]) => {
    const next = master.current;
    if (withoutMaster) {
      await api.recoverFinishWithoutMaster(groups);
      wipe();
      notify(t("passkey.recover.done"), "success");
    } else {
      if (next === null) return;
      const leakCheck = await api.recoverFinish(choice.current, next, groups);
      wipe();
      notify(t("auth.recover.doneNotice"), "success");
      const notice = leakCheckNotice(leakCheck);
      if (notice !== null) notify(notice, "info");
    }
    try {
      setCopies(await api.oldCopies());
    } catch {
      setCopies([]); // e.g. locked meanwhile: the recovery itself succeeded
    }
    setStep("done");
  };

  const finishFailed = (err: unknown) => {
    if (hasReason(err, "WRONG_KEY_FILE")) {
      keyFile.force(); // also for the one given at start
      setError(UNLOCK_FAILURE_MESSAGES.wrongKeyFile);
      setStep("master");
    } else if (err instanceof ApiError && err.kind === "invalid") {
      // e.g. the new master is too short after all: back to it, the flow goes on
      setError(err.message);
      setStep("master");
    } else {
      wipe();
      handleError(err);
    }
  };

  const title =
    step === "done"
      ? t("auth.recover.titleDone")
      : step === "newCode"
        ? t("auth.recover.titleNewCode")
        : step === "master"
          ? t("auth.recover.titleMaster")
          : t("auth.master.forgot");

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
              {t("auth.recover.interrupted")}
            </p>
            <div className="dialog-actions">
              <button type="button" className="button" onClick={() => void cancel(null)} disabled={busy}>
                {t("common.cancel")}
              </button>
              <button type="button" className="button button-primary" onClick={() => void restart()} disabled={busy} autoFocus>
                {t("auth.recover.startAgain")}
              </button>
            </div>
          </>
        ) : step === "code" ? (
          <form onSubmit={(e) => void submitCode(e)} noValidate aria-busy={busy}>
            <p className="muted">{rich("auth.recover.codeLead", { name: <span className="vault-name">{info.vault.name}</span> })}</p>
            <div className="field">
              <label htmlFor={codeId}>{t("auth.recovery.code")}</label>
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
                {t("auth.recover.codeHint")}
              </p>
            </div>
            {error ? (
              <p id={errorId} className="form-error" role="alert">
                {error}
              </p>
            ) : null}
            <div className="dialog-actions">
              <button type="button" className="button" onClick={() => onCancel(null)} disabled={busy}>
                {t("common.back")}
              </button>
              <button type="submit" className="button button-primary" disabled={busy}>
                {busy ? <span className="spinner" aria-hidden="true" /> : null}
                {busy ? t("auth.recover.checking") : t("common.continue")}
              </button>
            </div>
          </form>
        ) : step === "master" ? (
          <form onSubmit={(e) => void submitMaster(e)} noValidate aria-busy={busy}>
            {info.slots.passkeys > 0 && passkeysSupported() ? (
              <fieldset className="choice-list">
                <legend>{t("passkey.recover.legend")}</legend>
                <label className="check">
                  <input type="radio" name={methodName} checked={!withoutMaster} disabled={busy} onChange={() => setWithoutMaster(false)} />
                  <span>{t("passkey.recover.master")}</span>
                </label>
                <label className="check">
                  <input type="radio" name={methodName} checked={withoutMaster} disabled={busy} onChange={() => setWithoutMaster(true)} />
                  <span>{t("passkey.recover.none")}</span>
                </label>
              </fieldset>
            ) : null}
            <p className="muted">{t(withoutMaster ? "passkey.recover.noneHint" : "auth.recover.masterLead")}</p>
            {withoutMaster ? null : (
              <>
                <NewPassphraseFields
                  model={passphrase}
                  min={info.minMasterLength}
                  onInput={() => setError(null)}
                  disabled={busy}
                  autoFocus
                  firstLabel={t("auth.master.newLabel")}
                  secondLabel={t("auth.master.repeatNewLabel")}
                  errorId={error ? errorId : undefined}
                />
                {hasKeyFile ? (
                  <div className="field">
                    {!removeKeyFile && keyFile.needed ? (
                      <KeyFilePicker
                        inputRef={keyFile.inputRef}
                        disabled={busy}
                        invalid={false}
                        hint={rich("auth.recover.keyFileKept", { fileName: <span className="mono">{keyFileName(info.vault.name)}</span> })}
                      />
                    ) : null}
                    <label className="check" htmlFor={removeId}>
                      <input id={removeId} type="checkbox" checked={removeKeyFile} disabled={busy} onChange={(e) => setRemoveKeyFile(e.target.checked)} />
                      <span>{t("auth.master.removeKeyFile")}</span>
                    </label>
                    {removeKeyFile ? (
                      <p className="warning small">
                        <AlertIcon /> {t("auth.master.removeKeyFileWarning")}
                      </p>
                    ) : null}
                  </div>
                ) : null}
              </>
            )}
            {error ? (
              <p id={errorId} className="form-error" role="alert">
                {error}
              </p>
            ) : null}
            <div className="dialog-actions">
              <button type="button" className="button" onClick={() => void cancel()} disabled={busy}>
                {t("common.cancel")}
              </button>
              <button type="submit" className="button button-primary" disabled={busy || passphrase.suggesting}>
                {t(withoutMaster ? "passkey.recover.test" : "auth.recover.nextNewCode")}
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
            commitLabel={t("auth.recover.commit")}
            busyLabel={t("common.saving")}
            lead={<p className="small muted">{t("auth.recover.newCodeLead")}</p>}
          />
        ) : step === "done" ? (
          <>
            <p>{t(withoutMaster ? "passkey.recover.doneText" : "auth.recover.done")}</p>
            {copies.length > 0 ? <OldCopies initial={copies} afterChange headingLevel={2} /> : null}
            <div className="dialog-actions">
              <button type="button" className="button button-primary" onClick={onDone} autoFocus>
                {t("auth.recover.openVault")}
              </button>
            </div>
          </>
        ) : null}
      </section>
      <AuthFooter version={info.version} />
    </main>
  );
}
