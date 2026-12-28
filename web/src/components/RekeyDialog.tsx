import { useId, useRef, useState, type FormEvent } from "react";
import { api, ApiError, hasReason, isReadOnlyRefusal, UNLOCK_FAILURE_MESSAGES, unlockFailure } from "../api/client";
import type { KeyFileChoice, ReEntry, RecoveryOffer, RekeyOutcome } from "../api/types";
import { useApp } from "../context";
import { leakCheckNotice } from "../lib/leakCheck";
import { useI18n } from "../i18n";
import { Dialog } from "./Dialog";
import { AlertIcon } from "./Icons";
import { keyFileName } from "./KeyFile";
import { KeyFilePicker, useReEntryKeyFile } from "./KeyFilePicker";
import { NewPassphraseFields, useNewPassphrase } from "./NewPassphraseFields";
import { OldCopies } from "./OldCopies";
import { PassphraseInput } from "./PassphraseInput";
import { useReEntryMethod } from "./ReEntryMethod";
import { useReadOnlyControl, writeTitle } from "./ReadOnly";
import { RecoveryCodeSteps } from "./RecoveryCode";

type Step = "known" | "form" | "code" | "done";
type Known = "secret" | "copy" | null;
type ErrorField = "current" | "next" | "keyFile" | "consent" | null;

/**
 * Re-key with guided rotation (concept unlock-and-recovery 9, 13.7): "what became known?" first; if a copy of the
 * file may be elsewhere, what a re-key protects and what not, then the re-entry, a new master passphrase and the
 * consent to remove passkeys and devices (POST /api/vault/rekey/new), the new recovery code to write down and
 * confirm, and the re-key itself (POST /api/vault/rekey) with the same fields. The form stays mounted (hidden)
 * while the code is shown, so the commit sends exactly what was checked; every field is cleared afterwards.
 * The end: a summary, a backup reminder, the old copies, and the way to the rotation list.
 */
export function RekeyDialog({
  onClose,
  onChangeMaster,
  onNewRecoveryCode,
  onOpenRotation,
}: {
  onClose: () => void;
  onChangeMaster: () => void;
  onNewRecoveryCode: () => void;
  onOpenRotation: () => void;
}) {
  const { info, notify, handleError, refreshInfo } = useApp();
  const { t, rich } = useI18n();
  const ro = useReadOnlyControl();
  const [step, setStep] = useState<Step>("known");
  const [known, setKnown] = useState<Known>(null);
  const [busy, setBusy] = useState(false);
  const [dirty, setDirty] = useState(false);
  const [error, setError] = useState<{ field: ErrorField; message: string } | null>(null);
  const [offer, setOffer] = useState<RecoveryOffer | null>(null);
  const [outcome, setOutcome] = useState<RekeyOutcome | null>(null);
  const [copies, setCopies] = useState<readonly string[]>([]);
  const [removeKeyFile, setRemoveKeyFile] = useState(false);
  const [consent, setConsent] = useState(false);
  const [backup, setBackup] = useState<{ busy: boolean; file: string | null }>({ busy: false, file: null });
  const current = useRef<HTMLInputElement>(null);
  const passphrase = useNewPassphrase();
  const keyFile = useReEntryKeyFile();
  const knownName = useId();
  const removeId = useId();
  const consentId = useId();
  const errorId = useId();
  const via = useReEntryMethod();
  const hasKeyFile = info.keyFile.required;
  const otherSlots = info.slots.passkeys + info.slots.devices;
  const readOnly = info.readOnly !== null;
  const min = info.minMasterLength;

  const fail = (field: ErrorField, message: string) => {
    setError({ field, message });
    const target = field === "current" ? current : field === "keyFile" ? keyFile.inputRef : field === "next" ? passphrase.first : null;
    if (target) window.setTimeout(() => target.current?.focus(), 0);
  };

  const clearAll = () => {
    if (current.current) current.current.value = "";
    passphrase.clear();
    setDirty(false);
  };

  /**
   * Reads the form as it is now: the re-entry (a passkey is asked for last, once everything else is there), the key
   * file of the new master slot and the new master. The caller zeroes `bytes`. Null (with an inline error) if
   * something is missing.
   */
  const readForm = async (): Promise<{ reEntry: ReEntry; next: string; bytes: Uint8Array | null; choice: KeyFileChoice } | null> => {
    const master = current.current?.value ?? "";
    if (!via.passkey && master === "") {
      fail("current", t("security.error.enterCurrentMaster"));
      return null;
    }
    const next = passphrase.first.current?.value ?? "";
    const read = await keyFile.read();
    if (!read.ok) {
      fail("keyFile", read.message);
      return null;
    }
    const bytes = read.bytes;
    // the key file of the new master slot: the vault's own, named explicitly, unless removed
    const choice: KeyFileChoice = !hasKeyFile || removeKeyFile
      ? { kind: "none" }
      : bytes !== null
        ? { kind: "file", bytes }
        : info.keyFile.preloaded
          ? { kind: "preloaded" }
          : { kind: "none" };
    if (hasKeyFile && !removeKeyFile && choice.kind === "none") {
      bytes?.fill(0);
      fail("keyFile", t("auth.keyFile.choose"));
      return null;
    }
    try {
      return { reEntry: via.passkey ? await via.ask() : { master, keyFile: bytes }, next, bytes, choice };
    } catch (err) {
      bytes?.fill(0);
      throw err;
    }
  };

  /** A refusal of the offer or the re-key: shown at the field it concerns. */
  const failed = (err: unknown) => {
    const failure = unlockFailure(err);
    if (hasReason(err, "SAME_MASTER")) fail("next", t("rekey.form.sameMaster"));
    else if (hasReason(err, "PASSPHRASE_BREACHED")) fail("next", (err as ApiError).message);
    else if (failure === "wrongMaster") {
      if (current.current) current.current.value = "";
      fail("current", t("security.error.wrongMaster"));
    } else if (failure !== null) {
      keyFile.force();
      fail("keyFile", UNLOCK_FAILURE_MESSAGES[failure]);
    } else if (isReadOnlyRefusal(err)) {
      fail(null, err.message);
      void refreshInfo();
    } else if (hasReason(err, "REKEY_REMOVES_SLOTS")) {
      fail("consent", (err as ApiError).message);
      void refreshInfo();
    } else if (err instanceof ApiError && (err.kind === "invalid" || err.status === 409 || hasReason(err, "RECOVERY_CODE_NOT_SAVED"))) {
      fail(null, err.message);
    } else {
      clearAll();
      handleError(err);
    }
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (busy) return;
    if (!via.passkey && (current.current?.value ?? "") === "") return fail("current", t("security.error.enterCurrentMaster"));
    if (otherSlots > 0 && !consent) return fail("consent", t("rekey.form.otherSlotsRequired"));
    setBusy(true);
    const checked = await passphrase.check(min);
    if (!checked.ok) {
      setBusy(false);
      return fail("next", checked.problem.message);
    }
    if (!via.passkey && checked.passphrase.normalize("NFC") === (current.current?.value ?? "").normalize("NFC")) {
      setBusy(false);
      return fail("next", t("rekey.form.sameMaster"));
    }
    setError(null);
    let form: Awaited<ReturnType<typeof readForm>> = null;
    try {
      form = await readForm();
      if (form === null) return setBusy(false);
      const next = await api.offerRekey(form.reEntry, form.choice, form.next, consent);
      setOffer(next);
      const notice = leakCheckNotice(next.leakCheck);
      if (notice !== null) notify(notice, "info");
      setStep("code");
      setBusy(false);
    } catch (err) {
      setBusy(false);
      failed(err);
    } finally {
      form?.bytes?.fill(0);
    }
  };

  /** The code is confirmed: the re-key with the same fields and the two groups. */
  const commit = async (groups: [string, string]) => {
    const form = await readForm();
    if (form === null) {
      setOffer(null);
      setStep("form");
      return;
    }
    setBusy(true);
    try {
      const done = await api.rekey(form.reEntry, form.choice, form.next, consent, groups);
      clearAll();
      setOffer(null);
      setOutcome(done);
      let files: string[] = [];
      try {
        files = await api.oldCopies();
      } catch {
        files = []; // the re-key itself succeeded
      }
      setCopies(files);
      setStep("done");
      notify(t("rekey.notify.done"), "success");
      await refreshInfo();
    } finally {
      setBusy(false);
      form.bytes?.fill(0);
    }
  };

  const codeFailed = (err: unknown) => {
    setOffer(null);
    setStep("form");
    failed(err);
  };

  const makeBackup = async () => {
    setBackup({ busy: true, file: null });
    try {
      setBackup({ busy: false, file: await api.backupVault(info.vault.name) });
    } catch (err) {
      setBackup({ busy: false, file: null });
      handleError(err);
    }
  };

  const errorLine = (field: ErrorField) =>
    error !== null && error.field === field ? (
      <p id={errorId} className="form-error" role="alert">
        {error.message}
      </p>
    ) : null;

  const title = step === "done" ? t("rekey.done.title") : t("rekey.title");

  return (
    <Dialog title={title} onClose={onClose} busy={busy} dirty={(step === "form" && dirty) || step === "code"} viewKey={step}>
      {step === "known" ? (
        <div className="form">
          <fieldset className="choice-list">
            <legend>{t("rekey.known.lead")}</legend>
            <label className="check">
              <input type="radio" name={knownName} checked={known === "secret"} onChange={() => setKnown("secret")} data-autofocus />
              <span>{t("rekey.known.secret")}</span>
            </label>
            <label className="check">
              <input type="radio" name={knownName} checked={known === "copy"} onChange={() => setKnown("copy")} />
              <span>{t("rekey.known.copy")}</span>
            </label>
          </fieldset>
          {known === "secret" ? (
            <>
              <p className="small" role="status">
                {t("rekey.known.secretAdvice")}
              </p>
              <div className="dialog-actions">
                <button type="button" className="button" onClick={onNewRecoveryCode}>
                  {t("rekey.known.newRecoveryCode")}
                </button>
                <button type="button" className="button button-primary" onClick={onChangeMaster}>
                  {t("rekey.known.changeMaster")}
                </button>
              </div>
            </>
          ) : (
            <div className="dialog-actions">
              <button type="button" className="button" onClick={onClose}>
                {t("common.cancel")}
              </button>
              <button
                type="button"
                className="button button-primary"
                disabled={known !== "copy" || readOnly}
                title={writeTitle(info)}
                {...ro.a11y}
                onClick={() => setStep("form")}
              >
                {t("rekey.known.continue")}
              </button>
            </div>
          )}
          {ro.reason}
        </div>
      ) : null}

      {step === "form" || step === "code" ? (
        <form onSubmit={(e) => void submit(e)} noValidate aria-busy={busy} hidden={step === "code"}>
          <section className="rekey-explain" aria-label={t("rekey.explain.heading")}>
            <p className="small">{t("rekey.explain.does")}</p>
            <p className="small">{t("rekey.explain.protects")}</p>
            <p className="warning small">
              <AlertIcon /> {t("rekey.explain.notProtected")}
            </p>
            <p className="small">{t("rekey.explain.rotate")}</p>
            <p className="small">{t("rekey.explain.sync")}</p>
          </section>
          {via.choice}
          {via.passkey ? null : (
            <PassphraseInput
              label={t("security.field.currentMaster")}
              inputRef={current}
              disabled={busy}
              autoFocus
              invalid={error?.field === "current"}
              onInput={() => {
                if (error?.field === "current") setError(null);
                setDirty(true);
              }}
            />
          )}
          {errorLine("current")}
          {keyFile.needed ? (
            <KeyFilePicker
              inputRef={keyFile.inputRef}
              disabled={busy}
              invalid={error?.field === "keyFile"}
              onChange={() => {
                if (error?.field === "keyFile") setError(null);
              }}
              hint={
                <>
                  {rich("auth.keyFile.hint", { fileName: <span className="mono">{keyFileName(info.vault.name)}</span> })}{" "}
                  {removeKeyFile ? t("rekey.form.keyFileRemoved") : t("rekey.form.keyFileStays")}
                </>
              }
            />
          ) : null}
          {errorLine("keyFile")}
          <NewPassphraseFields
            model={passphrase}
            min={min}
            onInput={() => {
              if (error?.field === "next") setError(null);
              setDirty(true);
            }}
            disabled={busy}
            firstLabel={t("auth.master.newLabel")}
            secondLabel={t("auth.master.repeatNewLabel")}
            errorId={error?.field === "next" ? errorId : undefined}
          />
          {errorLine("next")}
          {hasKeyFile ? (
            <div className="field">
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
          {otherSlots > 0 ? (
            <div className="field">
              <p className="warning small">
                <AlertIcon /> {t("rekey.form.otherSlots", { passkeys: String(info.slots.passkeys), devices: String(info.slots.devices) })}
              </p>
              <label className="check" htmlFor={consentId}>
                <input
                  id={consentId}
                  type="checkbox"
                  checked={consent}
                  disabled={busy}
                  aria-invalid={error?.field === "consent" || undefined}
                  onChange={(e) => {
                    setConsent(e.target.checked);
                    if (error?.field === "consent") setError(null);
                  }}
                />
                <span>{t("rekey.form.otherSlotsConsent")}</span>
              </label>
            </div>
          ) : null}
          {errorLine("consent")}
          {errorLine(null)}
          <div className="dialog-actions">
            {ro.reason}
            <button type="button" className="button" onClick={() => setStep("known")} disabled={busy}>
              {t("common.back")}
            </button>
            <button
              type="submit"
              className="button button-primary"
              disabled={busy || passphrase.suggesting || readOnly}
              title={writeTitle(info)}
              {...ro.a11y}
            >
              {busy ? <span className="spinner" aria-hidden="true" /> : null}
              {busy ? t("rekey.form.checking") : t("rekey.form.submit")}
            </button>
          </div>
        </form>
      ) : null}

      {step === "code" && offer !== null ? (
        <>
          <RecoveryCodeSteps
            key={offer.code}
            offer={offer}
            vaultName={info.vault.name}
            lead={<p className="small dialog-lead">{t("rekey.code.lead")}</p>}
            onCommit={commit}
            onCancel={() => {
              setOffer(null);
              setStep("form");
            }}
            onError={codeFailed}
            cancelLabel={t("rekey.code.back")}
            commitLabel={t("rekey.code.commit")}
            busyLabel={t("rekey.code.busy")}
          />
          {busy ? (
            <p className="muted small" role="status">
              {t("rekey.code.slow")}
            </p>
          ) : null}
        </>
      ) : null}

      {step === "done" && outcome !== null ? (
        <div className="form">
          <p className="dialog-lead">{t("rekey.done.lead", { sequence: String(outcome.recoverySequence) })}</p>
          <p className="warning small">
            <AlertIcon /> {t("rekey.done.rotation", { count: outcome.open })}
          </p>
          {outcome.removedPasskeys + outcome.removedDevices > 0 ? (
            <p className="small">
              {t("rekey.done.removedSlots", { passkeys: String(outcome.removedPasskeys), devices: String(outcome.removedDevices) })}
            </p>
          ) : null}
          <section className="security-section" aria-labelledby={`${errorId}-backup`}>
            <h3 id={`${errorId}-backup`}>{t("rekey.done.backupHeading")}</h3>
            <p className="small muted">{t("rekey.done.backupText")}</p>
            <div className="dialog-actions">
              <button type="button" className="button" onClick={() => void makeBackup()} disabled={backup.busy}>
                {backup.busy ? <span className="spinner" aria-hidden="true" /> : null}
                {backup.busy ? t("rekey.done.backingUp") : t("rekey.done.backup")}
              </button>
            </div>
            {backup.file !== null ? (
              <p className="small" role="status">
                {t("rekey.done.backedUp", { file: backup.file })}
              </p>
            ) : null}
          </section>
          <OldCopies initial={copies} afterChange />
          <div className="dialog-actions">
            <button type="button" className="button" onClick={onClose}>
              {t("common.done")}
            </button>
            <button type="button" className="button button-primary" onClick={onOpenRotation} data-autofocus>
              {t("rekey.done.openRotation")}
            </button>
          </div>
        </div>
      ) : null}
    </Dialog>
  );
}
