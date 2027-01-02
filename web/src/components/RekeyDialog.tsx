import { useEffect, useId, useRef, useState, type FormEvent } from "react";
import { api, ApiError, hasReason, isReadOnlyRefusal, UNLOCK_FAILURE_MESSAGES, unlockFailure } from "../api/client";
import type { KeyFileChoice, RecoveryOffer, RekeyOutcome, RekeyRunning, StateInfo, SyncInfo } from "../api/types";
import { useApp } from "../context";
import { leakCheckNotice } from "../lib/leakCheck";
import { isOutcome } from "../lib/rekeyRecord";
import { slowOutcome } from "../lib/slowRequest";
import { formatList, useI18n } from "../i18n";
import { Dialog } from "./Dialog";
import { AlertIcon } from "./Icons";
import { keyFileName } from "./KeyFile";
import { KeyFilePicker, useReEntryKeyFile } from "./KeyFilePicker";
import { NewPassphraseFields, useNewPassphrase } from "./NewPassphraseFields";
import { OldCopies } from "./OldCopies";
import { PassphraseInput } from "./PassphraseInput";
import { useReadOnlyControl, writeTitle } from "./ReadOnly";
import { deviceName, PROBLEMS, textOf } from "./SyncDialog";
import { RecoveryCodeSteps } from "./RecoveryCode";

type Step = "known" | "form" | "code" | "done" | "unknown";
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
  const { info, notify, handleError, refreshInfo, trackRekey, lock } = useApp();
  const latestInfo = useRef(info);
  latestInfo.current = info;
  /** The state when the re-key was made. */
  const [before, setBefore] = useState<StateInfo | null>(null);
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
   * Reads the form as it is now: the re-entry, the key file of the new master slot and the new master. The caller
   * zeroes `bytes`. Null (with an inline error) if something is missing.
   */
  const readForm = async (): Promise<{ master: string; next: string; bytes: Uint8Array | null; choice: KeyFileChoice } | null> => {
    const master = current.current?.value ?? "";
    if (master === "") {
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
    return { master, next, bytes, choice };
  };

  /** A refusal of the offer or the re-key: shown at the field it concerns. */
  const failed = (err: unknown) => {
    const failure = unlockFailure(err);
    if (hasReason(err, "SAME_MASTER")) fail("next", t("rekey.form.sameMaster"));
    else if (hasReason(err, "PASSPHRASE_BREACHED") || hasReason(err, "REKEY_FORMER_MASTER")) fail("next", (err as ApiError).message);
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
    if ((current.current?.value ?? "") === "") return fail("current", t("security.error.enterCurrentMaster"));
    if (otherSlots > 0 && !consent) return fail("consent", t("rekey.form.otherSlotsRequired"));
    setBusy(true);
    const checked = await passphrase.check(min);
    if (!checked.ok) {
      setBusy(false);
      return fail("next", checked.problem.message);
    }
    if (checked.passphrase.normalize("NFC") === (current.current?.value ?? "").normalize("NFC")) {
      setBusy(false);
      return fail("next", t("rekey.form.sameMaster"));
    }
    setError(null);
    let form: Awaited<ReturnType<typeof readForm>> = null;
    try {
      form = await readForm();
      if (form === null) return setBusy(false);
      const next = await api.offerRekey({ master: form.master, keyFile: form.bytes }, form.choice, form.next, consent);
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

  const gone = useRef(false);
  useEffect(() => {
    gone.current = false;
    return () => {
      gone.current = true;
    };
  }, []);

  /**
   * What the re-key did; an error if it did nothing. Null if the dialog is gone, or if nobody knows: then the vault may be re-keyed, and the sheet with the
   * new code the only valid one, so the user is told how to find out.
   */
  const outcomeOf = async (send: () => Promise<RekeyOutcome | RekeyRunning>): Promise<RekeyOutcome | null> => {
    let asked = false;
    const vault = info.vault.name;
    const unknown = () => trackRekey(vault, { kind: "changed", changed: "unknown" }); // the lock screen says it as well
    trackRekey(vault, { kind: "sent", decision: "rekey" });
    try {
      const first = await send();
      asked = true;
      const last = await slowOutcome(first, () => api.rekeyOutcome((first as RekeyRunning).job), () => gone.current, handleError);
      if (last !== null && last.result !== "RUNNING") {
        trackRekey(vault, { kind: "over" });
        return last;
      }
      unknown(); // the vault was locked from elsewhere, and this dialog is gone
      return null;
    } catch (err) {
      // these two may come after the commit: the second from a request that the browser repeated by itself
      if (isOutcome(err, asked) && !hasReason(err, "VAULT_STORAGE") && !hasReason(err, "RECOVERY_CODE_EXPIRED")) {
        trackRekey(vault, { kind: "over" });
        throw err;
      }
      unknown();
      if (gone.current) return null;
      clearAll();
      setOffer(null);
      setStep("unknown");
      handleError(err); // finds out whether the app is gone
      return null;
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
      const done = await outcomeOf(() => api.rekey({ master: form.master, keyFile: form.bytes }, form.choice, form.next, consent, groups));
      if (done === null) return;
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
      setBefore(latestInfo.current);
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

  const title = step === "done" ? t("rekey.done.title") : step === "unknown" ? t("rekey.unknown.title") : t("rekey.title");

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
          {info.sync != null ? <BeforeWithSync sync={info.sync} /> : null}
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

      {step === "unknown" ? (
        <div className="form">
          <p className="warning small" role="alert">
            <AlertIcon /> <span>{t("rekey.unknown.lead")}</span>
          </p>
          <p className="small">{t("rekey.unknown.how")}</p>
          <div className="dialog-actions">
            <button type="button" className="button button-primary" onClick={() => void lock("manual")} data-autofocus>
              {t("rekey.unknown.lock")}
            </button>
          </div>
        </div>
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
          {info.sync != null ? <AfterWithSync sync={info.sync} known={info !== before} /> : null}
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

/** A re-key shuts the other computers out until their users take it over: what that means, and what may get lost (folder-sync 7.2). */
function BeforeWithSync({ sync }: { sync: SyncInfo }) {
  const { handleError } = useApp();
  const { t } = useI18n();
  const id = useId();
  /** The other computers whose latest state this vault may lack. */
  const [missing, setMissing] = useState<readonly string[]>([]);
  useEffect(() => {
    let current = true;
    api.syncDetails().then(
      ({ devices }) => {
        if (current) setMissing(devices.filter((d) => !d.self && d.file !== "TAKEN_IN").map((d) => deviceName(d.label, d.id)));
      },
      (err: unknown) => {
        if (current) handleError(err);
      },
    );
    return () => {
      current = false;
    };
  }, [handleError]);
  const removed = sync.problem === "REMOVED" || sync.problem === "LEAVING";
  return (
    <section className="security-section sync-view" aria-labelledby={id}>
      <h3 id={id}>{t("rekey.sync.heading")}</h3>
      {removed || sync.problem === "OTHER_KEY" ? (
        <p className="warning small">
          <AlertIcon /> <span>{t(removed ? "rekey.sync.removed" : "rekey.sync.otherKey")}</span>
        </p>
      ) : null}
      {removed ? null : <p className="small">{t("rekey.sync.before")}</p>}
      {removed ? null : <p className="small">{t("rekey.sync.first")}</p>}
      {missing.length > 0 && !removed ? (
        <p className="warning small">
          <AlertIcon /> <span><bdi>{t("rekey.sync.missing", { names: formatList(missing) })}</bdi></span>
        </p>
      ) : null}
      <p className="small">{t("rekey.sync.neverUsed")}</p>
    </section>
  );
}

/** How often, and how many times, the end of a re-key asks whether the sync folder has it. Not for ever: an open page is no reason to. */
export const PUBLISHED_POLL_MS = 3000;
const PUBLISHED_POLLS = 100;

/** Until the re-keyed vault is in the sync folder, no other computer hears of it: the user has to know whether it is. */
function AfterWithSync({ sync, known }: {
  sync: SyncInfo;
  /** False while `sync` is from before the re-key, which says nothing of it. */
  known: boolean;
}) {
  const { refreshInfo } = useApp();
  const { t } = useI18n();
  const id = useId();
  const removed = sync.problem === "REMOVED" || sync.problem === "LEAVING";
  const inFolder = known && !removed && !sync.waiting && sync.state !== "SYNCING";
  useEffect(() => {
    if (inFolder || removed) return;
    let left = PUBLISHED_POLLS;
    const timer = window.setInterval(() => {
      if (left-- > 0) void refreshInfo();
      else window.clearInterval(timer);
    }, PUBLISHED_POLL_MS);
    return () => window.clearInterval(timer);
  }, [inFolder, removed, refreshInfo]);
  const problem = !known || sync.problem === null || sync.problem === "OTHER_KEY" || removed ? null : t(textOf(PROBLEMS, sync.problem, "UNEXPECTED") as (typeof PROBLEMS)["NO_FOLDER"]);
  return (
    <section className="security-section sync-view" aria-labelledby={id}>
      <h3 id={id}>{t("rekey.sync.heading")}</h3>
      <div role="status">
        {inFolder ? <p className="small">{t("rekey.sync.inFolder")}</p> : (
          <p className="warning small">
            <AlertIcon /> <span>{t(removed ? "rekey.sync.removedAfter" : "rekey.sync.notYet")}{problem === null ? null : <> {problem}</>}</span>
          </p>
        )}
      </div>
      {removed ? null : <p className="small">{t("rekey.sync.after")} {t("rekey.sync.lost")}</p>}
      <p className="small muted">{t("rekey.sync.copies")}</p>
    </section>
  );
}
