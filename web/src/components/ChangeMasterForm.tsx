import { useId, useRef, useState, type FormEvent } from "react";
import { api, ApiError, hasReason, isReadOnlyRefusal, UNLOCK_FAILURE_MESSAGES, unlockFailure } from "../api/client";
import type { KeyFileChoice, ReEntry } from "../api/types";
import { useApp } from "../context";
import { leakCheckNotice } from "../lib/leakCheck";
import { useI18n } from "../i18n";
import { PasskeyError } from "../lib/passkey";
import { AlertIcon } from "./Icons";
import { keyFileName } from "./KeyFile";
import { KeyFilePicker, useReEntryKeyFile } from "./KeyFilePicker";
import { NewPassphraseFields, useNewPassphrase } from "./NewPassphraseFields";
import { PassphraseInput } from "./PassphraseInput";
import { useReEntryMethod } from "./ReEntryMethod";
import { useReadOnlyControl, writeTitle } from "./ReadOnly";

type ErrorField = "current" | "next" | "keyFile" | null;


/**
 * PUT /api/vault/master: current master (and key file) or a passkey, new master twice; also sets the
 * first master of a vault without one. Passwords do not
 * change. A vault's key file is kept (sent as the key file of the new master slot) unless the
 * user ticks "Remove the key file from this vault": it is never dropped because a field was empty.
 */
export function ChangeMasterForm({
  onBack,
  onDone,
  onBusyChange,
  onDirtyChange,
}: {
  onBack: () => void;
  onDone: () => void;
  onBusyChange: (busy: boolean) => void;
  /** Whether any passphrase field holds text (the dialog asks before discarding). */
  onDirtyChange?: (dirty: boolean) => void;
}) {
  const { info, notify, handleError, refreshInfo } = useApp();
  const { t, rich } = useI18n();
  /** Shown before sending and for the server's reason SAME_MASTER (docs/API.md). */
  const sameMasterMessage = t("auth.change.sameMaster");
  const ro = useReadOnlyControl();
  const current = useRef<HTMLInputElement>(null);
  const passphrase = useNewPassphrase();
  const { first, second } = passphrase;
  const keyFile = useReEntryKeyFile();
  const via = useReEntryMethod();
  const hasMaster = info.slots.master;
  const [error, setError] = useState<{ field: ErrorField; message: string } | null>(null);
  const [busy, setBusyState] = useState(false);
  const [sending, setSending] = useState(false); // the request runs (not just the strength check)
  const [removeKeyFile, setRemoveKeyFile] = useState(false);
  const removeId = useId();
  const errorId = useId();
  const hasKeyFile = info.keyFile.required;
  const min = info.minMasterLength;

  const submitting = useRef(false);
  const setBusy = (value: boolean) => {
    setBusyState(value);
    onBusyChange(value);
  };

  const fail = (field: ErrorField, message: string) => {
    setError({ field, message });
    const target = field === "current" ? current : field === "keyFile" ? keyFile.inputRef : field === null && via.passkey ? null : first;
    if (target !== null) window.setTimeout(() => target.current?.focus(), 0);
  };

  const reportDirty = () => onDirtyChange?.([current, first, second].some((r) => (r.current?.value ?? "") !== ""));

  // Shown while typing: the new passphrase equals the current one as typed in this form (the same
  // NFC rule as the server's SAME_MASTER). It compares the two fields with each other, never with
  // the stored master, so it reveals nothing; the server checks again on submit. Removing the key
  // file with the same passphrase is a change, so it is not pointed out then.
  const [sameAsCurrent, setSameAsCurrent] = useState(false);
  const compareWithCurrent = () => {
    const cur = current.current?.value ?? "";
    const next = first.current?.value ?? "";
    setSameAsCurrent(cur !== "" && next !== "" && next.normalize("NFC") === cur.normalize("NFC"));
  };
  const same = !via.passkey && sameAsCurrent && !removeKeyFile;

  const update = () => {
    if (error?.field === "next") setError(null);
    compareWithCurrent();
    reportDirty();
  };

  const clearAll = () => {
    if (current.current) current.current.value = "";
    setSameAsCurrent(false);
    passphrase.clear();
    onDirtyChange?.(false);
  };

  const clearCurrent = () => {
    if (current.current) current.current.value = "";
    setSameAsCurrent(false);
    reportDirty();
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (submitting.current) return; // no second submit while the first is checked or sent
    const cur = current.current?.value ?? "";
    if (!via.passkey && cur === "") return fail("current", t("auth.change.enterCurrent"));
    submitting.current = true;
    setBusy(true); // before awaiting the check: the fields cannot change meanwhile
    const stop = (field: ErrorField, message: string) => {
      submitting.current = false;
      setBusy(false);
      fail(field, message);
    };
    const checked = await passphrase.check(min);
    if (!checked.ok) return stop("next", checked.problem.message);
    const next = checked.passphrase; // exactly the value that was checked is sent
    // Same rule as the server (SAME_MASTER): equal after the NFC normalisation the key derivation
    // applies, and the key file stays.
    if (!via.passkey && next.normalize("NFC") === cur.normalize("NFC") && !(hasKeyFile && removeKeyFile)) return stop("next", sameMasterMessage);

    setError(null);
    let bytes: Uint8Array | null = null;
    try {
      const read = via.passkey && removeKeyFile ? ({ ok: true, bytes: null } as const) : await keyFile.read();
      if (!read.ok) return stop("keyFile", read.message);
      bytes = read.bytes;
      // The key file of the new master slot: the vault's own, named explicitly, unless removed.
      const choice: KeyFileChoice = !hasKeyFile || removeKeyFile
        ? { kind: "none" }
        : bytes !== null
          ? { kind: "file", bytes }
          : info.keyFile.preloaded
            ? { kind: "preloaded" }
            : { kind: "none" };
      if (hasKeyFile && !removeKeyFile && choice.kind === "none") return stop("keyFile", t("auth.keyFile.choose"));
      // The inputs keep their values while the request runs (they are disabled), so that a
      // failure clears only the field that was wrong.
      setSending(true);
      const reEntry: ReEntry = via.passkey ? await via.ask() : { master: cur, keyFile: bytes };
      const leakCheck = await api.setMaster(reEntry, choice, next);
      if (!hasMaster) await refreshInfo();
      submitting.current = false;
      clearAll();
      if (hasKeyFile && removeKeyFile) {
        await refreshInfo();
        notify(t("auth.change.doneKeyFileRemoved"), "success");
      } else {
        notify(t(hasMaster ? "auth.change.done" : "passkey.master.wasSet"), "success");
      }
      const notice = leakCheckNotice(leakCheck);
      if (notice !== null) notify(notice, "info");
      onDone();
    } catch (err) {
      submitting.current = false;
      setSending(false);
      setBusy(false);
      const failure = unlockFailure(err);
      if (hasReason(err, "SAME_MASTER")) fail("next", sameMasterMessage);
      else if (failure === "wrongMaster") {
        clearCurrent();
        fail("current", t("auth.change.currentWrong"));
      } else if (failure !== null) {
        keyFile.force();
        fail("keyFile", UNLOCK_FAILURE_MESSAGES[failure]);
      } else if (isReadOnlyRefusal(err)) {
        // The fields keep their values; the dialog shows the vault as read-only.
        fail(null, err.message);
        void refreshInfo();
      } else if (err instanceof PasskeyError || hasReason(err, "WRONG_PASSKEY")) fail(null, (err as ApiError).message);
      else if (err instanceof ApiError && err.kind === "invalid") fail("next", err.message);
      else {
        clearAll();
        handleError(err);
      }
    } finally {
      bytes?.fill(0);
    }
  };

  return (
    <form onSubmit={(e) => void submit(e)} noValidate aria-busy={busy}>
      <p className="small muted dialog-lead">
        {t(!hasMaster ? "passkey.master.setLead" : via.passkey ? "passkey.master.changeLead" : "auth.change.lead")}
      </p>
      {via.choice}
      {via.passkey ? null : (
        <PassphraseInput
          label={t("auth.master.currentLabel")}
          inputRef={current}
          disabled={busy}
          autoFocus
          invalid={error?.field === "current"}
          onInput={() => {
            if (error?.field === "current") setError(null);
            compareWithCurrent();
            reportDirty();
          }}
        />
      )}
      {keyFile.needed && !(via.passkey && removeKeyFile) ? (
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
              {removeKeyFile ? t("auth.change.keyFileRemoved") : t("auth.change.keyFileStays")}
            </>
          }
        />
      ) : null}
      <NewPassphraseFields
        model={passphrase}
        min={min}
        onInput={update}
        disabled={busy}
        firstLabel={t("auth.master.newLabel")}
        secondLabel={t("auth.master.repeatNewLabel")}
        errorId={error ? errorId : undefined}
        leakCheck={hasKeyFile && removeKeyFile ? "ifChanged" : "always"}
      />
      <div role="status" aria-live="polite">
        {same && error?.message !== sameMasterMessage ? (
          <p className="warning">{t("auth.change.sameAsCurrent")}</p>
        ) : null}
      </div>
      {hasKeyFile ? (
        <div className="field">
          <label className="check" htmlFor={removeId}>
            <input
              id={removeId}
              type="checkbox"
              checked={removeKeyFile}
              disabled={busy}
              onChange={(e) => setRemoveKeyFile(e.target.checked)}
            />
            <span>{t("auth.master.removeKeyFile")}</span>
          </label>
          {removeKeyFile ? (
            <p className="warning small">
              <AlertIcon /> {t("auth.master.removeKeyFileWarning")}
            </p>
          ) : (
            <p className="field-hint">{t("auth.change.keepsKeyFile")}</p>
          )}
        </div>
      ) : null}
      {error ? (
        <p id={errorId} className="form-error" role="alert">
          {error.message}
        </p>
      ) : null}
      {sending ? (
        <p className="muted small" role="status">
          {t("auth.change.reencrypting")}
        </p>
      ) : null}
      <div className="dialog-actions">
        {ro.reason}
        <button type="button" className="button" onClick={onBack} disabled={busy}>
          {t("common.back")}
        </button>
        <button
          type="submit"
          className="button button-primary"
          disabled={busy || passphrase.suggesting || same || info.readOnly !== null}
          title={writeTitle(info)}
          {...ro.a11y}
        >
          {sending ? <span className="spinner" aria-hidden="true" /> : null}
          {sending ? t("auth.change.changing") : t(hasMaster ? "auth.change.submit" : "passkey.master.set")}
        </button>
      </div>
    </form>
  );
}
