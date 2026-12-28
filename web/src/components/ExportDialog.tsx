import { useId, useRef, useState, type FormEvent } from "react";
import { api, ApiError, UNLOCK_FAILURE_MESSAGES, unlockFailure } from "../api/client";
import type { Entry, ReEntry } from "../api/types";
import { useApp } from "../context";
import { useI18n } from "../i18n";
import { leakCheckNotice } from "../lib/leakCheck";
import { downloadBytes } from "../lib/download";
import {
  confirmsVaultName,
  exportedMessage,
  exportFileName,
  exportMediaType,
  isExportPassphraseError,
  MIN_EXPORT_PASSPHRASE,
  selectionFileName,
  type ExportContent,
  type ExportFormat,
} from "../lib/export";
import { Dialog } from "./Dialog";
import { AlertIcon, LockIcon } from "./Icons";
import { KeyFilePicker, useReEntryKeyFile } from "./KeyFilePicker";
import { NewPassphraseFields, useNewPassphrase } from "./NewPassphraseFields";
import { PassphraseInput } from "./PassphraseInput";
import { useReEntryMethod } from "./ReEntryMethod";

type ErrorField = "master" | "keyFile" | "passphrase" | "name" | null;

/**
 * Export of every entry with its current password. Content: complete (recommended; every kind of entry
 * with its fields, tags and previous passwords as Bitwarden JSON, POST /api/export/json-age or
 * /api/export/json) or CSV (logins and notes for other managers, POST /api/export/age or /api/export/csv).
 * Encrypted (recommended): in the age format with an export passphrase that gets the same strength check as
 * a new master passphrase. Plain: the file itself, after typing the vault name. Both need the master
 * passphrase again. The file is built by the server and offered as a download from a Blob; the response
 * bytes are zeroed right after.
 *
 * With `selection`, only these entries (POST /api/export/selected): always complete and encrypted, to hand
 * them to someone. The master passphrase also confirms entries with re-prompt, as for every export.
 */
export function ExportDialog({
  onClose,
  selection,
  onExported,
  onEntryGone,
}: {
  onClose: () => void;
  selection?: readonly Entry[];
  onExported?: () => void;
  /** A selected entry is no longer in the list (deleted elsewhere): the list should be loaded again. */
  onEntryGone?: () => void;
}) {
  const { info, notify, handleError } = useApp();
  const { t, rich } = useI18n();
  const vault = info.vault.name;
  const [format, setFormat] = useState<ExportFormat>("encrypted");
  const [content, setContent] = useState<ExportContent>("json");
  const selected = selection !== undefined;
  const repromptCount = selection?.filter((e) => e.details?.reprompt === true).length ?? 0;
  const contentName = useId();
  const passphrase = useNewPassphrase();
  const master = useRef<HTMLInputElement>(null);
  const keyFile = useReEntryKeyFile();
  const via = useReEntryMethod();
  const [typedName, setTypedName] = useState("");
  const [error, setError] = useState<{ field: ErrorField; message: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [dirty, setDirty] = useState(false);
  const [sameAsMaster, setSameAsMaster] = useState(false);
  const formatName = useId();
  const nameId = useId();
  const errorId = useId();
  const submitting = useRef(false);

  const fail = (field: ErrorField, message: string) => {
    setError({ field, message });
    const target = field === "master" ? master : field === "passphrase" ? passphrase.first : field === "keyFile" ? keyFile.inputRef : null;
    window.setTimeout(() => target?.current?.focus(), 0);
  };

  const update = () => {
    if (error !== null) setError(null);
    const m = master.current?.value ?? "";
    const p = passphrase.first.current?.value ?? "";
    // a recommendation only: compared with what was typed here, never with the stored master
    setSameAsMaster(format === "encrypted" && m !== "" && p !== "" && m.normalize("NFC") === p.normalize("NFC"));
    setDirty([master, passphrase.first, passphrase.second].some((r) => (r.current?.value ?? "") !== "") || typedName !== "");
  };

  const clearAll = () => {
    if (master.current) master.current.value = "";
    passphrase.clear();
    setTypedName("");
    setSameAsMaster(false);
    setDirty(false);
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (submitting.current) return;
    const typedMaster = master.current?.value ?? "";
    let exportPassphrase = "";
    if (format === "plain" && !confirmsVaultName(typedName, vault)) {
      return fail("name", t("io.export.nameRequired", { vault }));
    }
    submitting.current = true;
    setBusy(true);
    const stop = (field: ErrorField, message: string) => {
      submitting.current = false;
      setBusy(false);
      fail(field, message);
    };
    if (format === "encrypted") {
      const checked = await passphrase.check(MIN_EXPORT_PASSPHRASE, "export");
      if (!checked.ok) return stop("passphrase", checked.problem.message);
      exportPassphrase = checked.passphrase;
    }
    if (!via.passkey && typedMaster === "") return stop("master", t("io.export.masterRequired"));
    setError(null);
    let bytes: Uint8Array<ArrayBuffer> | null = null;
    let keyBytes: Uint8Array | null = null;
    try {
      let reEntry: ReEntry;
      if (via.passkey) {
        reEntry = await via.ask();
      } else {
        const read = await keyFile.read();
        if (!read.ok) return stop("keyFile", read.message);
        keyBytes = read.bytes;
        reEntry = { master: typedMaster, keyFile: keyBytes };
      }
      const file = selection
        ? await api.exportSelected(reEntry, exportPassphrase, selection.map((e) => e.id))
        : format === "encrypted"
          ? await api.exportEncrypted(reEntry, exportPassphrase, content)
          : await api.exportPlain(reEntry, content);
      bytes = file.bytes;
      const name = selection ? selectionFileName(vault, new Date()) : exportFileName(vault, new Date(), format, content);
      downloadBytes(name, bytes, exportMediaType(format, content));
      clearAll();
      notify(selection ? t("io.exportSelected.exported", { count: file.entries, fileName: name }) : exportedMessage(file.entries, name), "success");
      for (const warning of file.warnings) notify(warning, "info");
      const leakNotice = leakCheckNotice(file.leakCheck);
      if (leakNotice !== null) notify(leakNotice, "info");
      if (file.skipped.length > 0) {
        notify(t("io.export.skipped", { names: file.skipped.join(", ") }), "error");
      }
      if (format === "plain") {
        notify(t("io.export.plainReminder", { format: content.toUpperCase() }), "info");
      }
      onExported?.();
      onClose();
    } catch (err) {
      submitting.current = false;
      setBusy(false);
      const failure = unlockFailure(err);
      if (failure === "wrongMaster") {
        if (master.current) master.current.value = "";
        fail("master", t("io.export.masterWrong"));
      } else if (failure !== null) {
        keyFile.force();
        fail("keyFile", UNLOCK_FAILURE_MESSAGES[failure]);
      } else if (err instanceof ApiError && err.kind === "invalid") {
        if (err.reason === "ENTRY_NOT_FOUND") onEntryGone?.();
        fail(format === "encrypted" && isExportPassphraseError(err) ? "passphrase" : null, err.message);
      } else {
        clearAll();
        handleError(err);
      }
    } finally {
      bytes?.fill(0);
      keyBytes?.fill(0);
    }
  };

  const choose = (next: ExportFormat) => {
    setFormat(next);
    setError(null);
    setSameAsMaster(false);
  };

  return (
    <Dialog
      title={selection ? t("io.exportSelected.title") : t("io.export.title")}
      description={selection ? t("io.exportSelected.description", { count: selection.length }) : t("io.export.description")}
      onClose={onClose}
      busy={busy}
      dirty={dirty}
    >
      <form onSubmit={(e) => void submit(e)} noValidate className="form" aria-busy={busy}>
        {selection ? (
          <>
            <ul className="selection-list" aria-label={t("io.exportSelected.listName")} tabIndex={0}>
              {selection.map((e) => (
                <li key={e.id}>
                  <span className="selection-site">{e.site}</span>
                  {e.username ? <span className="muted"> · {e.username}</span> : null}
                </li>
              ))}
            </ul>
            <p className="field-hint">{t("io.exportSelected.contains")}</p>
            {repromptCount > 0 ? (
              <p className="field-hint">
                <LockIcon className="icon-inline" /> {t("io.exportSelected.reprompt", { count: repromptCount })}
              </p>
            ) : null}
          </>
        ) : (
        <>
        <fieldset className="choice" disabled={busy}>
          <legend>{t("io.export.content")}</legend>
          <label className="choice-option">
            <input type="radio" name={contentName} checked={content === "json"} onChange={() => setContent("json")} data-autofocus />
            <span>
              <strong>{t("io.export.json")}</strong>
              <span className="choice-hint">
                {t("io.export.jsonHint")}
              </span>
            </span>
          </label>
          <label className="choice-option">
            <input type="radio" name={contentName} checked={content === "csv"} onChange={() => setContent("csv")} />
            <span>
              <strong>{t("io.export.csv")}</strong>
              <span className="choice-hint">
                {t("io.export.csvHint")}
              </span>
            </span>
          </label>
        </fieldset>
        <fieldset className="choice" disabled={busy}>
          <legend>{t("io.export.format")}</legend>
          <label className="choice-option">
            <input type="radio" name={formatName} checked={format === "encrypted"} onChange={() => choose("encrypted")}/>
            <span>
              <strong>{t("io.export.encrypted")}</strong>
              <span className="choice-hint">
                {rich("io.export.encryptedHint", {
                  command: <span className="mono">age -d file.{content}.age &gt; file.{content}</span>,
                })}
              </span>
            </span>
          </label>
          <label className="choice-option">
            <input type="radio" name={formatName} checked={format === "plain"} onChange={() => choose("plain")} />
            <span>
              <strong>{t("io.export.plain")}</strong>
              <span className="choice-hint">{t("io.export.plainHint")}</span>
            </span>
          </label>
        </fieldset>
        </>
        )}

        {format === "encrypted" ? (
          <>
            <NewPassphraseFields
              model={passphrase}
              min={MIN_EXPORT_PASSPHRASE}
              onInput={update}
              disabled={busy}
              firstLabel={t("io.exportPassphrase")}
              secondLabel={t("io.export.repeatPassphrase")}
              errorId={error?.field === "passphrase" ? errorId : undefined}
              fileNoun="export"
              note={selected ? t("io.exportSelected.passphraseNote") : t("io.export.passphraseNote")}
            />
            <div className="passphrase-fields-end" role="status" aria-live="polite">
              {sameAsMaster ? (
                <p className="warning small">
                  <AlertIcon /> {t("io.export.sameAsMaster")}
                </p>
              ) : null}
            </div>
          </>
        ) : (
          <>
            <p className="warning">
              <AlertIcon />
              <span>
                {rich("io.export.plainWarning", { strong: <strong>{t("io.export.plainWarningStrong")}</strong> })}
              </span>
            </p>
            <div className="field">
              <label htmlFor={nameId}>{t("io.export.nameLabel", { vault })}</label>
              <input
                id={nameId}
                className="input"
                value={typedName}
                disabled={busy}
                autoComplete="off"
                autoCapitalize="off"
                spellCheck={false}
                aria-invalid={error?.field === "name" || undefined}
                onChange={(e) => {
                  setTypedName(e.target.value);
                  if (error?.field === "name") setError(null);
                  setDirty(true);
                }}
              />
            </div>
          </>
        )}

        {via.choice}
        {via.passkey ? null : (
          <PassphraseInput label={t("io.export.master")} inputRef={master} disabled={busy} invalid={error?.field === "master"} onInput={update} />
        )}
        <p className="field-hint">{selected ? t("io.exportSelected.masterHint") : t("io.export.masterHint")}</p>
        {!via.passkey && keyFile.needed ? (
          <KeyFilePicker
            inputRef={keyFile.inputRef}
            disabled={busy}
            invalid={error?.field === "keyFile"}
            onChange={() => {
              if (error?.field === "keyFile") setError(null);
            }}
          />
        ) : null}

        {error ? (
          <p id={errorId} className="form-error" role="alert">
            {error.message}
          </p>
        ) : null}
        {busy && !via.passkey ? (
          <p className="muted small" role="status">
            {format === "encrypted"
              ? t("io.export.busyEncrypted")
              : t("io.export.busyPlain")}
          </p>
        ) : null}
        <div className="dialog-actions">
          <button type="button" className="button" onClick={onClose} disabled={busy}>
            {t("common.cancel")}
          </button>
          <button
            type="submit"
            className={format === "plain" ? "button button-danger" : "button button-primary"}
            disabled={busy || passphrase.suggesting}
          >
            {busy ? <span className="spinner" aria-hidden="true" /> : null}
            {busy ? t("io.export.exporting") : selection ? t("io.exportSelected.export", { count: selection.length }) : format === "encrypted" ? t("io.export.exportEncrypted") : t("io.export.exportPlain", { format: content.toUpperCase() })}
          </button>
        </div>
      </form>
    </Dialog>
  );
}
