import { useEffect, useId, useReducer, useRef, type ChangeEvent, type FormEvent } from "react";
import { api, ApiError, hasReason, isReadOnlyRefusal } from "../api/client";
import type { DuplicateMode } from "../api/types";
import { useApp } from "../context";
import {
  csvFileProblem,
  csvReducer,
  duplicateLabel,
  importButtonLabel,
  importCount,
  importResultMessage,
  INITIAL_CSV_STATE,
  isAgeFile,
  isPasswordProtectedJson,
  JSON_IMPORT_NOTE,
  notImportedLine,
  previewSummary,
  SUPPORTED_EXPORTS,
} from "../lib/csvImport";
import { kindLabel } from "../lib/entryModel";
import { Dialog } from "./Dialog";
import { AlertIcon } from "./Icons";
import { PassphraseInput } from "./PassphraseInput";
import { useReadOnlyControl, writeTitle } from "./ReadOnly";

/** Rows shown in the preview list; the rest is summarised. */
const MAX_LISTED = 500;

/**
 * Import of a file: Hatchlock's complete export or a Bitwarden JSON export (every kind of entry), or a CSV
 * export of another manager. Pick a file, preview (no passwords leave the server), import.
 * The file bytes live in one buffer that is zeroed after the import, on
 * "Choose another file", on errors that end the flow, and when the dialog closes.
 * An encrypted export (an age file, or a password-protected Bitwarden export) asks for its passphrase
 * first; the server decrypts
 * it for the preview and again for the import, so the passphrase is kept (as a string,
 * which JavaScript cannot wipe) until then and dropped with the buffer.
 */
export function CsvImportDialog({ onClose, onImported }: { onClose: () => void; onImported: () => void }) {
  const { info, notify, handleError, refreshInfo } = useApp();
  const ro = useReadOnlyControl();
  const [state, dispatch] = useReducer(csvReducer, INITIAL_CSV_STATE);
  const fileRef = useRef<HTMLInputElement>(null);
  const buffer = useRef<Uint8Array<ArrayBuffer> | null>(null);
  /** The export passphrase of an encrypted file, once it opened the file; null for a CSV file. */
  const passphrase = useRef<string | null>(null);
  const passphraseInput = useRef<HTMLInputElement>(null);
  const alive = useRef(true);
  const fileId = useId();
  const hintId = useId();
  const dupName = useId();
  const notImportedId = useId();
  const importRef = useRef<HTMLButtonElement>(null);

  // Move focus to the import button once the preview is shown (the file input is gone then).
  useEffect(() => {
    if (state.step === "preview") importRef.current?.focus();
  }, [state.step]);

  const wipe = () => {
    buffer.current?.fill(0);
    buffer.current = null;
    passphrase.current = null;
    if (passphraseInput.current) passphraseInput.current.value = "";
    if (fileRef.current) fileRef.current.value = "";
  };

  useEffect(() => {
    alive.current = true;
    return () => {
      alive.current = false;
      buffer.current?.fill(0);
      buffer.current = null;
      passphrase.current = null;
    };
  }, []);

  /** Errors that end the flow: inline for 400/413, global otherwise (423 locks, …). */
  const fail = (err: unknown) => {
    wipe();
    if (err instanceof ApiError && err.kind === "invalid") dispatch({ type: "failed", message: err.message });
    else {
      dispatch({ type: "reset" });
      handleError(err);
    }
  };

  const onFile = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    buffer.current?.fill(0);
    buffer.current = null;
    passphrase.current = null;
    const problem = csvFileProblem(file);
    if (problem !== null) {
      wipe();
      dispatch({ type: "failed", message: problem });
      return;
    }
    dispatch({ type: "fileChosen", fileName: file.name });
    try {
      const bytes = new Uint8Array(await file.arrayBuffer());
      if (!alive.current) {
        bytes.fill(0);
        return;
      }
      buffer.current = bytes;
      if (isAgeFile(bytes) || isPasswordProtectedJson(bytes)) {
        dispatch({ type: "encrypted", kind: isAgeFile(bytes) ? "age" : "bitwarden" });
        return;
      }
      const preview = await api.previewCsv(bytes, "skip");
      if (alive.current) dispatch({ type: "previewLoaded", preview });
    } catch (err) {
      if (alive.current) fail(err);
    }
  };

  /** Decrypts the encrypted export on the server for the preview; a wrong passphrase stays on this step. */
  const openEncrypted = async (e: FormEvent) => {
    e.preventDefault();
    const typed = passphraseInput.current?.value ?? "";
    if (state.step !== "passphrase" || state.checking || buffer.current === null) return;
    if (typed === "") {
      dispatch({ type: "passphraseFailed", message: "Enter the passphrase of the export." });
      return;
    }
    dispatch({ type: "passphraseChecking" });
    try {
      const preview = await api.previewAge(buffer.current, typed, "skip");
      if (!alive.current) return;
      passphrase.current = typed;
      if (passphraseInput.current) passphraseInput.current.value = "";
      dispatch({ type: "previewLoaded", preview });
    } catch (err) {
      if (!alive.current) return;
      if (hasReason(err, "WRONG_EXPORT_PASSPHRASE")) {
        if (passphraseInput.current) passphraseInput.current.value = "";
        dispatch({ type: "passphraseFailed", message: "Wrong passphrase for this file." });
        window.setTimeout(() => passphraseInput.current?.focus(), 0);
      } else fail(err);
    }
  };

  const runImport = async () => {
    if (state.step !== "preview" || buffer.current === null) return;
    const duplicates = state.duplicates;
    dispatch({ type: "importStarted" });
    try {
      const encrypted = passphrase.current !== null;
      const result = encrypted
        ? await api.importAge(buffer.current, passphrase.current ?? "", duplicates)
        : await api.importCsv(buffer.current, duplicates);
      wipe();
      notify(importResultMessage(result), "success");
      if (!encrypted) notify("Now delete the exported file – it contains your passwords in plain text.", "info");
      onImported();
    } catch (err) {
      // The file stays chosen (preview kept); the state shows the vault as read-only.
      if (isReadOnlyRefusal(err)) void refreshInfo();
      if (err instanceof ApiError && err.kind === "invalid") dispatch({ type: "failed", message: err.message });
      else fail(err);
    }
  };

  const startOver = () => {
    wipe();
    dispatch({ type: "reset" });
  };

  const busy = state.step === "reading" || state.step === "importing" || (state.step === "passphrase" && state.checking);

  return (
    <Dialog title="Import from a file" onClose={onClose} busy={busy} dirty={state.step === "preview"}>
      {state.step === "passphrase" ? (
        <form className="form" onSubmit={(e) => void openEncrypted(e)} noValidate aria-busy={busy}>
          <p className="small dialog-lead">
            <span className="mono small csv-file">{state.fileName}</span>{" "}
            {state.kind === "age"
              ? "is an encrypted export (age format). Enter the passphrase it was exported with."
              : "is a password-protected Bitwarden export. Enter the password you chose when exporting it from Bitwarden."}
          </p>
          <PassphraseInput
            label={state.kind === "age" ? "Export passphrase" : "Export password"}
            inputRef={passphraseInput}
            disabled={busy}
            autoFocus
            invalid={state.error !== null}
          />
          {state.error ? (
            <p className="form-error" role="alert">
              {state.error}
            </p>
          ) : null}
          {state.checking ? (
            <p className="loading-line small" role="status">
              <span className="spinner" aria-hidden="true" /> Decrypting ({state.kind === "age" ? "scrypt" : "Bitwarden's key derivation"}) – this takes a few seconds…
            </p>
          ) : null}
          <div className="dialog-actions">
            {ro.reason}
            <button type="button" className="button" onClick={startOver} disabled={busy}>
              Choose another file
            </button>
            <button type="submit" className="button button-primary" disabled={busy}>
              {state.checking ? <span className="spinner" aria-hidden="true" /> : null}
              {state.checking ? "Decrypting…" : "Decrypt and preview"}
            </button>
          </div>
        </form>
      ) : state.step === "choose" || state.step === "reading" ? (
        <div className="form">
          <p className="small dialog-lead">
            Choose an export of Hatchlock or Bitwarden (<span className="mono">.json</span>, also password-protected), an
            encrypted export of Hatchlock (<span className="mono">.age</span>), or a CSV export of another password manager
            or browser.
          </p>
          <p className="small muted">{JSON_IMPORT_NOTE}</p>
          <ul className="csv-guide small">
            {SUPPORTED_EXPORTS.map((s) => (
              <li key={s.name}>
                <strong>{s.name}</strong> <span className="muted">– {s.how}</span>
              </li>
            ))}
          </ul>
          <p className="warning small">
            <AlertIcon /> An unencrypted export contains your passwords in plain text. Delete it (and empty the trash) after
            the import.
          </p>
          <div className="field">
            <label htmlFor={fileId}>File to import</label>
            <input
              ref={fileRef}
              id={fileId}
              className="input file-input"
              type="file"
              accept=".json,.csv,.age,application/json,text/csv"
              disabled={busy}
              aria-describedby={hintId}
              aria-invalid={(state.step === "choose" && state.error !== null) || undefined}
              onChange={(e) => void onFile(e)}
              data-autofocus
            />
            <p id={hintId} className="field-hint">
              At most 5 MiB. Nothing is saved before you confirm the preview.
            </p>
          </div>
          {state.step === "choose" && state.error ? (
            <p className="form-error" role="alert">
              {state.error}
            </p>
          ) : null}
          {state.step === "reading" ? (
            <p className="loading-line small" role="status">
              <span className="spinner" aria-hidden="true" /> Reading {state.fileName}…
            </p>
          ) : null}
          <div className="dialog-actions">
            <button type="button" className="button" onClick={onClose} disabled={busy}>
              Cancel
            </button>
          </div>
        </div>
      ) : (
        <div className="form" aria-busy={busy}>
          <div className="csv-summary">
            <p>
              <span className="badge badge-neutral">{state.preview.format}</span>{" "}
              <span className="mono small csv-file">{state.fileName}</span>
            </p>
            <p className="small" role="status">
              {previewSummary(state.preview)}
            </p>
          </div>
          {state.preview.notImported.length > 0 ? (
            <section className="csv-not-imported warning small" aria-labelledby={notImportedId}>
              <AlertIcon />
              <div>
                <h3 id={notImportedId} className="csv-not-imported-title">
                  Not taken over
                </h3>
                <ul>
                  {state.preview.notImported.map((n) => (
                    <li key={n.what}>{notImportedLine(n)}</li>
                  ))}
                </ul>
              </div>
            </section>
          ) : null}
          {state.preview.warnings.length > 0 ? (
            <details className="csv-warnings warning small">
              <summary>
                <AlertIcon /> {state.preview.warnings.length} {state.preview.warnings.length === 1 ? "warning" : "warnings"}
              </summary>
              <ul>
                {state.preview.warnings.map((w, i) => (
                  <li key={i}>{w}</li>
                ))}
              </ul>
            </details>
          ) : null}
          {state.preview.items.length > 0 ? (
            <ul className="csv-items" aria-label="Entries in the file" tabIndex={0}>
              {state.preview.items.slice(0, MAX_LISTED).map((item, i) => {
                const marker = duplicateLabel(item.duplicate, state.duplicates);
                return (
                  <li key={i} className={item.duplicate && state.duplicates === "skip" ? "is-skipped" : undefined}>
                    <span className="csv-item-site">{item.site}</span>
                    {item.kind && item.kind !== "login" ? <span className="badge badge-neutral csv-item-kind">{kindLabel(item.kind)}</span> : null}
                    {item.username ? <span className="csv-item-user muted">{item.username}</span> : null}
                    {marker ? <span className="csv-item-dup">{marker}</span> : null}
                  </li>
                );
              })}
              {state.preview.items.length > MAX_LISTED ? (
                <li className="muted">and {state.preview.items.length - MAX_LISTED} more</li>
              ) : null}
            </ul>
          ) : null}
          {state.preview.duplicates > 0 ? (
            <fieldset className="choice choice-compact" disabled={busy}>
              <legend>
                {state.preview.duplicates} {state.preview.duplicates === 1 ? "entry is" : "entries are"} already in the vault
                (same account: same site and username, or same username at the same web address)
              </legend>
              {(["skip", "add"] as const satisfies readonly DuplicateMode[]).map((mode) => (
                <label key={mode} className="choice-option">
                  <input
                    type="radio"
                    name={dupName}
                    checked={state.duplicates === mode}
                    onChange={() => dispatch({ type: "setDuplicates", duplicates: mode })}
                  />
                  <span>{mode === "skip" ? "Skip duplicates" : "Import duplicates too"}</span>
                </label>
              ))}
            </fieldset>
          ) : null}
          <p className="small muted">
            Imported passwords are saved encrypted in the vault and marked “saved”. Entries exported from this vault with
            a generated password come back as generated entries. Attachments are never part of an export file.
          </p>
          {state.step === "preview" && state.error ? (
            <p className="form-error" role="alert">
              {state.error}
            </p>
          ) : null}
          <div className="dialog-actions">
            <button type="button" className="button" onClick={startOver} disabled={busy}>
              Choose another file
            </button>
            <button
              type="button"
              className="button button-primary"
              onClick={() => void runImport()}
              disabled={busy || importCount(state.preview, state.duplicates) === 0 || info.readOnly !== null}
              title={writeTitle(info)}
              {...ro.a11y}
              ref={importRef}
            >
              {state.step === "importing" ? <span className="spinner" aria-hidden="true" /> : null}
              {state.step === "importing" ? "Importing…" : importButtonLabel(state.preview, state.duplicates)}
            </button>
          </div>
        </div>
      )}
    </Dialog>
  );
}
