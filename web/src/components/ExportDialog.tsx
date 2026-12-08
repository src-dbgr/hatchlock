import { useId, useRef, useState, type FormEvent } from "react";
import { api, ApiError, UNLOCK_FAILURE_MESSAGES, unlockFailure } from "../api/client";
import { useApp } from "../context";
import { downloadBytes } from "../lib/download";
import {
  confirmsVaultName,
  exportedMessage,
  exportFileName,
  exportMediaType,
  isExportPassphraseError,
  MIN_EXPORT_PASSPHRASE,
  type ExportContent,
  type ExportFormat,
} from "../lib/export";
import { Dialog } from "./Dialog";
import { AlertIcon } from "./Icons";
import { KeyFilePicker, useReEntryKeyFile } from "./KeyFilePicker";
import { NewPassphraseFields, useNewPassphrase } from "./NewPassphraseFields";
import { PassphraseInput } from "./PassphraseInput";

type ErrorField = "master" | "keyFile" | "passphrase" | "name" | null;

/**
 * Export of every entry with its current password. Content: complete (recommended; every kind of entry
 * with its fields, tags and previous passwords as Bitwarden JSON, POST /api/export/json-age or
 * /api/export/json) or CSV (logins and notes for other managers, POST /api/export/age or /api/export/csv).
 * Encrypted (recommended): in the age format with an export passphrase that gets the same strength check as
 * a new master passphrase. Plain: the file itself, after typing the vault name. Both need the master
 * passphrase again. The file is built by the server and offered as a download from a Blob; the response
 * bytes are zeroed right after.
 */
export function ExportDialog({ onClose }: { onClose: () => void }) {
  const { info, notify, handleError } = useApp();
  const vault = info.vault.name;
  const [format, setFormat] = useState<ExportFormat>("encrypted");
  const [content, setContent] = useState<ExportContent>("json");
  const contentName = useId();
  const passphrase = useNewPassphrase();
  const master = useRef<HTMLInputElement>(null);
  const keyFile = useReEntryKeyFile();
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
      return fail("name", `Type the vault name (${vault}) to confirm the export in plain text.`);
    }
    submitting.current = true;
    setBusy(true);
    const stop = (field: ErrorField, message: string) => {
      submitting.current = false;
      setBusy(false);
      fail(field, message);
    };
    if (format === "encrypted") {
      const checked = await passphrase.check(MIN_EXPORT_PASSPHRASE, "export passphrase");
      if (!checked.ok) return stop("passphrase", checked.problem.message);
      exportPassphrase = checked.passphrase;
    }
    if (typedMaster === "") return stop("master", "Enter your master passphrase.");
    setError(null);
    let bytes: Uint8Array<ArrayBuffer> | null = null;
    let keyBytes: Uint8Array | null = null;
    try {
      const read = await keyFile.read();
      if (!read.ok) return stop("keyFile", read.message);
      keyBytes = read.bytes;
      const reEntry = { master: typedMaster, keyFile: keyBytes };
      const file =
        format === "encrypted" ? await api.exportEncrypted(reEntry, exportPassphrase, content) : await api.exportPlain(reEntry, content);
      bytes = file.bytes;
      const name = exportFileName(vault, new Date(), format, content);
      downloadBytes(name, bytes, exportMediaType(format, content));
      clearAll();
      notify(exportedMessage(file.entries, name), "success");
      for (const warning of file.warnings) notify(warning, "info");
      if (file.skipped.length > 0) {
        notify(`Left out of the export because they are damaged and could not be opened: ${file.skipped.join(", ")}.`, "error");
      }
      if (format === "plain") {
        notify(`The ${content.toUpperCase()} file contains all your passwords in plain text. Import it where you need it, then delete it.`, "info");
      }
      onClose();
    } catch (err) {
      submitting.current = false;
      setBusy(false);
      const failure = unlockFailure(err);
      if (failure === "wrongMaster") {
        if (master.current) master.current.value = "";
        fail("master", "The master passphrase is wrong.");
      } else if (failure !== null) {
        keyFile.force();
        fail("keyFile", UNLOCK_FAILURE_MESSAGES[failure]);
      } else if (err instanceof ApiError && err.kind === "invalid") {
        fail(format === "encrypted" && isExportPassphraseError(err.message) ? "passphrase" : null, err.message);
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
      title="Export entries"
      description="Every entry with its current password. Attachments are not exported: they are kept in vault backups only."
      onClose={onClose}
      busy={busy}
      dirty={dirty}
    >
      <form onSubmit={(e) => void submit(e)} noValidate className="form" aria-busy={busy}>
        <fieldset className="choice" disabled={busy}>
          <legend>Content</legend>
          <label className="choice-option">
            <input type="radio" name={contentName} checked={content === "json"} onChange={() => setContent("json")} data-autofocus />
            <span>
              <strong>Complete (JSON, recommended)</strong>
              <span className="choice-hint">
                Every entry of every kind with its fields, tags, favourites and previous passwords, in Bitwarden’s JSON
                format: import it here again without losing anything, or into Bitwarden.
              </span>
            </span>
          </label>
          <label className="choice-option">
            <input type="radio" name={contentName} checked={content === "csv"} onChange={() => setContent("csv")} />
            <span>
              <strong>Logins and notes (CSV)</strong>
              <span className="choice-hint">
                For 1Password, Proton Pass, browsers and other managers that read Bitwarden’s CSV. Cards and identities
                become logins, previous passwords and tags are left out.
              </span>
            </span>
          </label>
        </fieldset>
        <fieldset className="choice" disabled={busy}>
          <legend>Format</legend>
          <label className="choice-option">
            <input type="radio" name={formatName} checked={format === "encrypted"} onChange={() => choose("encrypted")}/>
            <span>
              <strong>Encrypted (.age, recommended)</strong>
              <span className="choice-hint">
                Protected by a passphrase you choose, in the open age format. Import it here again, or open it with the age
                tool: <span className="mono">age -d file.{content}.age &gt; file.{content}</span>
              </span>
            </span>
          </label>
          <label className="choice-option">
            <input type="radio" name={formatName} checked={format === "plain"} onChange={() => choose("plain")} />
            <span>
              <strong>Unencrypted</strong>
              <span className="choice-hint">To move to another password manager, which reads the file directly.</span>
            </span>
          </label>
        </fieldset>

        {format === "encrypted" ? (
          <>
            <NewPassphraseFields
              model={passphrase}
              min={MIN_EXPORT_PASSPHRASE}
              onInput={update}
              disabled={busy}
              firstLabel="Export passphrase"
              secondLabel="Repeat export passphrase"
              errorId={error?.field === "passphrase" ? errorId : undefined}
              fileNoun="export file"
              note="Anyone with the file and this passphrase sees all your passwords. Use a different passphrase than your master passphrase: you may need to tell it to someone or keep it with the file."
            />
            <div className="passphrase-fields-end" role="status" aria-live="polite">
              {sameAsMaster ? (
                <p className="warning small">
                  <AlertIcon /> This is the master passphrase you typed below. A different one is recommended.
                </p>
              ) : null}
            </div>
          </>
        ) : (
          <>
            <p className="warning">
              <AlertIcon />
              <span>
                The file contains <strong>all passwords in plain text</strong>. Anyone who gets it – a sync folder, a
                backup, another user of this computer – can read them. Import it where you need it, then delete it and
                empty the trash.
              </span>
            </p>
            <div className="field">
              <label htmlFor={nameId}>Type the vault name ({vault}) to confirm</label>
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

        <PassphraseInput label="Master passphrase" inputRef={master} disabled={busy} invalid={error?.field === "master"} onInput={update} />
        <p className="field-hint">Confirms that it is you: an unlocked vault alone is not enough to export all passwords.</p>
        {keyFile.needed ? (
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
        {busy ? (
          <p className="muted small" role="status">
            {format === "encrypted"
              ? "Checking the master passphrase and encrypting (Argon2id, then scrypt) – this takes a few seconds."
              : "Checking the master passphrase (Argon2id) – this takes a few seconds."}
          </p>
        ) : null}
        <div className="dialog-actions">
          <button type="button" className="button" onClick={onClose} disabled={busy}>
            Cancel
          </button>
          <button
            type="submit"
            className={format === "plain" ? "button button-danger" : "button button-primary"}
            disabled={busy || passphrase.suggesting}
          >
            {busy ? <span className="spinner" aria-hidden="true" /> : null}
            {busy ? "Exporting…" : format === "encrypted" ? "Export encrypted file" : `Export ${content.toUpperCase()} in plain text`}
          </button>
        </div>
      </form>
    </Dialog>
  );
}
