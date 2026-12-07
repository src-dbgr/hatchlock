import { useId, useRef, useState, type FormEvent } from "react";
import { api, ApiError, isReadOnlyRefusal, unlockFailure, UNLOCK_FAILURE_MESSAGES } from "../api/client";
import type { FormatUpdate, ReadOnlyInfo, StateInfo } from "../api/types";
import { useApp } from "../context";
import { Dialog } from "./Dialog";
import { AlertIcon, CheckIcon, CloseIcon, CopyIcon } from "./Icons";
import { KeyFilePicker, useReEntryKeyFile } from "./KeyFilePicker";
import { PassphraseInput } from "./PassphraseInput";

/** Title of a writing action that is disabled because the vault is read-only. */
export const READ_ONLY_HINT = "Not available: the vault is read-only.";

/** The title for a writing action: READ_ONLY_HINT on a read-only vault, else `otherwise`. */
export function writeTitle(info: StateInfo, otherwise?: string): string | undefined {
  return info.readOnly !== null ? READ_ONLY_HINT : otherwise;
}

/**
 * Accessibility of the controls a read-only vault disables: spread `a11y` onto each (it adds
 * aria-disabled and aria-describedby, the controls stay `disabled`), and render `reason` once in
 * the same component: a visually hidden element with the reason the description points to.
 */
export function useReadOnlyControl() {
  const { info } = useApp();
  const id = useId();
  const readOnly = info.readOnly !== null;
  const a11y: { "aria-disabled"?: true; "aria-describedby"?: string } = readOnly ? { "aria-disabled": true, "aria-describedby": id } : {};
  const reason = info.readOnly !== null ? (
    <span id={id} className="sr-only">
      {READ_ONLY_HINT} {info.readOnly.message}
    </span>
  ) : null;
  return { readOnly, a11y, reason, id: readOnly ? id : undefined };
}

/** Always shown in the "Save the backup to another folder" dialog: the copy keeps the current master. */
export const BACKUP_COPY_WARNING =
  "This copy opens with your current master passphrase for as long as it exists, also after you change the master.";

/**
 * The vault is open read-only (state.readOnly): shown on the lock screen and above the entries.
 * `onUpdate` (only while unlocked) offers to retry the failed format update with the backup in
 * another folder, if the server allows it (mayUpdate).
 */
export function ReadOnlyBanner({
  readOnly,
  onUpdate,
  noRecoveryCode = false,
}: {
  readOnly: ReadOnlyInfo | null;
  onUpdate?: () => void;
  /** The vault has no recovery code yet (format 6 without one): say why none can be created here. */
  noRecoveryCode?: boolean;
}) {
  if (readOnly === null) return null;
  return (
    <section className="warning read-only-banner" aria-label="Read-only vault">
      <AlertIcon />
      <div>
        <p>
          <strong>Read-only.</strong> {readOnly.message}
        </p>
        <p className="small">You can show, copy and export passwords, but not change anything.</p>
        {noRecoveryCode ? (
          <p className="small">
            This vault has no recovery code yet, and none can be created while it is read-only. Hatchlock asks for it when
            the vault can be written again.
          </p>
        ) : null}
        {readOnly.mayUpdate && onUpdate ? (
          <button type="button" className="button button-sm" onClick={onUpdate}>
            Save the backup to another folder
          </button>
        ) : null}
      </div>
    </section>
  );
}

export interface CopyField {
  label: string;
  /** Read when the button is pressed (a password comes from its input, never from state). */
  value: () => string;
  /** A password: copied like one (cleared from the clipboard after 20 s). */
  secret?: boolean;
}

/**
 * A save the server refused with 409 VAULT_READ_ONLY (the vault became read-only while the form
 * was open): the form keeps its content; this shows why and a Copy button for each field, so
 * nothing typed is lost.
 */
export function ReadOnlyRefusal({ message, fields }: { message: string; fields: readonly CopyField[] }) {
  const { clipboard, notify } = useApp();
  const copy = async (field: CopyField) => {
    const value = field.value();
    if (value === "") {
      notify(`${field.label} is empty.`, "info");
      return;
    }
    try {
      if (field.secret) {
        await clipboard.copySecret(value);
        notify(`${field.label} copied. The clipboard clears in 20 s.`, "success");
      } else {
        await clipboard.copyText(value);
        notify(`${field.label} copied.`, "success");
      }
    } catch {
      notify("Could not copy to the clipboard.", "error");
    }
  };
  return (
    <div className="read-only-refusal">
      <p className="form-error" role="alert">
        {message}
      </p>
      <p className="small muted">Nothing was saved. Copy what you entered to keep it:</p>
      <div className="read-only-copy">
        {fields.map((field) => (
          <button key={field.label} type="button" className="button button-sm" onClick={() => void copy(field)} aria-label={`Copy ${field.label}`}>
            <CopyIcon /> {field.label}
          </button>
        ))}
      </div>
    </div>
  );
}

/**
 * The unlock that updated the vault to the current format (state.formatUpdate): told once, until dismissed.
 */
export function FormatUpdateNotice({ update, onDismiss }: { update: FormatUpdate; onDismiss: () => void }) {
  return (
    <section className="notice format-update-notice" role="status" aria-label="Vault updated">
      <CheckIcon className="icon-inline" />
      <p>
        Vault updated to the format of this Hatchlock version. A copy of the previous version was saved in <span className="mono">{update.backup}</span>.
        If you use this vault on another computer, update Hatchlock there too: older versions cannot open the updated
        vault.
        {update.movedNotes && update.movedNotes.length > 0
          ? ` The notes of these entries were too long to leave room for later changes and were moved into a hidden field; open the entry to see them: ${update.movedNotes.join(", ")}.`
          : null}
      </p>
      <button type="button" className="icon-button" onClick={onDismiss} aria-label="Dismiss" title="Dismiss">
        <CloseIcon />
      </button>
    </section>
  );
}

type ErrorField = "folder" | "master" | "keyFile" | null;

/**
 * POST /api/vault/update: retries the failed update of an older vault format with the backup in
 * a folder the user chose (offered when readOnly.mayUpdate). Needs the master passphrase (and the
 * key file of a vault with one that was not given at start).
 */
export function UpdateFormatDialog({ onClose }: { onClose: () => void }) {
  const { handleError, refreshInfo, notify } = useApp();
  const [folder, setFolder] = useState("");
  const master = useRef<HTMLInputElement>(null);
  const keyFile = useReEntryKeyFile();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<{ field: ErrorField; message: string } | null>(null);
  const folderId = useId();

  const fail = (field: ErrorField, message: string) => {
    setError({ field, message });
    const target = field === "master" ? master.current : field === "keyFile" ? keyFile.inputRef.current : field === "folder" ? document.getElementById(folderId) : null;
    window.setTimeout(() => target?.focus(), 0);
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (busy) return;
    const path = folder.trim();
    if (path === "") return fail("folder", "Enter the folder for the backup.");
    const typed = master.current?.value ?? "";
    if (typed === "") return fail("master", "Enter your master passphrase.");
    setBusy(true);
    setError(null);
    let bytes: Uint8Array | null = null;
    try {
      const read = await keyFile.read();
      if (!read.ok) {
        setBusy(false);
        return fail("keyFile", read.message);
      }
      bytes = read.bytes;
      await api.updateFormat({ master: typed, keyFile: bytes }, path);
      if (master.current) master.current.value = "";
      await refreshInfo();
      onClose();
    } catch (err) {
      setBusy(false);
      const failure = unlockFailure(err);
      if (failure === "wrongMaster") {
        if (master.current) master.current.value = "";
        fail("master", "The master passphrase is wrong.");
      } else if (failure !== null) {
        keyFile.force();
        fail("keyFile", UNLOCK_FAILURE_MESSAGES[failure]);
      } else if (isReadOnlyRefusal(err)) {
        fail(null, err.message);
        await refreshInfo();
      } else if (err instanceof ApiError && err.kind === "invalid") {
        fail(err.status === 400 ? "folder" : null, err.message);
      } else if (err instanceof ApiError && err.status === 500) {
        // the update failed again (a full disk, a failed backup): the vault stays read-only
        notify(err.message, "error");
        await refreshInfo();
        onClose();
      } else {
        handleError(err);
      }
    } finally {
      bytes?.fill(0);
    }
  };

  return (
    <Dialog
      title="Save the backup to another folder"
      description="Before the update, Hatchlock saves a copy of the vault as it is now. Choose a folder with enough free space, for example on another drive."
      onClose={onClose}
      busy={busy}
      dirty={folder !== ""}
    >
      <form onSubmit={(e) => void submit(e)} noValidate className="form" aria-busy={busy}>
        <div className="field">
          <label htmlFor={folderId}>Folder for the backup</label>
          <input
            id={folderId}
            className="input mono"
            value={folder}
            disabled={busy}
            autoComplete="off"
            autoCapitalize="off"
            spellCheck={false}
            placeholder="/media/usb/hatchlock-backup"
            aria-invalid={error?.field === "folder" || undefined}
            data-autofocus
            onChange={(e) => {
              setFolder(e.target.value);
              if (error?.field === "folder") setError(null);
            }}
          />
          <p className="field-hint">The full path of an existing folder.</p>
        </div>
        <PassphraseInput
          label="Master passphrase"
          inputRef={master}
          disabled={busy}
          invalid={error?.field === "master"}
          onInput={() => {
            if (error?.field === "master") setError(null);
          }}
        />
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
        <p className="warning small">
          <AlertIcon /> {BACKUP_COPY_WARNING}
        </p>
        {error ? (
          <p className="form-error" role="alert">
            {error.message}
          </p>
        ) : null}
        {busy ? (
          <p className="muted small" role="status">
            Saving the backup and updating the vault – this takes a few seconds.
          </p>
        ) : null}
        <div className="dialog-actions">
          <button type="button" className="button" onClick={onClose} disabled={busy}>
            Cancel
          </button>
          <button type="submit" className="button button-primary" disabled={busy}>
            {busy ? <span className="spinner" aria-hidden="true" /> : null}
            {busy ? "Updating…" : "Save backup and update"}
          </button>
        </div>
      </form>
    </Dialog>
  );
}
