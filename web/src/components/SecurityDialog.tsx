import { useRef, useState, type FormEvent } from "react";
import { api, ApiError, hasReason, isReadOnlyRefusal, UNLOCK_FAILURE_MESSAGES, unlockFailure } from "../api/client";
import type { KeyFileChoice } from "../api/types";
import { useApp } from "../context";
import { keyFileBytesFromText } from "../lib/unlockFrame";
import { AppVersion } from "./AppVersion";
import { ChangeMasterForm } from "./ChangeMasterForm";
import { Dialog } from "./Dialog";
import { AlertIcon, KeyIcon, ShieldIcon } from "./Icons";
import { KeyFileExplainer, keyFileName, KeyFileSetup } from "./KeyFile";
import { KeyFilePicker, useReEntryKeyFile } from "./KeyFilePicker";
import { OldCopies } from "./OldCopies";
import { PassphraseInput } from "./PassphraseInput";
import { useReadOnlyControl, writeTitle } from "./ReadOnly";

type Mode = "status" | "add" | "remove" | "master" | "changed";

/**
 * Shows whether the vault uses a key file; adds, replaces or removes it; changes the
 * master passphrase. Every change writes a new master slot (PUT /api/vault/master) and needs
 * the current master and key file (docs/API.md), so that nobody at an unlocked, unattended
 * screen can change how the vault is opened. On a read-only vault the actions are disabled.
 */
export function SecurityDialog({ onClose }: { onClose: () => void }) {
  const { info, notify, handleError, refreshInfo } = useApp();
  const protectedByKey = info.keyFile.required;
  const [mode, setMode] = useState<Mode>("status");
  const [keyText, setKeyText] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<{ field: "master" | "keyFile" | null; message: string } | null>(null);
  const [masterFilled, setMasterFilled] = useState(false);
  const [masterDirty, setMasterDirty] = useState(false);
  const masterRef = useRef<HTMLInputElement>(null);

  const go = (next: Mode) => {
    setMode(next);
    setError(null);
    setMasterFilled(false);
  };

  const keyFile = useReEntryKeyFile();

  const fail = (field: "master" | "keyFile" | null, message: string) => {
    setError({ field, message });
    if (field === "master") window.setTimeout(() => masterRef.current?.focus(), 0);
    if (field === "keyFile") window.setTimeout(() => keyFile.inputRef.current?.focus(), 0);
  };

  /** Reads and clears the master input; null (with an inline error) if it is empty. */
  const takeMaster = (): string | null => {
    const input = masterRef.current;
    const value = input?.value ?? "";
    if (value === "") {
      fail("master", "Enter your current master passphrase.");
      return null;
    }
    if (input) input.value = "";
    setMasterFilled(false);
    return value;
  };

  // Copies that still open with the master (and key file) of before the change; shown after it.
  const [copiesAfterChange, setCopiesAfterChange] = useState<readonly string[]>([]);

  /**
   * After a successful change of the master passphrase or the key file: if copies of the vault
   * open with the old one (GET /api/vault/backups), offer to move them away; else close.
   */
  const finish = async () => {
    let files: string[] = [];
    try {
      files = await api.oldCopies();
    } catch {
      files = []; // e.g. locked meanwhile: the change itself succeeded
    }
    if (files.length === 0) {
      onClose();
      return;
    }
    setBusy(false);
    setMasterDirty(false);
    setCopiesAfterChange(files);
    go("changed");
  };

  /**
   * PUT /api/vault/master with the same master passphrase: the re-entry is the current master and
   * key file, the new master slot gets `choice` as its key file.
   */
  const run = async (choice: (newKey: Uint8Array | null) => KeyFileChoice, newKeyText: string | null, success: string) => {
    if (busy) return;
    if ((masterRef.current?.value ?? "") === "") {
      fail("master", "Enter your current master passphrase.");
      return;
    }
    setBusy(true);
    setError(null);
    let current: Uint8Array | null = null;
    let newKey: Uint8Array | null = null;
    try {
      // The key file first: a missing one leaves the typed master in place.
      const read = await keyFile.read();
      if (!read.ok) {
        setBusy(false);
        fail("keyFile", read.message);
        return;
      }
      current = read.bytes;
      const master = takeMaster();
      if (master === null) {
        setBusy(false);
        return;
      }
      newKey = newKeyText === null ? null : keyFileBytesFromText(newKeyText);
      await api.setMaster({ master, keyFile: current }, choice(newKey), master); // the frame is zeroed by the client
      await refreshInfo();
      notify(success, "success");
      await finish();
    } catch (err) {
      setBusy(false);
      const failure = unlockFailure(err);
      if (failure === "wrongMaster") fail("master", "The master passphrase is wrong.");
      else if (failure !== null) {
        keyFile.force();
        fail("keyFile", UNLOCK_FAILURE_MESSAGES[failure]);
      } else if (hasReason(err, "SAME_MASTER") && newKeyText === null) {
        // Nothing would change: the vault changed meanwhile (another tab or the command line).
        await refreshInfo();
        go("status");
        notify("This vault has no key file (any more).", "info");
      } else if (isReadOnlyRefusal(err)) {
        fail(null, err.message);
        await refreshInfo();
      } else if (err instanceof ApiError && err.kind === "invalid") fail(null, err.message);
      else handleError(err);
    } finally {
      current?.fill(0);
      newKey?.fill(0);
    }
  };

  const protect = (e: FormEvent) => {
    e.preventDefault();
    if (keyText === null) return;
    void run(
      (newKey) => (newKey === null ? { kind: "none" } : { kind: "file", bytes: newKey }),
      keyText,
      protectedByKey
        ? "Key file replaced. The old key file no longer opens the vault. Keep a backup!"
        : "Vault is now protected with the key file. Keep a backup!",
    );
  };

  const remove = (e: FormEvent) => {
    e.preventDefault();
    void run(() => ({ kind: "none" }), null, "Key file removed. The vault is protected by the master passphrase only.");
  };

  const title =
    mode === "add"
      ? protectedByKey
        ? "Replace key file"
        : "Add key file"
      : mode === "remove"
        ? "Remove key file?"
        : mode === "master"
          ? "Change master passphrase"
          : mode === "changed"
            ? "Copies of the vault"
            : "Security";

  // In "add" a new key file was already generated and offered as a download: closing throws it away.
  const dirty = mode === "add" || (mode === "remove" && masterFilled) || (mode === "master" && masterDirty);

  const masterField = (
    <PassphraseInput
      label="Current master passphrase"
      inputRef={masterRef}
      disabled={busy}
      invalid={error?.field === "master"}
      onInput={() => {
        setMasterFilled((masterRef.current?.value ?? "") !== "");
        if (error?.field === "master") setError(null);
      }}
    />
  );

  const currentKeyFileField = keyFile.needed ? (
    <KeyFilePicker
      label={mode === "add" ? "Current key file" : "Key file"}
      inputRef={keyFile.inputRef}
      disabled={busy}
      invalid={error?.field === "keyFile"}
      onChange={() => {
        if (error?.field === "keyFile") setError(null);
      }}
      hint={
        <>
          The key file this vault uses now (saved as <span className="mono">{keyFileName(info.vault.name)}</span>).
        </>
      }
    />
  ) : null;

  const readOnly = info.readOnly !== null;
  const readOnlyTitle = writeTitle(info);
  const ro = useReadOnlyControl();

  const errorLine = error ? (
    <p className="form-error" role="alert">
      {error.message}
    </p>
  ) : null;

  return (
    <Dialog title={title} onClose={onClose} busy={busy} dirty={dirty} tone={mode === "remove" ? "danger" : "default"} viewKey={mode}>
      {ro.reason}
      {mode === "status" ? (
        <>
          <div className={`security-status${protectedByKey ? " is-on" : ""}`}>
            <ShieldIcon />
            <div>
              <strong>{protectedByKey ? "Protected with a key file" : "Master passphrase only"}</strong>
              <p className="small muted">
                {protectedByKey
                  ? "Opening the vault needs your master passphrase and the key file."
                  : "The vault is protected by your master passphrase and Argon2id."}
              </p>
            </div>
          </div>
          <KeyFileExplainer />
          {info.keyFile.preloaded ? (
            <p className="keyfile-note small">
              <ShieldIcon className="icon-inline" /> A key file was loaded when the app started. After a change, start the
              app with the new key file (or without one).
            </p>
          ) : null}
          <div className="dialog-actions">
            {protectedByKey ? (
              <>
                <button type="button" className="button button-danger-ghost" onClick={() => go("remove")} disabled={readOnly} {...ro.a11y} title={readOnlyTitle}>
                  Remove key file
                </button>
                <button type="button" className="button button-primary" onClick={() => go("add")} disabled={readOnly} {...ro.a11y} title={readOnlyTitle} data-autofocus>
                  Replace key file
                </button>
              </>
            ) : (
              <button type="button" className="button button-primary" onClick={() => go("add")} disabled={readOnly} {...ro.a11y} title={readOnlyTitle} data-autofocus>
                Add key file
              </button>
            )}
          </div>
          {readOnly ? (
            <p className="small muted" role="note">
              The vault is read-only: its key file and master passphrase cannot be changed.
            </p>
          ) : null}
          <div className="security-section">
            <h3>
              <KeyIcon className="icon-inline" /> Master passphrase
            </h3>
            <p className="small muted">Change it if it may be known to someone else. Your passwords stay the same.</p>
            <div className="dialog-actions">
              <button type="button" className="button" onClick={() => go("master")} disabled={readOnly} {...ro.a11y} title={readOnlyTitle}>
                Change master passphrase
              </button>
            </div>
          </div>
          <OldCopies />
          <div className="security-section security-about">
            <h3>About</h3>
            <p className="small muted">
              <AppVersion version={info.version} />
            </p>
            <p className="small muted">The app does not check for updates on its own.</p>
          </div>
        </>
      ) : null}

      {mode === "changed" ? (
        <>
          <p className="small dialog-lead">The change is saved. Your passwords stay the same.</p>
          <OldCopies initial={copiesAfterChange} afterChange />
          <div className="dialog-actions">
            <button type="button" className="button button-primary" onClick={onClose} data-autofocus>
              Done
            </button>
          </div>
        </>
      ) : null}

      {mode === "master" ? (
        <ChangeMasterForm
          onBack={() => {
            setMasterDirty(false);
            go("status");
          }}
          onDone={() => void finish()}
          onBusyChange={setBusy}
          onDirtyChange={setMasterDirty}
        />
      ) : null}

      {mode === "add" ? (
        <form onSubmit={protect} noValidate className="form" aria-busy={busy}>
          {protectedByKey ? (
            <p className="small muted dialog-lead">
              The new key file replaces the current one; the old file will no longer open the vault.
            </p>
          ) : null}
          <KeyFileSetup onReady={setKeyText} disabled={busy} />
          {masterField}
          {currentKeyFileField}
          <p className="small muted">Your passwords do not change.</p>
          {errorLine}
          <div className="dialog-actions">
            <button type="button" className="button" onClick={() => go("status")} disabled={busy}>
              Back
            </button>
            <button type="submit" className="button button-primary" disabled={busy || keyText === null || readOnly} title={readOnlyTitle} {...ro.a11y}>
              {busy ? <span className="spinner" aria-hidden="true" /> : null}
              {busy ? "Protecting…" : protectedByKey ? "Use new key file" : "Protect vault"}
            </button>
          </div>
        </form>
      ) : null}

      {mode === "remove" ? (
        <form onSubmit={remove} noValidate className="form" aria-busy={busy}>
          <p className="warning small">
            <AlertIcon /> The vault will then be protected by your master passphrase only. A stolen vault file can be
            attacked by guessing the passphrase.
          </p>
          <p className="small muted dialog-lead">Your passwords do not change.</p>
          {masterField}
          {currentKeyFileField}
          {errorLine}
          <div className="dialog-actions">
            <button type="button" className="button" onClick={() => go("status")} disabled={busy} data-autofocus>
              Cancel
            </button>
            <button type="submit" className="button button-danger" disabled={busy || readOnly} title={readOnlyTitle} {...ro.a11y}>
              {busy ? <span className="spinner" aria-hidden="true" /> : null}
              Remove key file
            </button>
          </div>
        </form>
      ) : null}
    </Dialog>
  );
}
