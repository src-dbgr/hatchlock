import { useRef, useState, type FormEvent } from "react";
import { api, ApiError, hasReason, isReadOnlyRefusal, UNLOCK_FAILURE_MESSAGES, unlockFailure } from "../api/client";
import type { KeyFileChoice, RecoveryOffer } from "../api/types";
import { useApp } from "../context";
import { formatDate } from "../lib/format";
import { RecoveryCodeSteps } from "./RecoveryCode";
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

type Mode = "status" | "add" | "remove" | "master" | "changed" | "recovery";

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

  // A new recovery code (mode "recovery"): the re-entry first, then the code to write down and confirm.
  const [offer, setOffer] = useState<RecoveryOffer | null>(null);
  const [changedNote, setChangedNote] = useState("The change is saved. Your passwords stay the same.");

  const go = (next: Mode) => {
    setMode(next);
    setError(null);
    setMasterFilled(false);
    setOffer(null);
    if (next !== "changed") setChangedNote("The change is saved. Your passwords stay the same.");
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

  /** Mode "recovery": the re-entry (current master and key file) gets a new code to show. */
  const newCode = async (e: FormEvent) => {
    e.preventDefault();
    if (busy) return;
    if ((masterRef.current?.value ?? "") === "") {
      fail("master", "Enter your current master passphrase.");
      return;
    }
    setBusy(true);
    setError(null);
    let current: Uint8Array | null = null;
    try {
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
      setOffer(await api.newRecoveryCode({ master, keyFile: current }));
      setBusy(false);
    } catch (err) {
      setBusy(false);
      const failure = unlockFailure(err);
      if (failure === "wrongMaster") fail("master", "The master passphrase is wrong.");
      else if (failure !== null) {
        keyFile.force();
        fail("keyFile", UNLOCK_FAILURE_MESSAGES[failure]);
      } else if (isReadOnlyRefusal(err)) {
        fail(null, err.message);
        await refreshInfo();
      } else if (err instanceof ApiError && err.kind === "invalid") fail(null, err.message);
      else handleError(err);
    } finally {
      current?.fill(0);
    }
  };

  const commitCode = async (groups: [string, string]) => {
    if (offer === null) return;
    const sequence = offer.sequence;
    await api.commitRecoveryCode(groups);
    setOffer(null);
    await refreshInfo();
    notify(`Recovery code ${sequence} is set up and now opens this vault; your previous code no longer does. Hatchlock keeps no copy: keep the new sheet safe and destroy the old one.`, "success");
    setChangedNote(
      `Recovery code ${sequence} is set up. Copies of the vault made before still open with the master passphrase of their time (and, if they were made after the vault had a recovery code, with the previous recovery code).`,
    );
    await finish();
  };

  const codeFailed = (err: unknown) => {
    setOffer(null);
    if (hasReason(err, "RECOVERY_CODE_NOT_SAVED") || hasReason(err, "RECOVERY_CODE_EXPIRED")) {
      fail(null, (err as ApiError).message);
    } else if (isReadOnlyRefusal(err)) {
      fail(null, err.message);
      void refreshInfo();
    } else handleError(err);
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
            : mode === "recovery"
              ? "New recovery code"
              : "Security";

  // In "add" a new key file was already generated and offered as a download: closing throws it away.
  // A new recovery code shown and not saved yet is thrown away too (the current one stays valid).
  const dirty =
    mode === "add" || ((mode === "remove" || mode === "recovery") && masterFilled) || (mode === "master" && masterDirty)
    || (mode === "recovery" && offer !== null);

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
          <div className="security-section">
            <h3>
              <ShieldIcon className="icon-inline" /> Recovery code
            </h3>
            <p className="small muted">
              {info.recoveryCode?.exists
                ? `This vault has recovery code ${info.recoveryCode.sequence ?? ""}${
                    info.recoveryCode.created ? `, created ${formatDate(info.recoveryCode.created)}` : ""
                  }. It is the way back if you forget your master passphrase; it is never shown again.`
                : "This vault has no recovery code yet."}
            </p>
            <p className="small muted">
              Create a new one if the sheet is lost or someone may have seen it. The current code works until the new one is
              saved.
            </p>
            <div className="dialog-actions">
              <button type="button" className="button" onClick={() => go("recovery")} disabled={readOnly} {...ro.a11y} title={readOnlyTitle}>
                Create a new recovery code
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
          <p className="small dialog-lead">{changedNote}</p>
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

      {mode === "recovery" && offer === null ? (
        <form onSubmit={(e) => void newCode(e)} noValidate className="form" aria-busy={busy}>
          <p className="small muted dialog-lead">
            A new recovery code replaces the current one once you have written it down and confirmed it. Until then the
            current code stays valid. Confirm with your master passphrase.
          </p>
          {masterField}
          {currentKeyFileField}
          {errorLine}
          <div className="dialog-actions">
            <button type="button" className="button" onClick={() => go("status")} disabled={busy}>
              Back
            </button>
            <button type="submit" className="button button-primary" disabled={busy || readOnly} title={readOnlyTitle} {...ro.a11y}>
              {busy ? <span className="spinner" aria-hidden="true" /> : null}
              Show the new code
            </button>
          </div>
        </form>
      ) : null}

      {mode === "recovery" && offer !== null ? (
        <RecoveryCodeSteps
          key={offer.code}
          offer={offer}
          vaultName={info.vault.name}
          onCommit={commitCode}
          onCancel={() => go("status")}
          onError={codeFailed}
        />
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
