import { useRef, useState, type FormEvent } from "react";
import { api, ApiError, hasReason } from "../api/client";
import { useApp } from "../context";
import { keyFileBytesFromText } from "../lib/unlockFrame";
import { AppVersion } from "./AppVersion";
import { ChangeMasterForm } from "./ChangeMasterForm";
import { Dialog } from "./Dialog";
import { AlertIcon, KeyIcon, ShieldIcon } from "./Icons";
import { KeyFileExplainer, KeyFileSetup } from "./KeyFile";
import { PassphraseInput } from "./PassphraseInput";

type Mode = "status" | "add" | "remove" | "master";

/**
 * Shows whether the vault uses a key file; adds, replaces or removes it; changes the
 * master passphrase. Changing the key file needs the current master (docs/API.md), so
 * that nobody at an unlocked, unattended screen can change how the vault is opened.
 */
export function SecurityDialog({ onClose }: { onClose: () => void }) {
  const { info, notify, handleError, refreshInfo } = useApp();
  const protectedByKey = info.keyFile.required;
  const [mode, setMode] = useState<Mode>("status");
  const [keyText, setKeyText] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<{ field: "master" | null; message: string } | null>(null);
  const [masterFilled, setMasterFilled] = useState(false);
  const [masterDirty, setMasterDirty] = useState(false);
  const masterRef = useRef<HTMLInputElement>(null);

  const go = (next: Mode) => {
    setMode(next);
    setError(null);
    setMasterFilled(false);
  };

  const fail = (field: "master" | null, message: string) => {
    setError({ field, message });
    if (field === "master") window.setTimeout(() => masterRef.current?.focus(), 0);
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

  const run = async (action: () => Promise<void>, success: string) => {
    setBusy(true);
    setError(null);
    try {
      await action();
      await refreshInfo();
      notify(success, "success");
      onClose();
    } catch (err) {
      setBusy(false);
      if (hasReason(err, "WRONG_MASTER")) fail("master", "The master passphrase is wrong.");
      else if (hasReason(err, "NO_KEY_FILE")) {
        // The vault changed meanwhile (another tab or the command line): show the real state.
        await refreshInfo();
        go("status");
        notify("This vault has no key file (any more).", "info");
      } else if (err instanceof ApiError && err.kind === "invalid") fail(null, err.message);
      else handleError(err);
    }
  };

  const protect = (e: FormEvent) => {
    e.preventDefault();
    if (keyText === null) return;
    const master = takeMaster();
    if (master === null) return;
    const bytes = keyFileBytesFromText(keyText);
    void run(
      async () => {
        try {
          await api.setKeyFile(bytes, master); // the frame is zeroed by the client
        } finally {
          bytes.fill(0);
        }
      },
      protectedByKey
        ? "Key file replaced. The old key file no longer opens the vault. Keep a backup!"
        : "Vault is now protected with the key file. Keep a backup!",
    );
  };

  const remove = (e: FormEvent) => {
    e.preventDefault();
    const master = takeMaster();
    if (master === null) return;
    void run(() => api.removeKeyFile(master), "Key file removed. The vault is protected by the master passphrase only.");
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

  const errorLine = error ? (
    <p className="form-error" role="alert">
      {error.message}
    </p>
  ) : null;

  return (
    <Dialog title={title} onClose={onClose} busy={busy} dirty={dirty} tone={mode === "remove" ? "danger" : "default"} viewKey={mode}>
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
                <button type="button" className="button button-danger-ghost" onClick={() => go("remove")}>
                  Remove key file
                </button>
                <button type="button" className="button button-primary" onClick={() => go("add")} data-autofocus>
                  Replace key file
                </button>
              </>
            ) : (
              <button type="button" className="button button-primary" onClick={() => go("add")} data-autofocus>
                Add key file
              </button>
            )}
          </div>
          <div className="security-section">
            <h3>
              <KeyIcon className="icon-inline" /> Master passphrase
            </h3>
            <p className="small muted">Change it if it may be known to someone else. Your passwords stay the same.</p>
            <div className="dialog-actions">
              <button type="button" className="button" onClick={() => go("master")}>
                Change master passphrase
              </button>
            </div>
          </div>
          <div className="security-section security-about">
            <h3>About</h3>
            <p className="small muted">
              <AppVersion version={info.version} />
            </p>
            <p className="small muted">The app does not check for updates on its own.</p>
          </div>
        </>
      ) : null}

      {mode === "master" ? (
        <ChangeMasterForm
          onBack={() => {
            setMasterDirty(false);
            go("status");
          }}
          onDone={onClose}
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
          <p className="small muted">Your passwords do not change.</p>
          {errorLine}
          <div className="dialog-actions">
            <button type="button" className="button" onClick={() => go("status")} disabled={busy}>
              Back
            </button>
            <button type="submit" className="button button-primary" disabled={busy || keyText === null}>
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
          {errorLine}
          <div className="dialog-actions">
            <button type="button" className="button" onClick={() => go("status")} disabled={busy} data-autofocus>
              Cancel
            </button>
            <button type="submit" className="button button-danger" disabled={busy}>
              {busy ? <span className="spinner" aria-hidden="true" /> : null}
              Remove key file
            </button>
          </div>
        </form>
      ) : null}
    </Dialog>
  );
}
