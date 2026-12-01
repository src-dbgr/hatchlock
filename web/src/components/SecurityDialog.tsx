import { useState } from "react";
import { api, ApiError } from "../api/client";
import { useApp } from "../context";
import { keyFileBytesFromText } from "../lib/unlockFrame";
import { ChangeMasterForm } from "./ChangeMasterForm";
import { Dialog } from "./Dialog";
import { AlertIcon, KeyIcon, ShieldIcon } from "./Icons";
import { KeyFileExplainer, KeyFileSetup } from "./KeyFile";

type Mode = "status" | "add" | "remove" | "master";

/** Shows whether the vault uses a key file; adds, replaces or removes it; changes the master passphrase. */
export function SecurityDialog({ onClose }: { onClose: () => void }) {
  const { info, notify, handleError, refreshInfo } = useApp();
  const protectedByKey = info.keyFile.required;
  const [mode, setMode] = useState<Mode>("status");
  const [keyText, setKeyText] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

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
      if (err instanceof ApiError && err.kind === "invalid") setError(err.message);
      else handleError(err);
    }
  };

  const protect = () => {
    if (keyText === null) return;
    const bytes = keyFileBytesFromText(keyText);
    void run(
      () => api.setKeyFile(bytes), // zeroes the bytes after sending
      protectedByKey
        ? "Key file replaced. The old key file no longer opens the vault. Keep a backup!"
        : "Vault is now protected with the key file. Keep a backup!",
    );
  };

  const remove = () =>
    void run(() => api.removeKeyFile(), "Key file removed. The vault is protected by the master passphrase only.");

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

  return (
    <Dialog title={title} onClose={onClose} busy={busy} tone={mode === "remove" ? "danger" : "default"}>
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
              <ShieldIcon className="icon-inline" /> A key file was loaded from the start command. After a change,
              start the app with the new key file (or without one).
            </p>
          ) : null}
          <div className="dialog-actions">
            {protectedByKey ? (
              <>
                <button type="button" className="button button-danger-ghost" onClick={() => setMode("remove")}>
                  Remove key file
                </button>
                <button type="button" className="button button-primary" onClick={() => setMode("add")} data-autofocus>
                  Replace key file
                </button>
              </>
            ) : (
              <button type="button" className="button button-primary" onClick={() => setMode("add")} data-autofocus>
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
              <button type="button" className="button" onClick={() => setMode("master")}>
                Change master passphrase
              </button>
            </div>
          </div>
        </>
      ) : null}

      {mode === "master" ? <ChangeMasterForm onBack={() => setMode("status")} onDone={onClose} onBusyChange={setBusy} /> : null}

      {mode === "add" ? (
        <>
          {protectedByKey ? (
            <p className="small muted dialog-lead">
              The new key file replaces the current one; the old file will no longer open the vault.
            </p>
          ) : null}
          <KeyFileSetup onReady={setKeyText} disabled={busy} />
          <p className="small muted">Your passwords do not change.</p>
          {error ? (
            <p className="form-error" role="alert">
              {error}
            </p>
          ) : null}
          <div className="dialog-actions">
            <button type="button" className="button" onClick={() => setMode("status")} disabled={busy}>
              Back
            </button>
            <button type="button" className="button button-primary" onClick={protect} disabled={busy || keyText === null}>
              {busy ? <span className="spinner" aria-hidden="true" /> : null}
              {busy ? "Protecting…" : protectedByKey ? "Use new key file" : "Protect vault"}
            </button>
          </div>
        </>
      ) : null}

      {mode === "remove" ? (
        <>
          <p className="warning small">
            <AlertIcon /> The vault will then be protected by your master passphrase only. A stolen vault file can be
            attacked by guessing the passphrase.
          </p>
          <p className="small muted dialog-lead">Your passwords do not change.</p>
          {error ? (
            <p className="form-error" role="alert">
              {error}
            </p>
          ) : null}
          <div className="dialog-actions">
            <button type="button" className="button" onClick={() => setMode("status")} disabled={busy} data-autofocus>
              Cancel
            </button>
            <button type="button" className="button button-danger" onClick={remove} disabled={busy}>
              {busy ? <span className="spinner" aria-hidden="true" /> : null}
              Remove key file
            </button>
          </div>
        </>
      ) : null}
    </Dialog>
  );
}
