import { useRef, useState, type FormEvent } from "react";
import { api, ApiError, hasReason, UNLOCK_FAILURE_MESSAGES, unlockFailure } from "../api/client";
import type { RecoveryOffer } from "../api/types";
import { AuthFooter } from "../components/AppVersion";
import { Brand } from "../components/Brand";
import { ShieldIcon } from "../components/Icons";
import { KeyFilePicker, useReEntryKeyFile } from "../components/KeyFilePicker";
import { PassphraseInput } from "../components/PassphraseInput";
import { RecoveryCodeExplanation, RecoveryCodeSteps } from "../components/RecoveryCode";
import { useApp } from "../context";
import { useApiKeepAlive } from "../lib/useKeepAlive";

/** Shown on the lock screen after "Cancel" (concept 5.4). */
export const RECOVERY_CODE_CANCELLED =
  "You can open the vault once you have created its recovery code; it takes about two minutes.";

/** Said when a code shown was discarded before it was saved: the sheet must not be kept. */
export const DESTROY_THE_SHEET = "Destroy the sheet you just wrote; it does not open the vault.";

/**
 * The mandatory recovery code (concept 5.4): a vault without one (updated from format 5) does not
 * open until it has one. A full screen explains it, shows a new code, asks for two of its groups,
 * then saves it. "Cancel" locks the vault again; there is no "Not now". Right after the unlock no
 * re-entry is needed; if the unlock was a while ago (400 RE_ENTRY_REQUIRED) the master is asked
 * for again. If saving fails, the code is discarded and the vault opens read-only. While the user
 * is active here, the keep-alive keeps the server's idle lock from discarding the code.
 */
export function RecoveryCodeRequired({ onDone, onCancelled }: { onDone: () => void; onCancelled: () => void }) {
  const { info, notify, handleError } = useApp();
  const [offer, setOffer] = useState<RecoveryOffer | null>(null);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [needsMaster, setNeedsMaster] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const master = useRef<HTMLInputElement>(null);
  const keyFile = useReEntryKeyFile();
  useApiKeepAlive(api.ping, handleError);

  const start = async (e?: FormEvent) => {
    e?.preventDefault();
    setBusy(true);
    setError(null);
    let keyBytes: Uint8Array | null = null;
    try {
      if (needsMaster) {
        const typed = master.current?.value ?? "";
        if (typed === "") {
          setError("Enter your master passphrase.");
          return;
        }
        const read = await keyFile.read();
        if (!read.ok) {
          setError(read.message);
          return;
        }
        keyBytes = read.bytes;
        if (master.current) master.current.value = "";
        setOffer(await api.newRecoveryCode({ master: typed, keyFile: keyBytes }));
      } else {
        setOffer(await api.newRecoveryCode(null));
      }
      setNotice(null);
    } catch (err) {
      const failure = unlockFailure(err);
      if (hasReason(err, "RE_ENTRY_REQUIRED")) {
        setNeedsMaster(true);
        setError((err as ApiError).message);
      } else if (failure === "wrongMaster") setError("The master passphrase is wrong.");
      else if (failure !== null) {
        keyFile.force();
        setError(UNLOCK_FAILURE_MESSAGES[failure]);
      } else handleError(err);
    } finally {
      keyBytes?.fill(0);
      setBusy(false);
    }
  };

  const cancel = async () => {
    setOffer(null);
    try {
      await api.lock();
    } catch (err) {
      if (!(err instanceof ApiError && err.kind === "locked")) {
        handleError(err);
        return;
      }
    }
    onCancelled();
  };

  const commit = async (groups: [string, string]) => {
    await api.commitRecoveryCode(groups);
    setOffer(null);
    notify("Your recovery code is set up and now opens this vault. Hatchlock keeps no copy of it: your sheet is the only one, so keep it somewhere safe and offline.", "success");
    onDone();
  };

  const failed = async (err: unknown) => {
    setOffer(null);
    if (hasReason(err, "RECOVERY_CODE_NOT_SAVED")) {
      // the code was never stored: it opens nothing; the vault opens read-only
      notify((err as ApiError).message, "error");
      onDone();
    } else if (hasReason(err, "RECOVERY_CODE_EXPIRED")) {
      setNotice(`The app was locked meanwhile, so the code shown was discarded. ${DESTROY_THE_SHEET} Start again to get a new one.`);
      onDone();
    } else if (err instanceof ApiError && err.kind === "locked" && err.reason === null) {
      // locked (idle, sleep) while the code was shown: it was discarded
      notify(`The vault was locked meanwhile, so the code shown was discarded. ${DESTROY_THE_SHEET}`, "error");
      handleError(err);
    } else {
      handleError(err);
    }
  };

  return (
    <main className="auth-page">
      <div className="auth-brand">
        <Brand />
      </div>
      <section className="card auth-card recovery-card" aria-labelledby="recovery-required-title">
        <div className="auth-icon">
          <ShieldIcon />
        </div>
        <h1 id="recovery-required-title">Create your recovery code</h1>
        {notice ? (
          <p className="notice" role="status">
            {notice}
          </p>
        ) : null}
        {offer === null ? (
          <form onSubmit={(e) => void start(e)} noValidate aria-busy={busy}>
            <p className="muted">
              The vault “<span className="vault-name">{info.vault.name}</span>” has no recovery code yet. It opens once you have
              created it. It takes about two minutes, and you need only paper and a pen.
            </p>
            <RecoveryCodeExplanation />
            {needsMaster ? (
              <>
                <PassphraseInput label="Master passphrase" inputRef={master} disabled={busy} autoFocus invalid={error !== null} />
                {keyFile.needed ? <KeyFilePicker inputRef={keyFile.inputRef} disabled={busy} invalid={false} /> : null}
              </>
            ) : null}
            {error ? (
              <p className="form-error" role="alert">
                {error}
              </p>
            ) : null}
            <div className="dialog-actions recovery-actions">
              <button type="button" className="button" onClick={() => void cancel()} disabled={busy}>
                Cancel
              </button>
              <button type="submit" className="button button-primary" disabled={busy} autoFocus={!needsMaster}>
                {busy ? <span className="spinner" aria-hidden="true" /> : null}
                Create my recovery code
              </button>
            </div>
          </form>
        ) : (
          <RecoveryCodeSteps
            key={offer.code}
            offer={offer}
            vaultName={info.vault.name}
            onCommit={commit}
            onCancel={() => void cancel()}
            onError={(err) => void failed(err)}
          />
        )}
      </section>
      <AuthFooter version={info.version} />
    </main>
  );
}
