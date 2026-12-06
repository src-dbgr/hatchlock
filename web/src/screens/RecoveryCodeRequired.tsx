import { useState } from "react";
import { api, ApiError, hasReason } from "../api/client";
import type { RecoveryOffer } from "../api/types";
import { AuthFooter } from "../components/AppVersion";
import { Brand } from "../components/Brand";
import { ShieldIcon } from "../components/Icons";
import { RecoveryCodeExplanation, RecoveryCodeSteps } from "../components/RecoveryCode";
import { useApp } from "../context";

/** Shown on the lock screen after "Cancel" (concept 5.4). */
export const RECOVERY_CODE_CANCELLED =
  "You can open the vault once you have created its recovery code; it takes about two minutes.";

/**
 * The mandatory recovery code (concept 5.4): a vault without one (updated from format 5) does not
 * open until it has one. A full screen explains it, shows a new code, asks for two of its groups,
 * then saves it. "Cancel" locks the vault again; there is no "Not now". If saving fails, the code is
 * discarded and the vault opens read-only.
 */
export function RecoveryCodeRequired({ onDone, onCancelled }: { onDone: () => void; onCancelled: () => void }) {
  const { info, notify, handleError } = useApp();
  const [offer, setOffer] = useState<RecoveryOffer | null>(null);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);

  const start = async () => {
    setBusy(true);
    try {
      setOffer(await api.newRecoveryCode(null));
    } catch (err) {
      handleError(err);
    } finally {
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
    notify("Recovery code saved. Keep the sheet somewhere safe and offline.", "success");
    onDone();
  };

  const failed = async (err: unknown) => {
    setOffer(null);
    if (hasReason(err, "RECOVERY_CODE_NOT_SAVED")) {
      // the code was never stored: it opens nothing; the vault opens read-only
      notify((err as ApiError).message, "error");
      onDone();
    } else if (hasReason(err, "RECOVERY_CODE_EXPIRED")) {
      setNotice("The app was locked meanwhile, so the code shown was discarded. Start again to get a new one.");
      onDone();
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
          <>
            <p className="muted">
              The vault <span className="vault-name">{info.vault.name}</span> has no recovery code yet. It opens once you have
              created it.
            </p>
            <RecoveryCodeExplanation />
            <div className="dialog-actions recovery-actions">
              <button type="button" className="button" onClick={() => void cancel()} disabled={busy}>
                Cancel
              </button>
              <button type="button" className="button button-primary" onClick={() => void start()} disabled={busy} autoFocus>
                {busy ? <span className="spinner" aria-hidden="true" /> : null}
                Create my recovery code
              </button>
            </div>
          </>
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
