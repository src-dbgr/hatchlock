import { useId, useState, type FormEvent } from "react";
import { api, ApiError, vaultFailure, vaultFailureMessage } from "../api/client";
import { useApp } from "../context";
import { useI18n } from "../i18n";
import { vaultNameProblem, vaultNameRule } from "../lib/vaultName";
import { Dialog } from "./Dialog";

interface NewVaultDialogProps {
  existing: readonly string[];
  /** The current vault is unlocked and will be locked. */
  unlocked: boolean;
  onClose: () => void;
}

export function NewVaultDialog({ existing, unlocked, onClose }: NewVaultDialogProps) {
  const { info, clipboard, handleError, reload } = useApp();
  const { t } = useI18n();
  const [name, setName] = useState("");
  const [touched, setTouched] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const id = useId();
  const hintId = useId();

  const problem = vaultNameProblem(name) ?? (existing.includes(name) ? t("vault.nameExists", { name }) : null);
  const showProblem = touched && problem !== null;

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setTouched(true);
    if (problem !== null) return;
    setBusy(true);
    setError(null);
    try {
      if (unlocked) await clipboard.flush();
      await api.newVault(name);
      onClose();
      await reload();
    } catch (err) {
      setBusy(false);
      const failure = vaultFailure(err);
      if (failure !== null) setError(vaultFailureMessage(failure, name));
      else handleError(err);
      // The server may have changed state before failing: re-read it (the dialog stays open if the screen does not change).
      if (!(err instanceof ApiError && (err.kind === "session" || err.kind === "network" || err.kind === "shutdown"))) {
        await reload();
      }
    }
  };

  return (
    <Dialog
      dirty={name !== ""}
      title={t("vault.new.title")}
      onClose={onClose}
      busy={busy}
      description={t("vault.new.description")}
    >
      <form onSubmit={submit} noValidate className="form">
        <div className="field">
          <label htmlFor={id}>{t("vault.new.name")}</label>
          <input
            id={id}
            className="input input-mono"
            value={name}
            maxLength={40}
            autoComplete="off"
            autoCapitalize="off"
            spellCheck={false}
            placeholder={t("vault.new.placeholder")}
            data-autofocus
            aria-invalid={showProblem || undefined}
            aria-describedby={hintId}
            onChange={(e) => {
              setName(e.target.value);
              setTouched(e.target.value !== "");
              setError(null);
            }}
          />
          <p id={hintId} className={`field-hint${showProblem ? " field-hint-error" : ""}`} aria-live="polite">
            {showProblem ? problem : vaultNameRule()}
          </p>
        </div>
        {unlocked ? <p className="small muted dialog-lead">{t("vault.locksName", { name: info.vault.name })}</p> : null}
        {error ? (
          <p className="form-error" role="alert">
            {error}
          </p>
        ) : null}
        <div className="dialog-actions">
          <button type="button" className="button" onClick={onClose} disabled={busy}>
            {t("common.cancel")}
          </button>
          <button type="submit" className="button button-primary" disabled={busy || (touched && problem !== null)}>
            {busy ? <span className="spinner" aria-hidden="true" /> : null}
            {t("common.continue")}
          </button>
        </div>
      </form>
    </Dialog>
  );
}
