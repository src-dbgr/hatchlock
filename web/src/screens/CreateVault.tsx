import { useId, useRef, useState, type FormEvent } from "react";
import { api, ApiError, hasReason } from "../api/client";
import type { RecoveryOffer } from "../api/types";
import { AuthFooter } from "../components/AppVersion";
import { Brand } from "../components/Brand";
import { ChevronIcon, ShieldIcon } from "../components/Icons";
import { KeyFileExplainer, KeyFileSetup } from "../components/KeyFile";
import { NewPassphraseFields, useNewPassphrase } from "../components/NewPassphraseFields";
import { RecoveryCodeSteps } from "../components/RecoveryCode";
import { VaultSwitcher, type SwitcherHandle } from "../components/VaultSwitcher";
import { useApp } from "../context";
import { useI18n } from "../i18n";
import { useApiKeepAlive } from "../lib/useKeepAlive";
import { leakCheckNotice } from "../lib/leakCheck";
import { keyFileBytesFromText } from "../lib/unlockFrame";

export function CreateVault({ onCreated }: { onCreated: () => void }) {
  const { info, notify, handleError } = useApp();
  const { t, rich } = useI18n();
  // while the code is written down, the user's activity keeps the server's idle lock from discarding it
  useApiKeepAlive(api.ping, handleError);
  // Only derived numbers live in state, never the passphrase itself.
  const passphrase = useNewPassphrase();
  const { first, second } = passphrase;
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const submitting = useRef(false);
  // Key file (optional): section open, key file in use, confirmed key text (null until "saved").
  const [keyOpen, setKeyOpen] = useState(false);
  const [useKeyFile, setUseKeyFile] = useState(false);
  const [keyText, setKeyText] = useState<string | null>(null);
  const keySectionId = useId();
  const switcher = useRef<SwitcherHandle>(null);
  const errorId = useId();
  const min = info.minMasterLength;

  // Step 2: the recovery code (concept 13.1). The vault is created only with it, in one step, after
  // the user typed two of its groups; until then nothing is saved. The checked passphrase waits here.
  const [offer, setOffer] = useState<RecoveryOffer | null>(null);
  const [offerNotice, setOfferNotice] = useState<string | null>(null);
  const checkedPassphrase = useRef<string | null>(null);
  // The code step is shown; false with an offer kept after a leaked passphrase (the code stays the one written down).
  const [onCode, setOnCode] = useState(false);
  const [codeKept, setCodeKept] = useState(false);
  // The confirmed key text waits here too: the form (and with it KeyFileSetup, which then reports null)
  // is gone while the code is shown. Null: no key file was asked for.
  const checkedKeyText = useRef<string | null>(null);
  // Back at the form, the key file the user saved stays the vault's: no second one of the same name.
  const [savedKeyText, setSavedKeyText] = useState<string | null>(null);

  /** Back to the passphrase; `keepOffer` keeps the offered code (the server still holds it). */
  const backToMaster = (message: string | null = null, keepOffer = false) => {
    checkedPassphrase.current = null;
    setSavedKeyText(checkedKeyText.current);
    checkedKeyText.current = null;
    if (!keepOffer) setOffer(null);
    setOnCode(false);
    setCodeKept(keepOffer);
    setOfferNotice(null);
    submitting.current = false;
    setBusy(false);
    setError(message);
    window.setTimeout(() => first.current?.focus(), 0);
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (submitting.current) return; // no second submit while the first is checked or sent
    submitting.current = true;
    setBusy(true); // before awaiting the check: the fields cannot change meanwhile
    const checked = await passphrase.check(min);
    const stop = (message: string, focus: typeof first | null) => {
      submitting.current = false;
      setBusy(false);
      setError(message);
      if (focus) window.setTimeout(() => focus.current?.focus(), 0); // once enabled again
    };
    if (!checked.ok) return stop(checked.problem.message, checked.problem.kind === "mismatch" ? second : first);
    if (useKeyFile && keyText === null) return stop(t("auth.create.saveKeyFileFirst", { label: t("auth.keyFile.saved") }), null);
    if (offer !== null) {
      // a code was offered and written down before the passphrase was refused: it stays the same
      checkedPassphrase.current = checked.passphrase;
      checkedKeyText.current = useKeyFile ? keyText : null;
      setOfferNotice(t("auth.create.codeKept"));
      setOnCode(true);
      return;
    }
    try {
      const next = await api.newRecoveryCode(null);
      checkedPassphrase.current = checked.passphrase; // exactly the value that was checked is sent
      checkedKeyText.current = useKeyFile ? keyText : null;
      setOffer(next);
      setOnCode(true);
    } catch (err) {
      submitting.current = false;
      setBusy(false);
      if (err instanceof ApiError && (err.kind === "invalid" || err.kind === "other")) setError(err.message);
      else handleError(err);
    }
  };

  const create = async (groups: [string, string]) => {
    const master = checkedPassphrase.current;
    if (master === null) return;
    const key = checkedKeyText.current;
    // never a vault without the key file the user asked for
    if (useKeyFile && key === null) throw new ApiError(400, t("auth.create.saveKeyFileFirst", { label: t("auth.keyFile.saved") }));
    const keyBytes = key !== null ? keyFileBytesFromText(key) : null;
    let leakCheck;
    try {
      leakCheck = await api.createVault(master, keyBytes, groups);
    } finally {
      keyBytes?.fill(0);
    }
    checkedPassphrase.current = null;
    checkedKeyText.current = null;
    passphrase.clear();
    onCreated();
    const notice = leakCheckNotice(leakCheck);
    if (notice !== null) notify(notice, "info");
  };

  const createFailed = async (err: unknown) => {
    if (hasReason(err, "RECOVERY_CODE_EXPIRED")) {
      // the app locked meanwhile (idle): the code shown was discarded and opens nothing
      try {
        setOffer(await api.newRecoveryCode(null));
        setOfferNotice(t("auth.create.codeDiscarded", { destroy: t("auth.recovery.destroySheet") }));
      } catch (next) {
        handleError(next);
      }
    } else if (hasReason(err, "PASSPHRASE_BREACHED")) {
      // nothing was created and the server keeps the offer: only the passphrase must change
      backToMaster((err as ApiError).message, true);
    } else if (err instanceof ApiError && (err.kind === "invalid" || err.kind === "other")) {
      backToMaster(err.message);
    } else {
      backToMaster(null);
      handleError(err);
    }
  };

  if (offer !== null && onCode) {
    return (
      <main className="auth-page">
        <div className="auth-brand">
          <Brand />
        </div>
        <section className="card auth-card recovery-card" aria-labelledby="create-code-title">
          <h1 id="create-code-title">{t("auth.create.codeTitle")}</h1>
          {offerNotice ? (
            <p className="notice" role="status">
              {offerNotice}
            </p>
          ) : null}
          <RecoveryCodeSteps
            key={offer.code}
            offer={offer}
            vaultName={info.vault.name}
            onCommit={create}
            onCancel={() => backToMaster()}
            onError={(err) => void createFailed(err)}
            cancelLabel={t("common.back")}
            commitLabel={t("auth.create.commit")}
            busyLabel={t("auth.create.committing")}
          />
        </section>
        <AuthFooter version={info.version} />
      </main>
    );
  }

  return (
    <main className="auth-page">
      <div className="auth-brand">
        <Brand />
        <VaultSwitcher unlocked={false} ref={switcher} />
      </div>
      <section className="card auth-card" aria-labelledby="create-title">
        <h1 id="create-title">
          {rich("auth.create.title", { name: <span className="vault-name">{t("auth.create.quotedName", { name: info.vault.name })}</span> })}
        </h1>
        <p className="muted small create-back">
          {t("auth.create.nothingSaved")}{" "}
          <button type="button" className="link-button" onClick={() => switcher.current?.open()} disabled={busy}>
            {t("auth.create.chooseAnother")}
          </button>
        </p>
        <p className="muted">{t("auth.create.lead")}</p>
        <form onSubmit={submit} noValidate aria-busy={busy}>
          <NewPassphraseFields
            model={passphrase}
            min={min}
            onInput={() => setError(null)}
            disabled={busy}
            autoFocus
            errorId={error ? errorId : undefined}
            keyFileNote
          />
          <section className={`keyfile-section${keyOpen ? " is-open" : ""}`}>
            <button
              type="button"
              className="disclosure"
              aria-expanded={keyOpen}
              aria-controls={keySectionId}
              onClick={() => setKeyOpen((o) => !o)}
            >
              <ShieldIcon />
              <span className="disclosure-label">{t("auth.create.addKeyFile")}</span>
              {useKeyFile ? <span className="badge">{t("auth.create.keyFileOn")}</span> : null}
              <ChevronIcon className="disclosure-chevron" />
            </button>
            <div id={keySectionId} className="keyfile-body" hidden={!keyOpen}>
              <KeyFileExplainer />
              {useKeyFile ? (
                <>
                  <KeyFileSetup onReady={setKeyText} saved={savedKeyText} disabled={busy} />
                  <button
                    type="button"
                    className="button button-sm button-ghost"
                    onClick={() => {
                      setUseKeyFile(false);
                      setSavedKeyText(null);
                    }}
                    disabled={busy}
                  >
                    {t("auth.create.dontUseKeyFile")}
                  </button>
                </>
              ) : (
                <button type="button" className="button button-sm" onClick={() => setUseKeyFile(true)} disabled={busy}>
                  {t("auth.create.createKeyFile")}
                </button>
              )}
            </div>
          </section>
          {error ? (
            <p id={errorId} className="form-error" role="alert">
              {error}
            </p>
          ) : null}
          {codeKept && offer !== null ? (
            <p className="notice" role="status">
              {t("auth.create.codeKept")}
            </p>
          ) : null}
          <button
            type="submit"
            className="button button-primary button-block"
            disabled={busy || (useKeyFile && keyText === null)}
          >
            {busy ? <span className="spinner" aria-hidden="true" /> : null}
            {busy ? t("auth.create.preparing") : t("auth.create.next")}
          </button>
        </form>
      </section>
      <AuthFooter version={info.version} />
    </main>
  );
}
