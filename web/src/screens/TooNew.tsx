import { useState } from "react";
import { AuthFooter, LATEST_RELEASE_URL } from "../components/AppVersion";
import { Brand } from "../components/Brand";
import { ConfirmDialog } from "../components/Dialog";
import { AlertIcon, PowerIcon } from "../components/Icons";
import { VaultSwitcher } from "../components/VaultSwitcher";
import { useApp } from "../context";
import { useI18n } from "../i18n";

/**
 * The open vault was written by a newer Hatchlock (state TOO_NEW, docs/API.md): nothing in it
 * can be read here and nothing was changed. The user can install the newer version, switch to
 * another vault, or quit.
 */
export function TooNew() {
  const { info, quit } = useApp();
  const { t, rich } = useI18n();
  const [quitting, setQuitting] = useState(false);
  const tooNew = info.tooNew;
  const needs = tooNew?.requiredVersion ? t("app.tooNew.needsVersion", { version: tooNew.requiredVersion }) : t("app.tooNew.needsNewer");
  return (
    <main className="auth-page">
      <div className="auth-brand">
        <Brand />
        <VaultSwitcher unlocked={false} />
      </div>
      <section className="card auth-card message-card message-error" aria-labelledby="too-new-title">
        <div className="message-icon">
          <AlertIcon />
        </div>
        <h1 id="too-new-title">
          {rich("app.tooNew.title", { vault: <span className="vault-name">{info.vault.name}</span>, needs })}
        </h1>
        <p>
          {tooNew ? t("app.tooNew.textWithFormat", { format: String(tooNew.format) }) : t("app.tooNew.text")}{" "}
          <strong>{t("app.tooNew.nothingChanged")}</strong>
        </p>
        <p className="muted">
          {rich("app.tooNew.install", {
            needs,
            link: (
              <a className="link" href={LATEST_RELEASE_URL} target="_blank" rel="noopener noreferrer">
                {t("app.tooNew.latestRelease")}
                <span className="visually-hidden">{t("common.opensInNewTab")}</span>
              </a>
            ),
          })}
        </p>
        <div className="auth-footer">
          <button type="button" className="button button-ghost button-sm" onClick={() => setQuitting(true)}>
            <PowerIcon /> {t("app.quit.button")}
          </button>
        </div>
      </section>
      {quitting ? (
        <ConfirmDialog title={t("app.quit.title")} confirmLabel={t("app.quit.confirm")} onClose={() => setQuitting(false)} onConfirm={quit}>
          <p>{t("app.quit.text")}</p>
        </ConfirmDialog>
      ) : null}
      <AuthFooter version={info.version} />
    </main>
  );
}
