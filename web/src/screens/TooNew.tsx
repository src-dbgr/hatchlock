import { useState } from "react";
import { AuthFooter, LATEST_RELEASE_URL } from "../components/AppVersion";
import { Brand } from "../components/Brand";
import { ConfirmDialog } from "../components/Dialog";
import { AlertIcon, PowerIcon } from "../components/Icons";
import { VaultSwitcher } from "../components/VaultSwitcher";
import { useApp } from "../context";

/**
 * The open vault was written by a newer Hatchlock (state TOO_NEW, docs/API.md): nothing in it
 * can be read here and nothing was changed. The user can install the newer version, switch to
 * another vault, or quit.
 */
export function TooNew() {
  const { info, quit } = useApp();
  const [quitting, setQuitting] = useState(false);
  const tooNew = info.tooNew;
  const needs = tooNew?.requiredVersion ? `Hatchlock ${tooNew.requiredVersion} or newer` : "a newer Hatchlock";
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
          <span className="vault-name">{info.vault.name}</span> needs {needs}
        </h1>
        <p>
          This vault was created or updated by a newer version of Hatchlock
          {tooNew ? ` (vault format ${tooNew.format})` : ""}. This version cannot open it.{" "}
          <strong>Nothing was changed.</strong>
        </p>
        <p className="muted">
          Install {needs} to open it:{" "}
          <a className="link" href={LATEST_RELEASE_URL} target="_blank" rel="noopener noreferrer">
            latest release<span className="visually-hidden"> (opens in a new tab)</span>
          </a>
          . Your other vaults are not affected: switch to one, or start a new vault, in the vault menu above.
        </p>
        {tooNew && tooNew.backups.length > 0 ? (
          <div>
            <p className="muted">
              Copies from before the update, which this version opens with the master passphrase of that time:
            </p>
            <ul className="mono small">
              {tooNew.backups.map((file) => (
                <li key={file}>{file}</li>
              ))}
            </ul>
            <p className="muted small">
              To use one, take it in under a new name on the command line:{" "}
              <span className="mono">hatch vaults restore &lt;file&gt; &lt;name&gt;</span>
            </p>
          </div>
        ) : null}
        <div className="auth-footer">
          <button type="button" className="button button-ghost button-sm" onClick={() => setQuitting(true)}>
            <PowerIcon /> Quit the app
          </button>
        </div>
      </section>
      {quitting ? (
        <ConfirmDialog title="Quit the app?" confirmLabel="Quit" onClose={() => setQuitting(false)} onConfirm={quit}>
          <p>The app stops. Start it again when you need your passwords.</p>
        </ConfirmDialog>
      ) : null}
      <AuthFooter version={info.version} />
    </main>
  );
}
