import { useCallback, useEffect, useId, useRef, useState } from "react";
import { api, isReadOnlyRefusal } from "../api/client";
import type { BrowsersInfo } from "../api/types";
import { useApp } from "../context";
import { formatDate } from "../lib/format";
import { Dialog } from "./Dialog";
import { AlertIcon } from "./Icons";
import { writeTitle } from "./ReadOnly";

const WHAT: Record<string, string> = {
  password: "password",
  totp: "one-time code",
  copiedCode: "one-time code, copied",
};

function dateTime(iso: string): string {
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? "" : date.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

/**
 * The "Browsers" area (docs/concepts/browser-extension.md 4.1, 5.2): the browser profiles paired with this
 * computer (for all its vaults), with their last use to the day and Remove; this vault's setting "No browser
 * access"; and Browser activity, the last secrets released to browsers (kept in memory until the app quits).
 */
export function BrowsersDialog({ onClose }: { onClose: () => void }) {
  const { info, notify, handleError, refreshInfo } = useApp();
  const [data, setData] = useState<BrowsersInfo | null>(null);
  const [busy, setBusy] = useState(false);
  const accessId = useId();
  const accessHint = useId();
  const readOnlyTitle = writeTitle(info);

  // the latest callbacks, so that loading does not start again whenever the vault screen renders
  const callbacks = useRef({ onClose, handleError });
  callbacks.current = { onClose, handleError };
  const load = useCallback(async () => {
    try {
      setData(await api.browsers());
    } catch (err) {
      callbacks.current.onClose();
      callbacks.current.handleError(err);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const run = async (action: () => Promise<void>) => {
    setBusy(true);
    try {
      await action();
    } catch (err) {
      if (isReadOnlyRefusal(err)) notify(err.message, "error");
      else handleError(err);
    } finally {
      setBusy(false);
      await load();
      await refreshInfo();
    }
  };

  const remove = (id: string, label: string) =>
    run(async () => {
      await api.removePairing(id);
      notify(`“${label}” is no longer connected. Its open sessions end at their next request.`, "success");
    });

  const removeAll = () =>
    run(async () => {
      const removed = await api.removeAllPairings();
      notify(removed === 1 ? "1 browser pairing removed." : `${removed} browser pairings removed.`, "success");
    });

  const setAccess = (noAccess: boolean) =>
    run(async () => {
      await api.setBrowserAccess(!noAccess);
    });

  return (
    <Dialog
      title="Browsers"
      onClose={onClose}
      busy={busy}
      description="The Hatchlock browser extension fills logins from the vault that is unlocked here. Each browser profile is paired once, in this app, for all vaults on this computer."
    >
      {data === null ? (
        <p className="loading-line" role="status">
          <span className="spinner" aria-hidden="true" /> Loading…
        </p>
      ) : (
        <div className="browsers">
          {!data.available ? (
            <p className="warning" role="status">
              <AlertIcon /> <span>{data.unavailable ?? "The browser connection is not running."}</span>
            </p>
          ) : null}

          <section aria-labelledby={`${accessId}-title`}>
            <h3 id={`${accessId}-title`}>This vault</h3>
            <div className="field check-field">
              <label htmlFor={accessId} className="check-label">
                <input
                  id={accessId}
                  type="checkbox"
                  checked={!data.browserAccess}
                  disabled={busy || info.readOnly !== null}
                  title={readOnlyTitle}
                  aria-describedby={accessHint}
                  onChange={(e) => void setAccess(e.target.checked)}
                />
                No browser access
              </label>
            </div>
            <p id={accessHint} className="field-hint">
              Browsers get nothing from “{info.vault.name}”, whichever pairing asks. Use it for a vault that holds only
              one-time codes or other things a browser should never see.
            </p>
          </section>

          <section aria-labelledby={`${accessId}-pairings`}>
            <h3 id={`${accessId}-pairings`}>Paired browsers</h3>
            {data.pairings.length === 0 ? (
              <p className="small muted">
                No browser is paired. Install the Hatchlock extension and choose “Connect to Hatchlock”; the code to type
                appears here.
              </p>
            ) : (
              <ul className="browser-pairings">
                {data.pairings.map((p) => (
                  <li key={p.id}>
                    <div>
                      <strong>{p.label}</strong> <span className="muted">· {p.browser}</span>
                      <div className="small muted">
                        Paired {formatDate(p.created)}, last used {formatDate(p.lastUsed)}
                      </div>
                      <div className="small mono browser-caller">{p.caller}</div>
                    </div>
                    <button
                      type="button"
                      className="button button-sm button-danger-ghost"
                      onClick={() => void remove(p.id, p.label)}
                      disabled={busy}
                      aria-label={`Remove ${p.label} (${p.browser})`}
                    >
                      Remove
                    </button>
                  </li>
                ))}
              </ul>
            )}
            {data.pairings.length > 1 ? (
              <button type="button" className="button button-sm button-danger-ghost" onClick={() => void removeAll()} disabled={busy}>
                Remove all browser pairings
              </button>
            ) : null}
          </section>

          <section aria-labelledby={`${accessId}-activity`}>
            <h3 id={`${accessId}-activity`}>Browser activity</h3>
            {data.activity.length === 0 ? (
              <p className="small muted">Nothing yet. Passwords and codes sent to browsers appear here until the app quits.</p>
            ) : (
              <ul className="browser-activity small">
                {data.activity.map((a, i) => (
                  <li key={`${a.time}-${i}`}>
                    <time dateTime={a.time}>{dateTime(a.time)}</time> · {a.browser} (“{a.label}”) · {WHAT[a.what] ?? a.what} of “
                    {a.entry}” on {a.host}
                  </li>
                ))}
              </ul>
            )}
          </section>

          <div className="dialog-actions">
            <button type="button" className="button" onClick={onClose} data-autofocus>
              Close
            </button>
          </div>
        </div>
      )}
    </Dialog>
  );
}
