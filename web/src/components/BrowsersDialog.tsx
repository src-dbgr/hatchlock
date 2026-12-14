import { useCallback, useEffect, useId, useRef, useState } from "react";
import { api, isReadOnlyRefusal } from "../api/client";
import { codedText, codedTexts, noticeText } from "../api/serverMessages";
import type { BrowserHostStatus, BrowserHostsReport, BrowsersInfo } from "../api/types";
import { useApp } from "../context";
import { formatDate } from "../lib/format";
import { formatDateTime, t, useI18n, type MessageKey } from "../i18n";
import { Dialog } from "./Dialog";
import { AlertIcon } from "./Icons";
import { writeTitle } from "./ReadOnly";

const WHAT = {
  password: "security.browsers.activity.what.password",
  totp: "security.browsers.activity.what.totp",
  copiedCode: "security.browsers.activity.what.copiedCode",
  copiedPassword: "security.browsers.activity.what.copiedPassword",
  copiedUsername: "security.browsers.activity.what.copiedUsername",
  card: "security.browsers.activity.what.card",
  identity: "security.browsers.activity.what.identity",
  saved: "security.browsers.activity.what.saved",
  updated: "security.browsers.activity.what.updated",
  unchanged: "security.browsers.activity.what.unchanged",
  generated: "security.browsers.activity.what.generated",
  regenerated: "security.browsers.activity.what.regenerated",
  picked: "security.browsers.activity.what.picked",
  websiteAdded: "security.browsers.activity.what.websiteAdded",
  pickCancelled: "security.browsers.activity.what.pickCancelled",
  pickExpired: "security.browsers.activity.what.pickExpired",
  pickRefused: "security.browsers.activity.what.pickRefused",
} as const satisfies Record<string, MessageKey>;

/** A picker that ended without a choice (concept 5.6): no login to name, only the page. */
const PICKS = new Set(["pickCancelled", "pickExpired", "pickRefused"]);

/**
 * What a browser saved or generated (concept 9), and a login chosen in the app for a page with the website added
 * to it (concept 5.6): shown with a line of their own.
 */
const WRITES = new Set(["saved", "updated", "unchanged", "generated", "regenerated", "picked", "websiteAdded"]);

/** What a browser got, in words; an unknown kind as it came. */
function whatLabel(what: string): string {
  const key = (WHAT as Partial<Record<string, (typeof WHAT)[keyof typeof WHAT]>>)[what];
  return key === undefined ? what : t(key);
}

const HOST_STATE = {
  NOT_FOUND: "security.browsers.hosts.state.NOT_FOUND",
  NOT_SET_UP: "security.browsers.hosts.state.NOT_SET_UP",
  SET_UP: "security.browsers.hosts.state.SET_UP",
  DEVELOPMENT: "security.browsers.hosts.state.DEVELOPMENT",
  OTHER: "security.browsers.hosts.state.OTHER",
} as const satisfies Record<BrowserHostStatus["state"], MessageKey>;

function dateTime(iso: string): string {
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? "" : formatDateTime(date, { dateStyle: "medium", timeStyle: "short" });
}

/**
 * The "Browsers" area (docs/concepts/browser-extension.md 4.1, 5.2, 10.2): the browser connection of this
 * installation (Set up browsers, per browser of the user); the browser profiles paired with this computer (for all
 * its vaults), with their last use to the day and Remove; this vault's setting "No browser access"; and Browser
 * activity, the last secrets released to browsers (kept in memory until the app quits).
 */
export function BrowsersDialog({ onClose }: { onClose: () => void }) {
  const { info, notify, handleError, refreshInfo } = useApp();
  const { rich } = useI18n();
  const [data, setData] = useState<BrowsersInfo | null>(null);
  const [hosts, setHosts] = useState<BrowserHostsReport | null>(null);
  const [busy, setBusy] = useState(false);
  const accessId = useId();
  const accessHint = useId();
  const readOnlyTitle = writeTitle(info);

  // the latest callbacks, so that loading does not start again whenever the vault screen renders
  const callbacks = useRef({ onClose, handleError });
  callbacks.current = { onClose, handleError };
  const load = useCallback(async () => {
    try {
      const [browsers, registration] = await Promise.all([api.browsers(), api.browserHosts()]);
      setData(browsers);
      setHosts(registration);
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
      notify(t("security.browsers.pairings.removed", { label }), "success");
    });

  const setWrite = (id: string, write: boolean) =>
    run(async () => {
      await api.setPairingWrite(id, write);
    });

  const setIdentities = (id: string, identities: boolean) =>
    run(async () => {
      await api.setPairingIdentities(id, identities);
    });

  const removeAll = () =>
    run(async () => {
      const removed = await api.removeAllPairings();
      notify(t("security.browsers.pairings.removedAll", { count: removed }), "success");
    });

  const changeHosts = (action: () => Promise<BrowserHostsReport>) =>
    run(async () => {
      const report = await action();
      const refusal = codedText(report.refusalDetail, report.refusal);
      const changes = codedTexts(report.changeDetails, report.changes);
      if (changes.length > 0) notify(changes.join(" · "), refusal === null ? "success" : "error");
      else if (refusal !== null) notify(refusal, "error");
    });

  const setAccess = (noAccess: boolean) =>
    run(async () => {
      await api.setBrowserAccess(!noAccess);
    });

  return (
    <Dialog
      title={t("security.browsers.title")}
      onClose={onClose}
      busy={busy}
      description={t("security.browsers.description")}
    >
      {data === null ? (
        <p className="loading-line" role="status">
          <span className="spinner" aria-hidden="true" /> {t("security.browsers.loading")}
        </p>
      ) : (
        <div className="browsers">
          {!data.available ? (
            <p className="warning" role="status">
              <AlertIcon /> <span>{codedText(data.unavailableDetail, data.unavailable) ?? t("security.browsers.unavailable")}</span>
            </p>
          ) : null}

          {hosts !== null ? (
            <section aria-labelledby={`${accessId}-hosts`}>
              <h3 id={`${accessId}-hosts`}>{t("security.browsers.hosts.heading")}</h3>
              <p className="field-hint">
                {t("security.browsers.hosts.hint")}
              </p>
              {hosts.notice !== null ? (
                <p className="warning" role="status">
                  <AlertIcon />{" "}
                  <span>
                    {hosts.noticeDetails !== undefined && hosts.noticeDetails.length > 0
                      ? [...hosts.noticeDetails.map(noticeText), t("security.browsers.hosts.noticeAdvice")].join(" ")
                      : hosts.notice}
                  </span>
                </p>
              ) : null}
              {hosts.refusal !== null ? (
                <p className="warning">
                  <AlertIcon /> <span>{codedText(hosts.refusalDetail, hosts.refusal)}</span>
                </p>
              ) : null}
              {hosts.browsers.some((b) => b.state !== "NOT_FOUND") ? (
                <ul className="browser-hosts small">
                  {hosts.browsers
                    .filter((b) => b.state !== "NOT_FOUND")
                    .map((b) => (
                      <li key={b.browser}>
                        <strong>{b.browser}</strong> <span className="muted">· {t(HOST_STATE[b.state])}</span>
                        {b.state === "OTHER" && b.relay !== null ? <div className="small mono">{b.relay}</div> : null}
                      </li>
                    ))}
                </ul>
              ) : (
                <p className="small muted">{t("security.browsers.hosts.none")}</p>
              )}
              <div className="browser-host-actions">
                <button
                  type="button"
                  className="button button-sm"
                  onClick={() => void changeHosts(api.setUpBrowserHosts)}
                  disabled={busy || hosts.refusal !== null}
                >
                  {t("security.browsers.hosts.setUp")}
                </button>
                {hosts.browsers.some((b) => b.state === "SET_UP" || b.state === "DEVELOPMENT" || b.state === "OTHER") ? (
                  <button
                    type="button"
                    className="button button-sm button-danger-ghost"
                    onClick={() => void changeHosts(api.removeBrowserHosts)}
                    disabled={busy}
                  >
                    {t("security.browsers.hosts.remove")}
                  </button>
                ) : null}
              </div>
            </section>
          ) : null}

          <section aria-labelledby={`${accessId}-title`}>
            <h3 id={`${accessId}-title`}>{t("security.browsers.vault.heading")}</h3>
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
                {t("security.browsers.vault.noAccess")}
              </label>
            </div>
            <p id={accessHint} className="field-hint">
              {t("security.browsers.vault.noAccessHint", { vault: info.vault.name })}
            </p>
          </section>

          <section aria-labelledby={`${accessId}-pairings`}>
            <h3 id={`${accessId}-pairings`}>{t("security.browsers.pairings.heading")}</h3>
            {data.pairings.length === 0 ? (
              <p className="small muted">
                {t("security.browsers.pairings.none")}
              </p>
            ) : (
              <ul className="browser-pairings">
                {data.pairings.map((p) => (
                  <li key={p.id}>
                    <div>
                      <strong>{p.label}</strong> <span className="muted">· {p.browser}</span>
                      <div className="small muted">
                        {t("security.browsers.pairings.dates", { created: formatDate(p.created), lastUsed: formatDate(p.lastUsed) })}
                      </div>
                      <div className="small mono browser-caller">{p.caller}</div>
                      <label className="check-label small">
                        <input
                          type="checkbox"
                          checked={p.write}
                          disabled={busy}
                          onChange={(e) => void setWrite(p.id, e.target.checked)}
                          aria-label={t("security.browsers.pairings.writeLabel", { label: p.label, browser: p.browser })}
                        />
                        {t("security.browsers.pairings.write")}
                      </label>
                      <label className="check-label small">
                        <input
                          type="checkbox"
                          checked={p.identities}
                          disabled={busy}
                          onChange={(e) => void setIdentities(p.id, e.target.checked)}
                          aria-label={t("security.browsers.pairings.identitiesLabel", { label: p.label, browser: p.browser })}
                        />
                        {t("security.browsers.pairings.identities")}
                      </label>
                    </div>
                    <button
                      type="button"
                      className="button button-sm button-danger-ghost"
                      onClick={() => void remove(p.id, p.label)}
                      disabled={busy}
                      aria-label={t("security.browsers.pairings.removeLabel", { label: p.label, browser: p.browser })}
                    >
                      {t("common.remove")}
                    </button>
                  </li>
                ))}
              </ul>
            )}
            {data.pairings.length > 0 ? (
              <p className="field-hint">{t("security.browsers.pairings.writeHint")}</p>
            ) : null}
            {data.pairings.length > 1 ? (
              <button type="button" className="button button-sm button-danger-ghost" onClick={() => void removeAll()} disabled={busy}>
                {t("security.browsers.pairings.removeAll")}
              </button>
            ) : null}
          </section>

          <section aria-labelledby={`${accessId}-activity`}>
            <h3 id={`${accessId}-activity`}>{t("security.browsers.activity.heading")}</h3>
            {data.activity.length === 0 ? (
              <p className="small muted">{t("security.browsers.activity.none")}</p>
            ) : (
              <ul className="browser-activity small">
                {data.activity.map((a, i) => (
                  <li key={`${a.time}-${i}`}>
                    {PICKS.has(a.what)
                      ? rich("security.browsers.activity.pickLine", {
                          time: <time dateTime={a.time}>{dateTime(a.time)}</time>,
                          browser: a.browser,
                          label: a.label,
                          what: whatLabel(a.what),
                          host: a.host,
                        })
                      : rich(WRITES.has(a.what) ? "security.browsers.activity.writeLine" : "security.browsers.activity.line", {
                          time: <time dateTime={a.time}>{dateTime(a.time)}</time>,
                          browser: a.browser,
                          label: a.label,
                          what: whatLabel(a.what),
                          entry: a.entry,
                          host: a.host,
                        })}
                  </li>
                ))}
              </ul>
            )}
          </section>

          <div className="dialog-actions">
            <button type="button" className="button" onClick={onClose} data-autofocus>
              {t("common.close")}
            </button>
          </div>
        </div>
      )}
    </Dialog>
  );
}
