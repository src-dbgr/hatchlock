import { useEffect, useId, useMemo, useRef, useState, type FormEvent } from "react";
import { api, ApiError, hasReason, UNLOCK_FAILURE_MESSAGES, unlockFailure } from "../api/client";
import type { BridgeInfo, BrowserConfirmation, BrowserNotice, BrowserPick, Entry, PendingPairing } from "../api/types";
import { compareEntries, filterEntries } from "../lib/search";
import { useApp } from "../context";
import { formatDateTime, t, useI18n, type MessageKey } from "../i18n";
import { Dialog } from "./Dialog";
import { FormError } from "./EntryDialogs";
import { AlertIcon, GlobeIcon } from "./Icons";
import { KeyFilePicker, useReEntryKeyFile } from "./KeyFilePicker";
import { PassphraseInput } from "./PassphraseInput";
import { useReEntryMethod } from "./ReEntryMethod";

/** How often an open tab asks for the state while a pairing is pending, and while browsers are connected. */
export const PAIRING_POLL_MS = 2000;
export const SESSION_POLL_MS = 5000;
/** "Allow once" becomes clickable only after the request was shown this long with the tab focused. */
export const ALLOW_DELAY_MS = 1000;

const WHAT = {
  password: "security.request.what.password",
  totp: "security.request.what.totp",
  copiedCode: "security.request.what.copiedCode",
  copiedPassword: "security.request.what.copiedPassword",
  copiedUsername: "security.request.what.copiedUsername",
  username: "security.request.what.username",
  card: "security.request.what.card",
  identity: "security.request.what.identity",
  saved: "security.request.what.saved",
  websiteAdded: "security.request.what.websiteAdded",
  updated: "security.request.what.updated",
  unchanged: "security.request.what.unchanged",
  generated: "security.request.what.generated",
  regenerated: "security.request.what.regenerated",
} as const satisfies Record<string, MessageKey>;

/** What a browser saved or generated (concept 9): a notice with a line of its own. */
const WRITES = new Set(["saved", "updated", "unchanged", "generated", "regenerated", "websiteAdded"]);

/** The most logins the picker lists at once; a narrower search shows the others. */
export const PICK_LIST_MAX = 50;

/** What a browser asks for or got, in words; an unknown kind as it came (or `fallback` for it). */
function whatLabel(what: string, fallback?: string): string {
  const key = (WHAT as Partial<Record<string, (typeof WHAT)[keyof typeof WHAT]>>)[what];
  return key === undefined ? (fallback ?? what) : t(key);
}

/** "482 913": the code in two groups, read more easily. */
export function groupedCode(code: string): string {
  return code.length === 6 ? `${code.slice(0, 3)} ${code.slice(3)}` : code;
}

function timeOf(iso: string): string {
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? "" : formatDateTime(date, { hour: "2-digit", minute: "2-digit" });
}

/**
 * Asks for the state while the bridge needs it (docs/concepts/browser-extension.md 4.1, 5.2): every 2 seconds
 * while a pairing is pending, every 5 seconds while a browser is connected or a request waits (App asks as well
 * whenever the tab becomes visible or gets the focus). Asking for the state is no activity, so this never keeps
 * the vault unlocked.
 */
function useBridgePolling(bridge: BridgeInfo | undefined, refresh: () => Promise<void>) {
  const pending = bridge?.pairing != null || bridge?.pick != null;
  const busy = (bridge?.sessions ?? 0) > 0 || (bridge?.confirmations.length ?? 0) > 0;
  const every = pending ? PAIRING_POLL_MS : busy ? SESSION_POLL_MS : 0;
  const refreshRef = useRef(refresh);
  refreshRef.current = refresh;
  useEffect(() => {
    if (every === 0) return;
    const timer = window.setInterval(() => {
      if (document.visibilityState !== "hidden") void refreshRef.current();
    }, every);
    return () => window.clearInterval(timer);
  }, [every]);
}

/**
 * Whether the tab has had the focus for `ms` without a break since this component appeared (or the focus came
 * back): a click meant for something else cannot land on a button guarded by it.
 */
function useFocusedFor(ms: number): boolean {
  const [ready, setReady] = useState(false);
  useEffect(() => {
    let timer: number | undefined;
    const restart = () => {
      window.clearTimeout(timer);
      setReady(false);
      if (document.visibilityState !== "hidden" && document.hasFocus()) {
        timer = window.setTimeout(() => setReady(true), ms);
      }
    };
    const stop = () => {
      window.clearTimeout(timer);
      setReady(false);
    };
    restart();
    window.addEventListener("focus", restart);
    window.addEventListener("blur", stop);
    document.addEventListener("visibilitychange", restart);
    return () => {
      window.clearTimeout(timer);
      window.removeEventListener("focus", restart);
      window.removeEventListener("blur", stop);
      document.removeEventListener("visibilitychange", restart);
    };
  }, [ms]);
  return ready;
}

/**
 * What browsers ask for right now, at the top of the vault: a pending pairing with its code, requests that need
 * the user (Allow once, re-prompt), the picker of "Search in Hatchlock" over the vault's logins (`entries`), and
 * the secrets released to browsers until they are marked as seen.
 */
export function BrowserRequests({ entries = null, onEntriesChanged }: { entries?: readonly Entry[] | null; onEntriesChanged?: () => void } = {}) {
  const { info, refreshInfo } = useApp();
  const bridge = info.bridge;
  useBridgePolling(bridge, refreshInfo);
  const pick = bridge?.pick ?? null;
  const pairing = bridge?.pairing ?? null;
  const confirmations = bridge?.confirmations ?? [];
  const notices = bridge?.notices ?? [];
  // The announcer stays in the same place whatever else shows, so that it is never mounted anew.
  return (
    <>
      <RequestAnnouncer pairing={pairing !== null} requests={confirmations.length} />
      {pick !== null ? <PickDialog key={pick.id} pick={pick} entries={entries} onEntriesChanged={onEntriesChanged} /> : null}
      {bridge && (pairing !== null || confirmations.length > 0 || notices.length > 0) ? (
        <div className="browser-requests">
          {pairing !== null ? <PairingRequest pairing={pairing} browserAccess={bridge.browserAccess} /> : null}
          {confirmations.map((c) => (
            <ConfirmationRequest key={c.id} confirmation={c} />
          ))}
          {notices.length > 0 ? <Notices notices={notices} /> : null}
        </div>
      ) : null}
    </>
  );
}

/**
 * Requests appear while the user is elsewhere on the page: a status region that is there from the start says so
 * (WCAG 4.1.3), as a region that appears together with its text is not announced by every screen reader.
 */
function RequestAnnouncer({ pairing, requests }: { pairing: boolean; requests: number }) {
  const { t } = useI18n();
  const lines = [pairing ? t("security.pairing.heading") : null, requests > 0 ? t("security.request.label") : null].filter((l) => l !== null);
  return (
    <p className="sr-only browser-announcer" role="status">
      {lines.join(". ")}
    </p>
  );
}

function PairingRequest({ pairing, browserAccess }: { pairing: PendingPairing; browserAccess: boolean | null }) {
  const { refreshInfo, handleError } = useApp();
  const { rich } = useI18n();
  const [busy, setBusy] = useState(false);
  const cancel = async () => {
    setBusy(true);
    try {
      await api.cancelPairing();
      await refreshInfo();
    } catch (err) {
      handleError(err);
    } finally {
      setBusy(false);
    }
  };
  return (
    <section className="browser-request browser-pairing" aria-labelledby="browser-pairing-title">
      <GlobeIcon />
      <div>
        <h2 id="browser-pairing-title">{t("security.pairing.heading")}</h2>
        <p>
          {rich("security.pairing.text", {
            browser: pairing.browser,
            label: pairing.label,
            scope: <strong>{t("security.pairing.scope")}</strong>,
            caller: <code className="mono">{pairing.caller}</code>,
          })}
        </p>
        <p className="pairing-code-line">
          {t("security.pairing.typeCode")}{" "}
          <output className="pairing-code mono" aria-label={t("security.pairing.codeLabel", { digits: pairing.code.split("").join(" ") })}>
            {groupedCode(pairing.code)}
          </output>
        </p>
        {browserAccess === false ? (
          <p className="small">{t("security.pairing.noAccess")}</p>
        ) : null}
        <p className="small muted">
          {t("security.pairing.expires", { time: timeOf(pairing.expires) })}
        </p>
        <div className="browser-request-actions">
          <button type="button" className="button button-sm" onClick={() => void cancel()} disabled={busy}>
            {t("common.cancel")}
          </button>
        </div>
      </div>
    </section>
  );
}

function ConfirmationRequest({ confirmation: c }: { confirmation: BrowserConfirmation }) {
  const { refreshInfo, handleError, notify } = useApp();
  useI18n();
  const ready = useFocusedFor(ALLOW_DELAY_MS);
  const [busy, setBusy] = useState(false);
  const [reEntry, setReEntry] = useState(false);
  const who = t("security.request.who", { browser: c.browser, label: c.label });

  const act = async (run: () => Promise<void>, done?: string) => {
    setBusy(true);
    try {
      await run();
      if (done) notify(done, "success");
    } catch (err) {
      if (hasReason(err, "TOO_EARLY")) notify(t("security.request.tooEarly"), "error");
      else if (!(err instanceof ApiError && err.status === 404)) handleError(err);
    } finally {
      setBusy(false);
      await refreshInfo();
    }
  };

  let text: string;
  if (c.kind === "lookups") {
    text = t("security.request.lookups", { who });
  } else if (c.kind === "writeScope") {
    text = t("security.request.writeScope", { who });
  } else if (c.kind === "identityScope") {
    text = t("security.request.identityScope", { who });
  } else if (c.kind === "write") {
    const values = { who, host: c.host ?? "", entry: c.entry ?? c.host ?? "" };
    text = c.action === "update"
      ? t(c.what === "generate" ? "security.request.writeGenerateUpdate" : "security.request.writeSaveUpdate", values)
      : t(c.what === "generate" ? "security.request.writeGenerateCreate" : "security.request.writeSaveCreate", values);
  } else if (c.kind === "reprompt") {
    text = t("security.request.reprompt", { who, entry: c.entry ?? "", host: c.host ?? "" });
  } else {
    text = t("security.request.secret", {
      who,
      what: whatLabel(c.what ?? "", t("security.request.what.secret")),
      entry: c.entry ?? "",
      host: c.host ?? "",
    });
  }
  const limit =
    c.kind === "secret" && c.reason === "card"
      ? t("security.request.cardEach")
      : c.kind === "secret"
      ? c.daily
        ? t("security.request.limitDaily")
        : t("security.request.limitUnlock")
      : c.kind === "write"
        ? c.reason === "historyFull"
          ? t("security.request.writeLimitHistory", { entry: c.entry ?? "" })
          : c.reason === "entryDaily"
            ? t("security.request.writeLimitEntry")
            : c.daily
              ? t("security.request.writeLimitDaily")
              : t("security.request.writeLimitUnlock")
        : c.kind === "writeScope"
          ? t("security.request.writeScopeHint")
          : c.kind === "identityScope"
            ? t("security.request.identityScopeHint")
            : null;

  return (
    <section className="browser-request warning" aria-label={t("security.request.label")}>
      <AlertIcon />
      <div>
        <p>{text}</p>
        {limit !== null ? <p className="small">{limit}</p> : null}
        <div className="browser-request-actions">
          {c.kind === "reprompt" ? (
            <button type="button" className="button button-sm button-primary" onClick={() => setReEntry(true)} disabled={busy}>
              {t("security.request.enterMaster")}
            </button>
          ) : (
            <button
              type="button"
              className="button button-sm button-primary"
              onClick={() => void act(() => api.allowBrowserRequest(c.id))}
              disabled={busy || !ready}
              title={ready ? undefined : t("security.request.allowLater")}
            >
              {c.kind === "lookups"
                ? t("security.request.allowLookups")
                : c.kind === "writeScope"
                  ? t("security.request.allowWrite")
                  : c.kind === "identityScope"
                    ? t("security.request.allowIdentities")
                    : t("security.request.allowOnce")}
            </button>
          )}
          <button type="button" className="button button-sm" onClick={() => void act(() => api.refuseBrowserRequest(c.id))} disabled={busy}>
            {t("security.request.refuse")}
          </button>
          <button
            type="button"
            className="button button-sm button-danger-ghost"
            onClick={() => void act(() => api.removePairingOfRequest(c.id), t("security.request.pairingRemoved"))}
            disabled={busy}
          >
            {t("security.request.removePairing")}
          </button>
        </div>
      </div>
      {reEntry ? (
        <GrantDialog
          confirmation={c}
          onClose={() => setReEntry(false)}
          onGranted={() => {
            setReEntry(false);
            notify(t("security.request.allowedOnce"), "success");
            void refreshInfo();
          }}
        />
      ) : null}
    </section>
  );
}

/** A passkey or the master passphrase for a re-prompt grant: one fill of this entry in that browser on that site. */
function GrantDialog({ confirmation, onClose, onGranted }: { confirmation: BrowserConfirmation; onClose: () => void; onGranted: () => void }) {
  const { handleError } = useApp();
  useI18n();
  const masterRef = useRef<HTMLInputElement>(null);
  const keyFile = useReEntryKeyFile();
  const via = useReEntryMethod();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<{ field: "master" | "keyFile"; message: string } | null>(null);

  const fail = (field: "master" | "keyFile", message: string) => {
    setError({ field, message });
    const target = field === "keyFile" ? keyFile.inputRef : masterRef;
    window.setTimeout(() => target.current?.focus(), 0);
  };

  const onSubmit = async (e: FormEvent) => {
    e.preventDefault();
    const input = masterRef.current;
    if (!via.passkey && (input?.value ?? "") === "") return fail("master", t("security.grant.enterMaster"));
    setBusy(true);
    setError(null);
    let bytes: Uint8Array | null = null;
    try {
      if (via.passkey || input === null) {
        await api.grantBrowserReprompt(confirmation.id, await via.ask());
      } else {
        const read = await keyFile.read();
        if (!read.ok) {
          setBusy(false);
          return fail("keyFile", read.message);
        }
        bytes = read.bytes;
        const sending = api.grantBrowserReprompt(confirmation.id, { master: input.value, keyFile: bytes });
        input.value = "";
        await sending;
      }
      setBusy(false);
      onGranted();
    } catch (err) {
      setBusy(false);
      const failure = unlockFailure(err);
      if (failure === "wrongMaster") fail("master", t("security.error.wrongMaster"));
      else if (failure !== null) {
        keyFile.force();
        fail("keyFile", UNLOCK_FAILURE_MESSAGES[failure]);
      } else if (via.passkey && err instanceof ApiError && err.kind === "invalid" && err.status !== 404) {
        fail("master", err.message); // the passkey was not confirmed or not accepted: the request still waits
      } else {
        onClose();
        handleError(err);
      }
    } finally {
      bytes?.fill(0);
    }
  };

  return (
    <Dialog
      title={t("security.grant.title")}
      onClose={onClose}
      busy={busy}
      description={t("security.grant.description", {
        entry: confirmation.entry ?? "",
        host: confirmation.host ?? "",
        browser: confirmation.browser,
        label: confirmation.label,
      })}
    >
      <form onSubmit={(e) => void onSubmit(e)} noValidate className="form" aria-busy={busy}>
        {via.choice}
        {via.passkey ? null : (
          <>
            <PassphraseInput label={t("security.grant.master")} inputRef={masterRef} disabled={busy} autoFocus invalid={error?.field === "master"} onInput={() => setError(null)} />
            {keyFile.needed ? <KeyFilePicker inputRef={keyFile.inputRef} disabled={busy} invalid={error?.field === "keyFile"} /> : null}
          </>
        )}
        <FormError message={error?.message ?? null} />
        <div className="dialog-actions">
          <button type="button" className="button" onClick={onClose} disabled={busy}>
            {t("common.cancel")}
          </button>
          <button type="submit" className="button button-primary" disabled={busy}>
            {busy ? <span className="spinner" aria-hidden="true" /> : null}
            {busy ? t("security.grant.checking") : t("security.request.allowOnce")}
          </button>
        </div>
      </form>
    </Dialog>
  );
}

/**
 * "Search in Hatchlock" (docs/concepts/browser-extension.md 5.6): a browser's page has no login, and the user asked
 * there to choose one here. The search runs in this tab over the logins it has; only the one login chosen reaches
 * the browser, for that page, for one fill. Closing the dialog sends nothing.
 */
function PickDialog({ pick, entries, onEntriesChanged }: { pick: BrowserPick; entries: readonly Entry[] | null; onEntriesChanged: (() => void) | undefined }) {
  const { info, refreshInfo, handleError, notify } = useApp();
  const { rich } = useI18n();
  const ready = useFocusedFor(ALLOW_DELAY_MS);
  const searchId = useId();
  const listId = useId();
  const websiteHint = useId();
  const readOnly = info.readOnly !== null;
  const [query, setQuery] = useState("");
  const [chosen, setChosen] = useState<string | null>(null);
  // off for every page: adding a website is a decision of its own (concept 5.6)
  const [addWebsite, setAddWebsite] = useState(false);
  const [otherSite, setOtherSite] = useState(false);
  const otherSiteId = useId();
  /** The sites of the selected login's saved websites, from the app (Public Suffix List), and whether the page is one. */
  const [sites, setSites] = useState<{ entry: string; sites: string[]; related: boolean } | null>(null);
  const [busy, setBusy] = useState(false);

  const logins = useMemo(() => (entries ?? []).filter((e) => e.entryKind === "login"), [entries]);
  const found = useMemo(() => filterEntries(logins, query).sort(compareEntries), [logins, query]);
  const shown = found.slice(0, PICK_LIST_MAX);
  const chosenEntry = logins.find((e) => e.id === chosen) ?? null;
  const siteInfo = sites !== null && sites.entry === chosen ? sites : null;
  const needsYes = addWebsite && !readOnly && siteInfo !== null && !siteInfo.related;
  const blocked = chosenEntry === null || !ready || busy || (addWebsite && !readOnly && siteInfo === null) || (needsYes && !otherSite);

  useEffect(() => {
    if (chosen === null) return;
    let live = true;
    setOtherSite(false);
    api
      .pickSites(pick.id, chosen)
      .then((found) => {
        if (live) setSites({ entry: chosen, ...found });
      })
      .catch(() => {
        if (live) setSites(null);
      });
    return () => {
      live = false;
    };
  }, [chosen, pick.id]);

  const cancel = async () => {
    setBusy(true);
    try {
      await api.cancelPick(pick.id);
    } catch (err) {
      if (!(err instanceof ApiError && err.status === 404)) handleError(err);
    } finally {
      setBusy(false);
      await refreshInfo();
    }
  };

  const choose = async (e: FormEvent) => {
    e.preventDefault();
    if (chosenEntry === null || blocked) return;
    setBusy(true);
    const website = addWebsite && !readOnly;
    try {
      await api.choosePick(pick.id, chosenEntry.id, website, website && otherSite);
      notify(t("security.pick.done", { entry: chosenEntry.site, host: pick.host }), "success");
      if (website) onEntriesChanged?.();
    } catch (err) {
      if (hasReason(err, "TOO_EARLY")) notify(t("security.request.tooEarly"), "error");
      else if (err instanceof ApiError && err.status === 404) notify(t("security.pick.gone"), "info");
      else handleError(err);
    } finally {
      setBusy(false);
      await refreshInfo();
    }
  };

  return (
    <Dialog
      title={t("security.pick.title")}
      onClose={() => void cancel()}
      busy={busy}
      description={rich("security.pick.description", {
        who: t("security.request.who", { browser: pick.browser, label: pick.label }),
        origin: <strong className="pick-origin mono">{pick.origin}</strong>,
      })}
    >
      <form onSubmit={(e) => void choose(e)} noValidate className="form pick-form" aria-busy={busy}>
        {!pick.secure ? <p className="warning small">{t("security.pick.http")}</p> : null}
        {pick.lookalike !== null ? <p className="warning small">{t("security.pick.lookalike", { site: pick.lookalike })}</p> : null}
        <div className="field">
          <label htmlFor={searchId}>{t("security.pick.search")}</label>
          <input
            id={searchId}
            type="search"
            value={query}
            autoComplete="off"
            spellCheck={false}
            data-autofocus
            aria-controls={listId}
            onChange={(e) => setQuery(e.target.value)}
          />
        </div>
        <fieldset className="pick-list" id={listId}>
          <legend>{t("security.pick.logins")}</legend>
          {shown.length === 0 ? (
            <p className="small muted">{entries === null ? t("security.pick.loading") : t("security.pick.none")}</p>
          ) : (
            <ul>
              {shown.map((entry) => (
                <li key={entry.id}>
                  <label className="check-label">
                    <input type="radio" name="pick-entry" value={entry.id} checked={chosen === entry.id} onChange={() => setChosen(entry.id)} disabled={busy} />
                    <span>
                      <span className="pick-title">{entry.site === "" ? t("security.pick.noTitle") : entry.site}</span>
                      {entry.username !== "" ? <span className="small muted"> · {entry.username}</span> : null}
                      {entry.url !== "" ? <span className="small muted mono"> · {entry.url}</span> : null}
                    </span>
                  </label>
                </li>
              ))}
            </ul>
          )}
          {found.length > shown.length ? (
            <p className="small muted" role="status">
              {t("security.pick.more", { count: found.length - shown.length })}
            </p>
          ) : null}
        </fieldset>
        <div className="field check-field">
          <label className="check-label">
            <input
              type="checkbox"
              checked={addWebsite && !readOnly}
              disabled={busy || readOnly}
              aria-describedby={websiteHint}
              onChange={(e) => setAddWebsite(e.target.checked)}
            />
            {t("security.pick.addWebsite")}
          </label>
        </div>
        <p id={websiteHint} className="field-hint">
          {readOnly ? t("security.pick.addWebsiteReadOnly") : t("security.pick.addWebsiteHint", { origin: pick.origin })}
        </p>
        {chosenEntry !== null && siteInfo !== null ? (
          <p className="small" data-testid="pick-sites">
            {siteInfo.sites.length === 0
              ? t("security.pick.noSites", { entry: chosenEntry.site })
              : t("security.pick.sites", { entry: chosenEntry.site, sites: siteInfo.sites.join(", ") })}
          </p>
        ) : null}
        {needsYes && chosenEntry !== null ? (
          <div className="warning small" role="alert">
            <p>{t("security.pick.otherSite", { entry: chosenEntry.site })}</p>
            <label className="check-label" htmlFor={otherSiteId}>
              <input id={otherSiteId} type="checkbox" checked={otherSite} disabled={busy} onChange={(e) => setOtherSite(e.target.checked)} />
              {t("security.pick.otherSiteConfirm", { entry: chosenEntry.site, host: pick.host })}
            </label>
          </div>
        ) : null}
        <p className="small muted">{t("security.pick.once")}</p>
        <div className="dialog-actions">
          <button type="button" className="button" onClick={() => void cancel()} disabled={busy}>
            {t("common.cancel")}
          </button>
          <button
            type="submit"
            className="button button-primary"
            aria-disabled={blocked}
            disabled={busy}
            title={ready ? undefined : t("security.request.allowLater")}
          >
            {t("security.pick.use")}
          </button>
        </div>
      </form>
    </Dialog>
  );
}

function Notices({ notices }: { notices: BrowserNotice[] }) {
  const { refreshInfo, handleError } = useApp();
  const { rich } = useI18n();
  const [busy, setBusy] = useState(false);
  const seen = async (ids: string[] | null) => {
    setBusy(true);
    try {
      await api.seenNotices(ids);
      await refreshInfo();
    } catch (err) {
      handleError(err);
    } finally {
      setBusy(false);
    }
  };
  return (
    <section className="browser-request browser-notices" aria-labelledby="browser-notices-title">
      <GlobeIcon />
      <div>
        <h2 id="browser-notices-title">{t("security.notices.heading")}</h2>
        <ul className="browser-notice-list">
          {notices.map((n) => (
            <li key={n.id}>
              <span>
                {rich(WRITES.has(n.what) ? "security.notices.writeLine" : "security.notices.line", {
                  time: <time dateTime={n.time}>{timeOf(n.time)}</time>,
                  browser: n.browser,
                  label: n.label,
                  what: whatLabel(n.what),
                  entry: n.entry,
                  host: n.host,
                })}
              </span>
              <button
                type="button"
                className="button button-ghost button-sm"
                onClick={() => void seen([n.id])}
                disabled={busy}
                aria-label={t("security.notices.seenLabel", { entry: n.entry, host: n.host })}
              >
                {t("security.notices.seen")}
              </button>
            </li>
          ))}
        </ul>
        {notices.length > 1 ? (
          <div className="browser-request-actions">
            <button type="button" className="button button-sm" onClick={() => void seen(null)} disabled={busy}>
              {t("security.notices.allSeen")}
            </button>
          </div>
        ) : null}
      </div>
    </section>
  );
}
