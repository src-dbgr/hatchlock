import { useEffect, useRef, useState, type FormEvent } from "react";
import { api, ApiError, hasReason, UNLOCK_FAILURE_MESSAGES, unlockFailure } from "../api/client";
import type { BridgeInfo, BrowserConfirmation, BrowserNotice, PendingPairing } from "../api/types";
import { useApp } from "../context";
import { Dialog } from "./Dialog";
import { FormError } from "./EntryDialogs";
import { AlertIcon, GlobeIcon } from "./Icons";
import { KeyFilePicker, useReEntryKeyFile } from "./KeyFilePicker";
import { PassphraseInput } from "./PassphraseInput";

/** How often an open tab asks for the state while a pairing is pending, and while browsers are connected. */
export const PAIRING_POLL_MS = 2000;
export const SESSION_POLL_MS = 5000;
/** "Allow once" becomes clickable only after the request was shown this long with the tab focused. */
export const ALLOW_DELAY_MS = 1000;

const WHAT: Record<string, string> = {
  password: "password",
  totp: "one-time code",
  copiedCode: "one-time code (copied)",
  username: "username",
};

/** "482 913": the code in two groups, read more easily. */
export function groupedCode(code: string): string {
  return code.length === 6 ? `${code.slice(0, 3)} ${code.slice(3)}` : code;
}

function timeOf(iso: string): string {
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? "" : date.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
}

/**
 * Asks for the state while the bridge needs it (docs/concepts/browser-extension.md 4.1, 5.2): every 2 seconds
 * while a pairing is pending, every 5 seconds while a browser is connected or a request waits (App asks as well
 * whenever the tab becomes visible or gets the focus). Asking for the state is no activity, so this never keeps
 * the vault unlocked.
 */
function useBridgePolling(bridge: BridgeInfo | undefined, refresh: () => Promise<void>) {
  const pending = bridge?.pairing != null;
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
 * the user (Allow once, re-prompt), and the secrets released to browsers until they are marked as seen.
 */
export function BrowserRequests() {
  const { info, refreshInfo } = useApp();
  const bridge = info.bridge;
  useBridgePolling(bridge, refreshInfo);
  if (!bridge) return null;
  const { pairing, confirmations, notices } = bridge;
  if (pairing === null && confirmations.length === 0 && notices.length === 0) return null;
  return (
    <div className="browser-requests">
      {pairing !== null ? <PairingRequest pairing={pairing} browserAccess={bridge.browserAccess} /> : null}
      {confirmations.map((c) => (
        <ConfirmationRequest key={c.id} confirmation={c} />
      ))}
      {notices.length > 0 ? <Notices notices={notices} /> : null}
    </div>
  );
}

function PairingRequest({ pairing, browserAccess }: { pairing: PendingPairing; browserAccess: boolean | null }) {
  const { refreshInfo, handleError } = useApp();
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
        <h2 id="browser-pairing-title">A browser asks to connect</h2>
        <p>
          {pairing.browser} (“{pairing.label}”) asks to connect <strong>for all vaults on this computer</strong> that are
          unlocked while it asks. Extension <code className="mono">{pairing.caller}</code>.
        </p>
        <p className="pairing-code-line">
          Type this code into the browser extension:{" "}
          <output className="pairing-code mono" aria-label={`Code ${pairing.code.split("").join(" ")}`}>
            {groupedCode(pairing.code)}
          </output>
        </p>
        {browserAccess === false ? (
          <p className="small">This vault has “No browser access” turned on: the browser gets nothing from it.</p>
        ) : null}
        <p className="small muted">
          Only if you started this in your browser. The code expires at {timeOf(pairing.expires)}.
        </p>
        <div className="browser-request-actions">
          <button type="button" className="button button-sm" onClick={() => void cancel()} disabled={busy}>
            Cancel
          </button>
        </div>
      </div>
    </section>
  );
}

function ConfirmationRequest({ confirmation: c }: { confirmation: BrowserConfirmation }) {
  const { refreshInfo, handleError, notify } = useApp();
  const ready = useFocusedFor(ALLOW_DELAY_MS);
  const [busy, setBusy] = useState(false);
  const [reEntry, setReEntry] = useState(false);
  const who = `${c.browser} (“${c.label}”)`;

  const act = async (run: () => Promise<void>, done?: string) => {
    setBusy(true);
    try {
      await run();
      if (done) notify(done, "success");
    } catch (err) {
      if (hasReason(err, "TOO_EARLY")) notify("Look at the request for a second before you allow it.", "error");
      else if (!(err instanceof ApiError && err.status === 404)) handleError(err);
    } finally {
      setBusy(false);
      await refreshInfo();
    }
  };

  let text: string;
  if (c.kind === "lookups") {
    text = `The browser ${who} has looked up 200 websites since the vault was unlocked.`;
  } else if (c.kind === "reprompt") {
    text = `The browser ${who} asks for “${c.entry ?? ""}” on ${c.host ?? ""}. This entry asks for your master passphrase first.`;
  } else {
    text = `The browser ${who} asks for the ${WHAT[c.what ?? ""] ?? "secret"} of “${c.entry ?? ""}” on ${c.host ?? ""}.`;
  }
  const limit =
    c.kind === "secret"
      ? c.daily
        ? "It has had 60 passwords and codes today; each further one needs your click here."
        : "It has had 20 passwords and codes since the unlock; each further one needs your click here."
      : null;

  return (
    <section className="browser-request warning" aria-label="Browser request">
      <AlertIcon />
      <div>
        <p>{text}</p>
        {limit !== null ? <p className="small">{limit}</p> : null}
        <div className="browser-request-actions">
          {c.kind === "reprompt" ? (
            <button type="button" className="button button-sm button-primary" onClick={() => setReEntry(true)} disabled={busy}>
              Enter master passphrase…
            </button>
          ) : (
            <button
              type="button"
              className="button button-sm button-primary"
              onClick={() => void act(() => api.allowBrowserRequest(c.id))}
              disabled={busy || !ready}
              title={ready ? undefined : "Available after a second"}
            >
              {c.kind === "lookups" ? "Allow 200 more lookups" : "Allow once"}
            </button>
          )}
          <button type="button" className="button button-sm" onClick={() => void act(() => api.refuseBrowserRequest(c.id))} disabled={busy}>
            Refuse
          </button>
          <button
            type="button"
            className="button button-sm button-danger-ghost"
            onClick={() => void act(() => api.removePairingOfRequest(c.id), "The pairing was removed.")}
            disabled={busy}
          >
            Remove the pairing
          </button>
        </div>
      </div>
      {reEntry ? (
        <GrantDialog
          confirmation={c}
          onClose={() => setReEntry(false)}
          onGranted={() => {
            setReEntry(false);
            notify("Allowed once. Fill the login in the browser again within two minutes.", "success");
            void refreshInfo();
          }}
        />
      ) : null}
    </section>
  );
}

/** The master passphrase for a re-prompt grant: one fill of this entry in that browser on that site. */
function GrantDialog({ confirmation, onClose, onGranted }: { confirmation: BrowserConfirmation; onClose: () => void; onGranted: () => void }) {
  const { handleError } = useApp();
  const masterRef = useRef<HTMLInputElement>(null);
  const keyFile = useReEntryKeyFile();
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
    if (!input) return;
    if (input.value === "") return fail("master", "Enter your master passphrase.");
    setBusy(true);
    setError(null);
    let bytes: Uint8Array | null = null;
    try {
      const read = await keyFile.read();
      if (!read.ok) {
        setBusy(false);
        return fail("keyFile", read.message);
      }
      bytes = read.bytes;
      const sending = api.grantBrowserReprompt(confirmation.id, { master: input.value, keyFile: bytes });
      input.value = "";
      await sending;
      setBusy(false);
      onGranted();
    } catch (err) {
      setBusy(false);
      const failure = unlockFailure(err);
      if (failure === "wrongMaster") fail("master", "The master passphrase is wrong.");
      else if (failure !== null) {
        keyFile.force();
        fail("keyFile", UNLOCK_FAILURE_MESSAGES[failure]);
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
      title="Allow this login in the browser?"
      onClose={onClose}
      busy={busy}
      description={`“${confirmation.entry ?? ""}” on ${confirmation.host ?? ""} for ${confirmation.browser} (“${confirmation.label}”): one fill, within two minutes. Other entries and other websites stay closed to the browser.`}
    >
      <form onSubmit={(e) => void onSubmit(e)} noValidate className="form" aria-busy={busy}>
        <PassphraseInput label="Master passphrase" inputRef={masterRef} disabled={busy} autoFocus invalid={error?.field === "master"} onInput={() => setError(null)} />
        {keyFile.needed ? <KeyFilePicker inputRef={keyFile.inputRef} disabled={busy} invalid={error?.field === "keyFile"} /> : null}
        <FormError message={error?.message ?? null} />
        <div className="dialog-actions">
          <button type="button" className="button" onClick={onClose} disabled={busy}>
            Cancel
          </button>
          <button type="submit" className="button button-primary" disabled={busy}>
            {busy ? <span className="spinner" aria-hidden="true" /> : null}
            {busy ? "Checking…" : "Allow once"}
          </button>
        </div>
      </form>
    </Dialog>
  );
}

function Notices({ notices }: { notices: BrowserNotice[] }) {
  const { refreshInfo, handleError } = useApp();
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
        <h2 id="browser-notices-title">Sent to browsers</h2>
        <ul className="browser-notice-list">
          {notices.map((n) => (
            <li key={n.id}>
              <span>
                <time dateTime={n.time}>{timeOf(n.time)}</time> {n.browser} (“{n.label}”) got the {WHAT[n.what] ?? n.what} of “
                {n.entry}” on {n.host}
              </span>
              <button
                type="button"
                className="button button-ghost button-sm"
                onClick={() => void seen([n.id])}
                disabled={busy}
                aria-label={`Seen: ${n.entry} on ${n.host}`}
              >
                Seen
              </button>
            </li>
          ))}
        </ul>
        {notices.length > 1 ? (
          <div className="browser-request-actions">
            <button type="button" className="button button-sm" onClick={() => void seen(null)} disabled={busy}>
              All seen
            </button>
          </div>
        ) : null}
      </div>
    </section>
  );
}
