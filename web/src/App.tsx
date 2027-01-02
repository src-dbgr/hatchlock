import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { api, ApiError, forgetProof, isFatal, setSessionToken } from "./api/client";
import type { StateInfo } from "./api/types";
import { JoinRunningDialog, joinRuns } from "./components/JoinVaultDialog";
import { OtherRekeyOutcome } from "./components/OtherRekeyView";
import { AlertIcon, PowerIcon } from "./components/Icons";
import { ToastRegion, useToasts } from "./components/Toasts";
import { AppContext, type AppServices, type WatchedRekey } from "./context";
import { browserClipboardEnv, createSecretClipboard } from "./lib/clipboard";
import { useI18n } from "./i18n";
import { awayNotice, lockedMessage } from "./lib/format";
import { RepromptCancelled } from "./lib/reprompt";
import { forgetToken, goneReason, leaveAfterStop, RETRY_DELAY_MS, type GoneReason } from "./lib/stopped";
import { loadRekeyRecords, renamedRecord, saveRekeyRecords, withEvent, type RekeyEvent } from "./lib/rekeyRecord";
import { TOKEN_KEY, bootstrapToken, browserTokenEnv, tokenFromHash } from "./lib/token";
import { CreateVault } from "./screens/CreateVault";
import { LoadingScreen, MessageScreen } from "./screens/MessageScreen";
import { Recover } from "./screens/Recover";
import { TooNew } from "./screens/TooNew";
import { Unlock } from "./screens/Unlock";
import { Vault } from "./screens/Vault";

/**
 * Why this tab cannot go on: its session is invalid, the app is shutting down, it is not running,
 * or something else answers at its address (no page proof, lib/instanceProof).
 */
type FatalReason = "session" | GoneReason;

/** After these the tab leaves its address for about:blank (lib/stopped): the app ended, or someone else answers there. */
const LEAVES: readonly FatalReason[] = ["shutdown", "unverified"];

type Screen =
  | { kind: "loading" }
  | { kind: "noToken" }
  | { kind: "fatal"; reason: FatalReason }
  | { kind: "closed" }
  | { kind: "create" }
  | { kind: "locked"; notice: string | null }
  | { kind: "tooNew" }
  | { kind: "vault" }
  /** The user locked, the server has not confirmed it yet; `failed` after a try that did not work. */
  | { kind: "locking"; failed: boolean }
  | { kind: "recover"; interrupted: boolean };

/** Reads the token (hash → sessionStorage, hash stripped) and hands it to the API client. */
function adoptToken(): string | null {
  const token = bootstrapToken(browserTokenEnv());
  setSessionToken(token);
  return token;
}

function screenFor(info: StateInfo, notice: string | null = null): Screen {
  switch (info.state) {
    case "UNINITIALIZED":
      return { kind: "create" };
    case "LOCKED":
      return { kind: "locked", notice };
    case "UNLOCKED":
      return { kind: "vault" };
    case "TOO_NEW":
      return { kind: "tooNew" };
    case "RECOVERING":
      // only this tab's recover flow knows the new code; after a reload the flow starts again
      return { kind: "recover", interrupted: true };
  }
}

export function App() {
  const { t } = useI18n();
  const [token] = useState(adoptToken);
  const [screen, replaceScreen] = useState<Screen>(token === null ? { kind: "noToken" } : { kind: "loading" });
  const [info, setInfo] = useState<StateInfo | null>(null);
  const { toasts, notify, dismiss, pause, resume } = useToasts();
  const clipboard = useMemo(() => createSecretClipboard(browserClipboardEnv()), []);
  const infoRef = useRef<StateInfo | null>(null);
  infoRef.current = info;
  // handleError re-reads the state for the restricted recover flow; refresh itself is defined below
  const refreshRef = useRef<(notice?: string | null) => Promise<void>>(async () => undefined);
  /** Set while a request without an answer is being checked (one retry, lib/stopped). */
  const checkingRef = useRef(false);
  /** Counts the sessions of this document (a second start hands over a new token): a retry or an answer of an older one is void. */
  const sessionRef = useRef(0);
  const tokenRef = useRef(token);
  /** The lock that is not confirmed yet: nothing may show the entries again meanwhile (see lock). */
  const lockingRef = useRef<{ readonly notice: string | null } | null>(null);
  /** Set once the app is gone (or unmounted): nothing here asks it again. */
  const stoppedRef = useRef(false);
  /** Once the app is gone, the tab says so until a new session begins: an answer that was under way changes nothing. */
  const setScreen = useCallback<typeof replaceScreen>((next) => {
    if (!stoppedRef.current) replaceScreen(next);
  }, []);

  // An unmounted app asks nothing again either: its late retry must not end a later session.
  useEffect(() => {
    stoppedRef.current = false;
    return () => {
      stoppedRef.current = true;
    };
  }, []);

  /**
   * The app is gone (or going): forget the token, so that a program that may take the address
   * later never receives it, and show the static message. No further retry, no reload.
   */
  const stopped = useCallback(
    (reason: FatalReason) => {
      stoppedRef.current = true;
      void clipboard.flush();
      forgetToken(TOKEN_KEY);
      setSessionToken(null);
      replaceScreen({ kind: "fatal", reason });
    },
    [clipboard],
  );

  const handleError = useCallback(
    (err: unknown) => {
      if (err instanceof RepromptCancelled) return; // the user closed the re-entry: nothing happened
      if (stoppedRef.current) return; // the tab already shows why it stopped
      if (!(err instanceof ApiError)) {
        notify(t("common.somethingWentWrong"), "error");
        return;
      }
      if (err.superseded) return; // a second start handed over a new token: the tab reads the state again by itself
      switch (err.kind) {
        case "locked":
          if (err.reason === "RECOVERING") {
            void refreshRef.current(); // the restricted recover flow: its own screen
            return;
          }
          void clipboard.flush();
          setScreen({
            kind: "locked",
            // the user's own lock got through, only its answer did not come first
            notice: lockingRef.current !== null ? lockingRef.current.notice : lockedMessage(infoRef.current?.idleLockSeconds ?? 0),
          });
          return;
        case "session":
          setScreen({ kind: "fatal", reason: "session" });
          return;
        case "shutdown":
          stopped("shutdown");
          return;
        case "unverified":
          // the server did not prove that it knows the token: it is not the app, and was sent nothing
          stopped("unverified");
          return;
        case "network": {
          // no answer at all: one retry after a few seconds before the tab gives up (lib/stopped)
          if (checkingRef.current) return;
          checkingRef.current = true;
          const session = sessionRef.current;
          // unmounted, stopped or replaced by a second start meanwhile: nothing is asked for it any more
          const outdated = () => stoppedRef.current || sessionRef.current !== session;
          void goneReason(async () => (outdated() ? null : api.goneReason())).then((gone) => {
            if (sessionRef.current !== session) return;
            checkingRef.current = false;
            if (stoppedRef.current) return; // found out meanwhile: the tab already shows why
            if (gone !== null) stopped(gone);
            // while a lock is not confirmed yet, its own screen says so
            else if (lockingRef.current === null) notify(t("app.network.interrupted"), "error");
          });
          return;
        }
        default:
          notify(err.message, "error");
      }
    },
    [clipboard, notify, stopped, t],
  );

  const refresh = useCallback(
    async (notice: string | null = null) => {
      const session = sessionRef.current;
      try {
        const next = await api.state();
        if (sessionRef.current !== session) return; // of the app that ran before: the second start asks by itself
        if (stoppedRef.current) return; // the answer was under way: the tab already shows why it stopped
        setInfo(next);
        if (lockingRef.current !== null && next.state === "UNLOCKED") return; // asked before the lock got through
        setScreen(screenFor(next, notice));
      } catch (err) {
        handleError(err);
      }
    },
    [handleError],
  );

  refreshRef.current = refresh;

  // Right after an unlock, once: the passphrase typed was the new one of another computer.
  const unlockedRef = useRef(false);
  useEffect(() => {
    if (!unlockedRef.current || info?.state !== "UNLOCKED") return;
    unlockedRef.current = false;
    if (info.masterAtUnlock === "TAKEN_OVER") notify(t("sync.unlock.takenOver"), "success");
  }, [info, notify, t]);

  useEffect(() => {
    if (token !== null) void refresh();
  }, [token, refresh]);

  // The page was loaded anew while a synced vault is being added: that may still open it, so the user waits (JoinVaultDialog).
  const [joins, setJoins] = useState(false);
  const answered = info !== null;
  useEffect(() => {
    if (!answered) return;
    void joinRuns().then(setJoins);
  }, [answered]);

  // A second start of the app opens this same tab URL with a new #token (same document,
  // so only "hashchange" fires): adopt it, strip it from the address bar, reload the state.
  useEffect(() => {
    const onHashChange = () => {
      if (tokenFromHash(window.location.hash) === null) return;
      const adopted = adoptToken();
      if (adopted === null) return;
      // The app that is running already hands over the same token: still the same session, so that an answer
      // that is under way (to Quit, say) counts. A tab that had stopped begins a new one in any case.
      if (stoppedRef.current || adopted !== tokenRef.current) {
        tokenRef.current = adopted;
        stoppedRef.current = false; // a new session for this document
        sessionRef.current++;
        checkingRef.current = false;
      }
      setScreen((s) => (s.kind === "noToken" || s.kind === "fatal" || s.kind === "closed" ? { kind: "loading" } : s));
      void refresh();
    };
    window.addEventListener("hashchange", onHashChange);
    return () => window.removeEventListener("hashchange", onHashChange);
  }, [refresh]);

  // Lock on wake: the server locks the vault after the computer slept (or after the idle
  // time), but this tab would only learn it with its next request. When the tab becomes
  // visible again, is restored from the back/forward cache, or its window gets the focus
  // again (a tab that stayed visible through the sleep fires no visibilitychange), ask the
  // server at once, so the lock screen shows instead of the entry list (DESIGN.md, section
  // 10); an unlocked vault's state brings what browsers asked for meanwhile. Asking for the
  // state does not count as activity on the server.
  //
  // The same moments are the heartbeat of the page proof (lib/instanceProof): on every screen with a
  // session the tab asks the app to prove itself again, so that a tab left open while the app stopped
  // learns it before the user types anything into it.
  const screenRef = useRef(screen);
  screenRef.current = screen;
  useEffect(() => {
    const check = () => {
      if (document.visibilityState === "hidden" || stoppedRef.current) return;
      const kind = screenRef.current.kind;
      if (kind === "noToken" || kind === "fatal" || kind === "closed" || kind === "loading") return;
      forgetProof();
      if (kind !== "vault") {
        api.verifyInstance().catch((err: unknown) => handleError(err));
        return;
      }
      const session = sessionRef.current;
      api.state().then(
        (next) => {
          if (sessionRef.current !== session) return; // as in refresh
          if (stoppedRef.current || screenRef.current.kind !== "vault") return;
          if (next.state === "UNLOCKED") {
            setInfo(next); // what browsers asked for meanwhile (a pairing, notices; docs/API.md "Browsers")
            return;
          }
          setInfo(next);
          void clipboard.flush();
          setScreen(screenFor(next, next.state === "LOCKED" ? awayNotice() : null));
        },
        (err: unknown) => handleError(err),
      );
    };
    document.addEventListener("visibilitychange", check);
    window.addEventListener("pageshow", check);
    window.addEventListener("focus", check);
    return () => {
      document.removeEventListener("visibilitychange", check);
      window.removeEventListener("pageshow", check);
      window.removeEventListener("focus", check);
    };
  }, [clipboard, handleError]);

  // Leaving the page (unmount): do not leave a copied password behind.
  useEffect(() => () => void clipboard.flush(), [clipboard]);

  // A lock is pending only as long as its screen shows: whatever replaces it (the lock screen after another
  // answer, a message that the app is gone) ends it, so it can never hide or end a later unlock. In the
  // commit itself: a later effect of the screen before could end a lock that has just begun.
  useLayoutEffect(() => {
    if (screen.kind !== "locking") lockingRef.current = null;
  }, [screen]);

  /**
   * Hides the entries at once, whatever the server answers, then asks for the lock until it is confirmed
   * (an earlier answer may have been lost, or the rate limit is used up by another program), the app is
   * gone or this tab ends.
   */
  const lock = useCallback(
    async (reason: "manual" | "idle") => {
      // a tab that has stopped holds nothing to lock, and goes on saying why it stopped
      if (lockingRef.current !== null || stoppedRef.current) return;
      const mine = { notice: reason === "idle" ? lockedMessage(infoRef.current?.idleLockSeconds ?? 0) : null };
      lockingRef.current = mine;
      const pending = () => lockingRef.current === mine && !stoppedRef.current;
      const failed = () => setScreen((s) => (s.kind === "locking" ? { kind: "locking", failed: true } : s));
      setScreen({ kind: "locking", failed: false });
      void clipboard.flush();
      const slow = setTimeout(() => pending() && failed(), RETRY_DELAY_MS); // no answer at all yet
      try {
        while (pending()) {
          try {
            const session = sessionRef.current;
            await api.lock(pending);
            if (sessionRef.current === session) break; // else the app that ran before is locked, not this one
          } catch (err) {
            if (!pending()) return;
            if (err instanceof ApiError && err.superseded) continue; // the same
            if (err instanceof ApiError && err.kind === "locked") break;
            if (isFatal(err)) {
              handleError(err); // no answer: it finds out whether the app is gone
              if (!(err instanceof ApiError && err.kind === "network")) return;
            }
            failed();
            await new Promise((resolve) => setTimeout(resolve, RETRY_DELAY_MS));
          }
        }
        if (pending()) setScreen({ kind: "locked", notice: mine.notice });
      } finally {
        clearTimeout(slow);
      }
    },
    [clipboard, handleError],
  );

  const quit = useCallback(async () => {
    await clipboard.flush();
    const session = sessionRef.current;
    try {
      await api.quit();
    } catch (err) {
      // The server may stop before the response arrives. Anything else is a real error, also no answer
      // to the page proof before it: then the request was never sent (handleError finds out the rest).
      if (!(err instanceof ApiError && err.kind === "network" && err.sent)) {
        handleError(err);
        return;
      }
    }
    if (sessionRef.current !== session) return; // the app that ran before is closed: this tab belongs to another one by now
    stoppedRef.current = true;
    forgetToken(TOKEN_KEY);
    setSessionToken(null);
    replaceScreen({ kind: "closed" });
  }, [clipboard, handleError]);

  // After Quit, a shutdown or a failed proof: the message for a few seconds, then about:blank, so a
  // reload never reaches the port again.
  const leaves = screen.kind === "closed" || (screen.kind === "fatal" && LEAVES.includes(screen.reason));
  useEffect(() => {
    if (!leaves) return;
    return leaveAfterStop(window.location);
  }, [leaves]);

  const refreshInfo = useCallback(async () => {
    const session = sessionRef.current;
    try {
      const next = await api.state();
      if (sessionRef.current !== session) return; // as in refresh
      if (stoppedRef.current) return; // as in refresh
      setInfo(next);
      // locked by another tab or the app itself: the tab that asks in the background must not go on showing entries
      if (screenRef.current.kind === "vault" && next.state !== "UNLOCKED") {
        void clipboard.flush();
        setScreen(screenFor(next, next.state === "LOCKED" ? awayNotice() : null));
      }
    } catch (err) {
      handleError(err);
    }
  }, [clipboard, handleError]);

  // A decision on another computer's re-key (components/OtherRekeyView): followed here, since a lock or a reload of the page
  // takes the dialog away while the vault may be getting another master passphrase.
  const [rekeys, setRekeys] = useState(loadRekeyRecords);
  const [watched, setWatched] = useState<WatchedRekey | null>(() => {
    const jobs = Object.entries(rekeys).filter(([, record]) => record.job !== null);
    const running = jobs.find(([, record]) => record.changed === null) ?? jobs[0]; // one that still runs comes first
    if (running === undefined) return null;
    const [vault, { decision, job, changed }] = running;
    if (decision === "rekey") return null; // its id is never kept
    return { vault, decision, first: { result: "RUNNING", job: job!, found: null, taken: null }, known: changed === "taken" };
  });
  /** Raised after a take-over that this page did not see: the list of entries is another one. */
  const [vaultChanges, setVaultChanges] = useState(0);
  useLayoutEffect(() => saveRekeyRecords(rekeys), [rekeys]);
  const trackRekey = useCallback((vault: string, event: RekeyEvent) => setRekeys((records) => withEvent(records, vault, event)), []);
  const vaultRenamed = useCallback((from: string, to: string | null) => setRekeys((records) => renamedRecord(records, from, to)), []);
  // From the lock screen into the vault, by whatever way: whoever is in knows what opens it.
  const lockedOut = useRef(false);
  const openVault = info?.state === "UNLOCKED" ? info.vault.name : null;
  useLayoutEffect(() => {
    if (screen.kind === "locked" || screen.kind === "recover") lockedOut.current = true;
    if (screen.kind !== "vault" || openVault === null || !lockedOut.current) return;
    lockedOut.current = false;
    setRekeys((records) => (Object.hasOwn(records, openVault) && records[openVault]!.changed !== null ? withEvent(records, openVault, { kind: "over" }) : records));
  }, [screen.kind, openVault]);

  const services = useMemo<AppServices | null>(
    () =>
      info === null
        ? null
        : { info, clipboard, notify, handleError, lock, quit, refreshInfo, waitForJoin: () => setJoins(true), trackRekey, vaultRenamed, waitForRekey: setWatched, reload: () => refresh() },
    [info, clipboard, notify, handleError, lock, quit, refreshInfo, trackRekey, vaultRenamed, refresh],
  );

  const vaultName = info?.vault.name;
  useEffect(() => {
    document.title = vaultName ? `${vaultName} · Hatchlock` : "Hatchlock";
  }, [vaultName]);

  return (
    <>
      {renderScreen()}
      <ToastRegion toasts={toasts} dismiss={dismiss} pause={pause} resume={resume} />
    </>
  );

  function renderScreen() {
    switch (screen.kind) {
      case "noToken":
        return (
          <MessageScreen title={t("app.noToken.title")} icon={<PowerIcon />}>
            <p className="muted">{t("app.noToken.text")}</p>
          </MessageScreen>
        );
      case "fatal":
        return (
          <MessageScreen title={t(`app.fatal.${screen.reason}.title`)} tone="error" icon={<AlertIcon />}>
            <p className="muted">{t(`app.fatal.${screen.reason}.text`)}</p>
          </MessageScreen>
        );
      case "closed":
        return (
          <MessageScreen title={t("app.closed.title")} icon={<PowerIcon />}>
            <p className="muted">{t("app.closed.text")}</p>
          </MessageScreen>
        );
      case "loading":
        return <LoadingScreen />;
      case "locking":
        return (
          <MessageScreen title={t("app.locking.title")}>
            <p className="muted" role="status">
              {screen.failed ? t("app.locking.failed") : null}
            </p>
            {screen.failed ? (
              <button type="button" className="button" onClick={() => void quit()}>
                <PowerIcon /> {t("app.quit.button")}
              </button>
            ) : null}
          </MessageScreen>
        );
      default:
        break;
    }
    if (services === null) return <LoadingScreen />;
    return (
      <AppContext.Provider value={services}>
        {watched !== null ? (
          <OtherRekeyOutcome
            key={watched.first.job}
            watched={watched}
            shows={screen.kind === "vault" && openVault === watched.vault}
            onVaultChanged={() => setVaultChanges((n) => n + 1)}
            onDone={() => setWatched(null)}
          />
        ) : null}
        {joins ? <JoinRunningDialog onClose={() => setJoins(false)} /> : null}
        {screen.kind === "create" ? <CreateVault key={info?.vault.name} onCreated={() => void refresh()} /> : null}
        {screen.kind === "locked" ? (
          <Unlock
            notice={screen.notice}
            rekeyed={info !== null && Object.hasOwn(rekeys, info.vault.name) ? rekeys[info.vault.name]! : null}
            onUnlocked={() => {
              unlockedRef.current = true;
              void refresh();
            }}
            onNoVault={() => void refresh()}
            onForgot={() => setScreen({ kind: "recover", interrupted: false })}
          />
        ) : null}
        {screen.kind === "recover" ? (
          <Recover
            interrupted={screen.interrupted}
            onCancel={(notice) => setScreen({ kind: "locked", notice })}
            onDone={() => void refresh()}
          />
        ) : null}
        {screen.kind === "tooNew" ? <TooNew /> : null}
        {screen.kind === "vault" ? <Vault key={info?.vault.name} changes={vaultChanges} /> : null}
      </AppContext.Provider>
    );
  }
}
