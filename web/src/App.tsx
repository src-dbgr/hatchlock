import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api, ApiError, setSessionToken } from "./api/client";
import type { StateInfo } from "./api/types";
import { AlertIcon, PowerIcon } from "./components/Icons";
import { FormatUpdateNotice } from "./components/ReadOnly";
import { ToastRegion, useToasts } from "./components/Toasts";
import { AppContext, type AppServices } from "./context";
import { browserClipboardEnv, createSecretClipboard } from "./lib/clipboard";
import { AWAY_NOTICE, lockedMessage } from "./lib/format";
import { RepromptCancelled } from "./lib/reprompt";
import { TOKEN_KEY, bootstrapToken, browserTokenEnv, tokenFromHash } from "./lib/token";
import { CreateVault } from "./screens/CreateVault";
import { LoadingScreen, MessageScreen } from "./screens/MessageScreen";
import { Recover } from "./screens/Recover";
import { RECOVERY_CODE_CANCELLED, RecoveryCodeRequired } from "./screens/RecoveryCodeRequired";
import { TooNew } from "./screens/TooNew";
import { Unlock } from "./screens/Unlock";
import { Vault } from "./screens/Vault";

type Screen =
  | { kind: "loading" }
  | { kind: "noToken" }
  | { kind: "fatal"; title: string; message: string }
  | { kind: "closed" }
  | { kind: "create" }
  | { kind: "locked"; notice: string | null }
  | { kind: "tooNew" }
  | { kind: "vault" }
  | { kind: "recoveryRequired" }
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
    case "RECOVERY_CODE_REQUIRED":
      return { kind: "recoveryRequired" };
    case "RECOVERING":
      // only this tab's recover flow knows the new code; after a reload the flow starts again
      return { kind: "recover", interrupted: true };
  }
}

export function App() {
  const [token] = useState(adoptToken);
  const [screen, setScreen] = useState<Screen>(token === null ? { kind: "noToken" } : { kind: "loading" });
  const [info, setInfo] = useState<StateInfo | null>(null);
  const { toasts, notify, dismiss, pause, resume } = useToasts();
  const clipboard = useMemo(() => createSecretClipboard(browserClipboardEnv()), []);
  const infoRef = useRef<StateInfo | null>(null);
  infoRef.current = info;
  // handleError re-reads the state for the restricted states; refresh itself is defined below
  const refreshRef = useRef<(notice?: string | null) => Promise<void>>(async () => undefined);

  const handleError = useCallback(
    (err: unknown) => {
      if (err instanceof RepromptCancelled) return; // the user closed the re-entry: nothing happened
      if (!(err instanceof ApiError)) {
        notify("Something went wrong.", "error");
        return;
      }
      switch (err.kind) {
        case "locked":
          if (err.reason === "RECOVERY_CODE_REQUIRED" || err.reason === "RECOVERING") {
            void refreshRef.current(); // a restricted state: its own screen
            return;
          }
          void clipboard.flush();
          setScreen({ kind: "locked", notice: lockedMessage(infoRef.current?.idleLockSeconds ?? 0) });
          return;
        case "session":
          setScreen({
            kind: "fatal",
            title: "This tab is no longer connected",
            message: "Start the app again. It opens a new tab with a valid session; you can close this one.",
          });
          return;
        case "shutdown":
          setScreen({
            kind: "fatal",
            title: "The app has stopped",
            message: "The app is shutting down and has locked the vault. Start it again to continue.",
          });
          return;
        case "network":
          setScreen({
            kind: "fatal",
            title: "The app is not running",
            message: "This tab cannot reach the app any more. Start the app again; it opens a new tab.",
          });
          return;
        default:
          notify(err.message, "error");
      }
    },
    [clipboard, notify],
  );

  const refresh = useCallback(
    async (notice: string | null = null) => {
      try {
        const next = await api.state();
        setInfo(next);
        setScreen(screenFor(next, notice));
      } catch (err) {
        handleError(err);
      }
    },
    [handleError],
  );

  refreshRef.current = refresh;

  useEffect(() => {
    if (token !== null) void refresh();
  }, [token, refresh]);

  // A second start of the app opens this same tab URL with a new #token (same document,
  // so only "hashchange" fires): adopt it, strip it from the address bar, reload the state.
  useEffect(() => {
    const onHashChange = () => {
      if (tokenFromHash(window.location.hash) === null) return;
      if (adoptToken() === null) return;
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
  // 10). Asking for the state does not count as activity on the server.
  const screenRef = useRef(screen);
  screenRef.current = screen;
  useEffect(() => {
    const check = () => {
      if (document.visibilityState === "hidden" || screenRef.current.kind !== "vault") return;
      api.state().then(
        (next) => {
          if (next.state === "UNLOCKED" || screenRef.current.kind !== "vault") return;
          setInfo(next);
          void clipboard.flush();
          setScreen(screenFor(next, next.state === "LOCKED" ? AWAY_NOTICE : null));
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

  const lock = useCallback(
    async (reason: "manual" | "idle") => {
      await clipboard.flush();
      try {
        await api.lock();
      } catch (err) {
        if (!(err instanceof ApiError && err.kind === "locked")) {
          handleError(err);
          return;
        }
      }
      const notice = reason === "idle" ? lockedMessage(infoRef.current?.idleLockSeconds ?? 0) : null;
      setScreen({ kind: "locked", notice });
    },
    [clipboard, handleError],
  );

  const quit = useCallback(async () => {
    await clipboard.flush();
    try {
      await api.quit();
    } catch (err) {
      // The server may stop before the response arrives; anything else is a real error.
      if (!(err instanceof ApiError && err.kind === "network")) {
        handleError(err);
        return;
      }
    }
    try {
      window.sessionStorage.removeItem(TOKEN_KEY);
    } catch {
      // ignore
    }
    setSessionToken(null);
    setScreen({ kind: "closed" });
  }, [clipboard, handleError]);

  const refreshInfo = useCallback(async () => {
    try {
      setInfo(await api.state());
    } catch (err) {
      handleError(err);
    }
  }, [handleError]);

  const services = useMemo<AppServices | null>(
    () =>
      info === null
        ? null
        : { info, clipboard, notify, handleError, lock, quit, refreshInfo, reload: () => refresh() },
    [info, clipboard, notify, handleError, lock, quit, refreshInfo, refresh],
  );

  // The notice of a format update (state.formatUpdate) is told once: after "Dismiss" it stays
  // hidden for this update, also when the vault screen is shown again.
  const [dismissedUpdate, setDismissedUpdate] = useState<string | null>(null);
  const formatUpdate = info?.formatUpdate ?? null;
  const updateKey = formatUpdate === null ? null : `${info?.vault.name ?? ""}\n${formatUpdate.backup}`;
  const updateNotice =
    formatUpdate !== null && updateKey !== dismissedUpdate ? (
      <FormatUpdateNotice update={formatUpdate} onDismiss={() => setDismissedUpdate(updateKey)} />
    ) : null;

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
          <MessageScreen title="Start the app to open your vault" icon={<PowerIcon />}>
            <p className="muted">
              This page works only in the tab that the app opens for you. Start the app (or start it again if it is
              already running) and use the tab it opens.
            </p>
          </MessageScreen>
        );
      case "fatal":
        return (
          <MessageScreen title={screen.title} tone="error" icon={<AlertIcon />}>
            <p className="muted">{screen.message}</p>
          </MessageScreen>
        );
      case "closed":
        return (
          <MessageScreen title="The app has been closed" icon={<PowerIcon />}>
            <p className="muted">The vault is locked. You can close this tab, and start the app again when you need it.</p>
          </MessageScreen>
        );
      case "loading":
        return <LoadingScreen />;
      default:
        break;
    }
    if (services === null) return <LoadingScreen />;
    return (
      <AppContext.Provider value={services}>
        {screen.kind === "create" ? <CreateVault onCreated={() => void refresh()} /> : null}
        {screen.kind === "locked" ? (
          <Unlock
            notice={screen.notice}
            onUnlocked={() => void refresh()}
            onNoVault={() => void refresh()}
            onForgot={() => setScreen({ kind: "recover", interrupted: false })}
          />
        ) : null}
        {screen.kind === "recoveryRequired" ? (
          <RecoveryCodeRequired onDone={() => void refresh()} onCancelled={() => setScreen({ kind: "locked", notice: RECOVERY_CODE_CANCELLED })} />
        ) : null}
        {screen.kind === "recover" ? (
          <Recover
            interrupted={screen.interrupted}
            onCancel={(notice) => setScreen({ kind: "locked", notice })}
            onDone={() => void refresh()}
          />
        ) : null}
        {screen.kind === "tooNew" ? <TooNew /> : null}
        {screen.kind === "vault" ? <Vault notice={updateNotice} /> : null}
      </AppContext.Provider>
    );
  }
}
