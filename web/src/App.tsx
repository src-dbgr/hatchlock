import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api, ApiError, setSessionToken } from "./api/client";
import type { StateInfo } from "./api/types";
import { AlertIcon, PowerIcon } from "./components/Icons";
import { ToastRegion, useToasts } from "./components/Toasts";
import { AppContext, type AppServices } from "./context";
import { browserClipboardEnv, createSecretClipboard } from "./lib/clipboard";
import { lockedMessage } from "./lib/format";
import { TOKEN_KEY, bootstrapToken, browserTokenEnv } from "./lib/token";
import { CreateVault } from "./screens/CreateVault";
import { LoadingScreen, MessageScreen } from "./screens/MessageScreen";
import { Unlock } from "./screens/Unlock";
import { Vault } from "./screens/Vault";

type Screen =
  | { kind: "loading" }
  | { kind: "noToken" }
  | { kind: "fatal"; title: string; message: string }
  | { kind: "closed" }
  | { kind: "create" }
  | { kind: "locked"; notice: string | null }
  | { kind: "vault" };

const token = bootstrapToken(browserTokenEnv());
setSessionToken(token);
// A token can also arrive by a same-document hash change (link opened in an existing tab): strip it too.
window.addEventListener("hashchange", () => {
  const next = bootstrapToken(browserTokenEnv());
  if (next !== null) setSessionToken(next);
});

function screenFor(info: StateInfo, notice: string | null = null): Screen {
  switch (info.state) {
    case "UNINITIALIZED":
      return { kind: "create" };
    case "LOCKED":
      return { kind: "locked", notice };
    case "UNLOCKED":
      return { kind: "vault" };
  }
}

export function App() {
  const [screen, setScreen] = useState<Screen>(token === null ? { kind: "noToken" } : { kind: "loading" });
  const [info, setInfo] = useState<StateInfo | null>(null);
  const { toasts, notify, dismiss } = useToasts();
  const clipboard = useMemo(() => createSecretClipboard(browserClipboardEnv()), []);
  const infoRef = useRef<StateInfo | null>(null);
  infoRef.current = info;

  const handleError = useCallback(
    (err: unknown) => {
      if (!(err instanceof ApiError)) {
        notify("Something went wrong.", "error");
        return;
      }
      switch (err.kind) {
        case "locked":
          void clipboard.flush();
          setScreen({ kind: "locked", notice: lockedMessage(infoRef.current?.idleLockSeconds ?? 0) });
          return;
        case "session":
          setScreen({
            kind: "fatal",
            title: "Session invalid – restart the app",
            message: "This tab no longer has a valid session. Close it and start the app again from the command line.",
          });
          return;
        case "shutdown":
          setScreen({ kind: "fatal", title: "Restart the app", message: err.message });
          return;
        case "network":
          setScreen({
            kind: "fatal",
            title: "Restart the app",
            message: "The app is not reachable any more. Start it again from the command line.",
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

  useEffect(() => {
    if (token !== null) void refresh();
  }, [refresh]);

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

  const vaultName = info?.vault.name;
  useEffect(() => {
    document.title = vaultName ? `${vaultName} · Seed Perm` : "Seed Perm";
  }, [vaultName]);

  return (
    <>
      {renderScreen()}
      <ToastRegion toasts={toasts} dismiss={dismiss} />
    </>
  );

  function renderScreen() {
    switch (screen.kind) {
      case "noToken":
        return (
          <MessageScreen title="Please start the app from the command line" icon={<PowerIcon />}>
            <p className="muted">
              This page only works when opened by the app itself: it opens your browser with a one-time session link.
              Run <code>./run.sh</code> (or <code>java -jar seed-perm-pw-mgr.jar</code>) and use the tab it opens.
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
            <p className="muted">The app has been closed. You can close this tab.</p>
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
          <Unlock notice={screen.notice} onUnlocked={() => void refresh()} onNoVault={() => void refresh()} />
        ) : null}
        {screen.kind === "vault" ? <Vault /> : null}
      </AppContext.Provider>
    );
  }
}
