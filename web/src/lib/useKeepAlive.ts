import { useCallback, useEffect, useRef } from "react";

export const PING_INTERVAL_MS = 60_000;
/** After a ping that failed, activity may ping again this soon; twice as long after each further failure. */
export const PING_RETRY_MS = 5_000;

import { ACTIVITY_EVENTS } from "./activity";

export interface KeepAliveEnv {
  now(): number;
  /** True while the tab is visible; a hidden tab never pings. */
  visible(): boolean;
  /** Rejects if the server did not hear of it. */
  ping(): Promise<void>;
}

/**
 * Throttle for POST /api/ping: `activity()` pings at most once per interval, and only
 * while the tab is visible. The first activity pings at once: loading the page and its lists
 * does not count for the server, so its idle time may be almost over. A ping that failed did not count either: the next
 * activity tries again soon, or the vault would lock under a user who is there.
 */
export function createKeepAlive(env: KeepAliveEnv, intervalMs = PING_INTERVAL_MS) {
  let last = Number.NEGATIVE_INFINITY;
  let wait = intervalMs;
  let failures = 0;
  return {
    activity(): boolean {
      if (!env.visible()) return false;
      const now = env.now();
      if (now - last < wait) return false;
      last = now;
      wait = intervalMs;
      env.ping().then(
        () => {
          failures = 0;
        },
        () => {
          if (last === now) wait = Math.min(intervalMs, PING_RETRY_MS * 2 ** failures++);
        },
      );
      return true;
    },
  };
}

/**
 * The keep-alive of a screen that holds the vault open or a recovery code offered (the vault list,
 * the recover flow, a new vault's code): `ping` (POST /api/ping) on
 * real user activity, at most once a minute, so the server's idle lock fires only when the user is
 * really away, not while they write a code down. A failed ping goes to `onError`.
 */
export function useApiKeepAlive(ping: () => Promise<void>, onError: (err: unknown) => void): void {
  useKeepAlive(
    useCallback(
      () =>
        ping().catch((err: unknown) => {
          onError(err);
          throw err;
        }),
      [ping, onError],
    ),
  );
}

/** Sends `ping` on user activity in this tab, at most once a minute unless it fails. The caller tells the user of a failure. */
function useKeepAlive(ping: () => Promise<void>): void {
  const pingRef = useRef(ping);
  useEffect(() => {
    pingRef.current = ping;
  }, [ping]);

  useEffect(() => {
    const keepAlive = createKeepAlive({
      now: () => Date.now(),
      visible: () => document.visibilityState !== "hidden",
      ping: () => pingRef.current(),
    });
    const onActivity = (): void => {
      keepAlive.activity();
    };
    for (const name of ACTIVITY_EVENTS) window.addEventListener(name, onActivity, { passive: true, capture: true });
    return () => {
      for (const name of ACTIVITY_EVENTS) window.removeEventListener(name, onActivity, { capture: true });
    };
  }, []);
}
