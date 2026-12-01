import { useEffect, useRef } from "react";

export const PING_INTERVAL_MS = 60_000;

/** User activity that keeps the vault open (docs/API.md "Auto-lock"). */
export const KEEP_ALIVE_EVENTS = ["mousemove", "pointerdown", "keydown", "wheel", "scroll", "click", "input", "touchstart"] as const;

export interface KeepAliveEnv {
  now(): number;
  /** True while the tab is visible; a hidden tab never pings. */
  visible(): boolean;
  ping(): void;
}

/**
 * Throttle for POST /api/ping: `activity()` pings at most once per interval, and only
 * while the tab is visible. The first interval counts from creation (the unlock or the
 * entry list was a request already).
 */
export function createKeepAlive(env: KeepAliveEnv, intervalMs = PING_INTERVAL_MS) {
  let last = env.now();
  return {
    activity(): boolean {
      if (!env.visible()) return false;
      const now = env.now();
      if (now - last < intervalMs) return false;
      last = now;
      env.ping();
      return true;
    },
  };
}

/** While `active`, sends `ping` on user activity in this tab, at most once a minute. */
export function useKeepAlive(active: boolean, ping: () => void): void {
  const pingRef = useRef(ping);
  useEffect(() => {
    pingRef.current = ping;
  }, [ping]);

  useEffect(() => {
    if (!active) return;
    const keepAlive = createKeepAlive({
      now: () => Date.now(),
      visible: () => document.visibilityState !== "hidden",
      ping: () => pingRef.current(),
    });
    const onActivity = (): void => {
      keepAlive.activity();
    };
    for (const name of KEEP_ALIVE_EVENTS) window.addEventListener(name, onActivity, { passive: true, capture: true });
    return () => {
      for (const name of KEEP_ALIVE_EVENTS) window.removeEventListener(name, onActivity, { capture: true });
    };
  }, [active]);
}
