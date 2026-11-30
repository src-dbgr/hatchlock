import { useEffect, useRef } from "react";

const ACTIVITY_EVENTS = ["pointerdown", "pointermove", "keydown", "wheel", "touchstart", "scroll"] as const;

/** Calls `onIdle` once after `seconds` without user interaction. */
export function useIdleTimeout(seconds: number, onIdle: () => void): void {
  const callback = useRef(onIdle);
  useEffect(() => {
    callback.current = onIdle;
  }, [onIdle]);

  useEffect(() => {
    if (!(seconds > 0)) return;
    let last = Date.now();
    const bump = (): void => {
      last = Date.now();
    };
    for (const name of ACTIVITY_EVENTS) window.addEventListener(name, bump, { passive: true, capture: true });
    const id = window.setInterval(() => {
      if (Date.now() - last >= seconds * 1000) {
        window.clearInterval(id);
        callback.current();
      }
    }, 1000);
    return () => {
      window.clearInterval(id);
      for (const name of ACTIVITY_EVENTS) window.removeEventListener(name, bump, { capture: true });
    };
  }, [seconds]);
}
