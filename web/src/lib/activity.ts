/**
 * User activity in this tab: it postpones the client-side idle lock (useIdleTimeout) and
 * triggers the keep-alive ping (useKeepAlive), so both agree on what "active" means
 * (docs/API.md "Auto-lock").
 */
export const ACTIVITY_EVENTS = ["mousemove", "pointermove", "pointerdown", "keydown", "wheel", "scroll", "input", "touchstart"] as const;
