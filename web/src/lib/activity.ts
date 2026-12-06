/**
 * User activity in this tab: it postpones the client-side idle lock (useIdleTimeout) and
 * triggers the keep-alive ping (useKeepAlive), so both agree on what "active" means
 * (docs/API.md "Auto-lock").
 *
 * No "scroll": a page also scrolls without anyone at it (content that grows, focus moving);
 * a person scrolls with the wheel, the keyboard or touch, which are counted.
 */
export const ACTIVITY_EVENTS = ["mousemove", "pointermove", "pointerdown", "keydown", "wheel", "input", "touchstart"] as const;
