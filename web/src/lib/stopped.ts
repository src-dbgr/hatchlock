/**
 * The tab after the app is gone (docs/concepts/unlock-and-recovery.md, section 6.5). Once
 * Hatchlock has quit, another program may take its address; a reload of this tab would then
 * load *its* page under the same origin, in a tab the user trusts. So the tab never reloads by
 * itself, forgets the session token, and when it knows that the app ended (Quit, the app shutting
 * down) or that something else answers at its address (lib/instanceProof), it leaves the address
 * altogether.
 */

/**
 * How long to wait before the one retry after a request got no answer at all: long enough for a
 * network change after a wake to settle, or a local flood that fills the server's connections to
 * end (each of its two listeners takes 32), short enough that the user still waits for it.
 */
export const RETRY_DELAY_MS = 5000;

/** How long the message stays after the app stopped (Quit, shutdown, failed proof) before the tab goes to about:blank. */
export const LEAVE_AFTER_STOP_MS = 4000;

/** Why the app is gone: no answer, something else answers without a page proof, or it is shutting down. */
export type GoneReason = "network" | "unverified" | "shutdown";

/**
 * Decides after a request that got no answer at all whether the app is gone, and why: waits a few
 * seconds and asks once more (transient failures exist: Chrome's ERR_NETWORK_CHANGED after a
 * Wi-Fi change or a wake, a local flood that fills the server's connections or rate limit). The
 * app is gone if that gets no answer either, or shows that something else answers or that the app is
 * shutting down; any other answer of the app, even an error status, means it is still there.
 *
 * @param ask asks once more (api.goneReason); a rejection counts as no answer
 * @return null if the app is still there
 */
export async function goneReason(
  ask: () => Promise<GoneReason | null>,
  wait: (ms: number) => Promise<void> = (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
): Promise<GoneReason | null> {
  await wait(RETRY_DELAY_MS);
  try {
    return await ask();
  } catch {
    return "network";
  }
}

/** The tab's sessionStorage, or null where it cannot be used. */
function tabStorage(): Pick<Storage, "removeItem"> | null {
  try {
    return window.sessionStorage;
  } catch {
    return null;
  }
}

/** Forgets the session token of this tab (sessionStorage), so that nothing here can send it again. */
export function forgetToken(key: string, storage: Pick<Storage, "removeItem"> | null = tabStorage()): void {
  try {
    storage?.removeItem(key);
  } catch {
    // storage unavailable: nothing was kept there
  }
}

/**
 * After Quit, a shutdown or a failed proof: the message stays for a few seconds, then the tab
 * leaves for about:blank with location.replace, so that neither a reload nor the back button
 * reaches the port again.
 *
 * @return cancels it (the tab is closed or the page unmounts first)
 */
export function leaveAfterStop(
  location: Pick<Location, "replace">,
  schedule: (run: () => void, ms: number) => () => void = (run, ms) => {
    const id = setTimeout(run, ms);
    return () => clearTimeout(id);
  },
): () => void {
  return schedule(() => location.replace("about:blank"), LEAVE_AFTER_STOP_MS);
}
