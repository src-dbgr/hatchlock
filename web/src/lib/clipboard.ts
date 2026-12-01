export const CLIPBOARD_CLEAR_MS = 20_000;

export interface ClipboardEnv {
  writeText(text: string): Promise<void>;
  /**
   * Optional: writes text that is still being fetched. Lets Safari keep the user
   * activation of the click across the network request (ClipboardItem with a promise).
   */
  writeTextDeferred?: ((text: Promise<string>) => Promise<void>) | undefined;
  /** Resolves to the clipboard text, or null if reading is not permitted. */
  readTextIfPermitted(): Promise<string | null>;
  hasFocus(): boolean;
  setTimeout(fn: () => void, ms: number): number;
  clearTimeout(id: number): void;
}

export interface SecretClipboard {
  /** Copies a secret (or a pending fetch of it) and schedules the auto-clear. Rejects if either fails. */
  copySecret(secret: string | Promise<string>): Promise<void>;
  /** Copies non-secret text (no auto-clear; cancels nothing). */
  copyText(text: string): Promise<void>;
  /** Clears now if the clipboard may still hold the last secret (e.g. on lock). */
  flush(): Promise<void>;
}

/**
 * Clears the clipboard only if it still holds the copied secret. If the clipboard
 * cannot be read, clears unconditionally – but only while the page has focus, so we
 * never wipe something the user copied in another application in the meantime.
 */
export async function clearIfStillHolds(env: ClipboardEnv, secret: string): Promise<boolean> {
  let current: string | null;
  try {
    current = await env.readTextIfPermitted();
  } catch {
    current = null;
  }
  const shouldClear = current !== null ? current === secret : env.hasFocus();
  if (!shouldClear) return false;
  try {
    await env.writeText("");
    return true;
  } catch {
    return false;
  }
}

/**
 * Copy → clear after `clearAfterMs`, but only if the clipboard still holds that secret.
 *
 * The model of the clipboard is "whatever our last *completed* write put there"
 * (writes can complete out of order when a password fetch is slow). Only that
 * write may own the clear timer:
 * - The timer is replaced only after a write succeeded. A failed copy (fetch
 *   error, 423, denied permission) leaves the earlier secret and its timer alone.
 * - A timer belongs to one write; when it fires it clears that secret only if no
 *   later write of ours completed in between – so it never wipes a newer password,
 *   even when the clipboard cannot be read and the clear is unconditional.
 * - `flush` (lock, quit) clears now, and every copy that is still in flight when
 *   flush runs clears itself as soon as its write completes.
 */
export function createSecretClipboard(env: ClipboardEnv, clearAfterMs = CLIPBOARD_CLEAR_MS): SecretClipboard {
  let started = 0; // copy operations started
  let flushedThrough = 0; // operations started up to here clear right after their write
  // The secret our last completed write put on the clipboard, with its clear timer.
  let held: { secret: string; timer: number } | null = null;

  const release = (): string | null => {
    if (held === null) return null;
    env.clearTimeout(held.timer);
    const { secret } = held;
    held = null;
    return secret;
  };

  return {
    async copySecret(source) {
      const op = ++started;
      const secretPromise = Promise.resolve(source);
      if (env.writeTextDeferred) await env.writeTextDeferred(secretPromise);
      else await env.writeText(await secretPromise);
      const secret = await secretPromise;
      // The write succeeded: this secret is now on the clipboard and owns the timer.
      release();
      if (op <= flushedThrough) {
        await clearIfStillHolds(env, secret);
        return;
      }
      const entry = { secret, timer: 0 };
      entry.timer = env.setTimeout(() => {
        if (held !== entry) return;
        held = null;
        void clearIfStillHolds(env, secret);
      }, clearAfterMs);
      held = entry;
    },
    async copyText(text) {
      ++started;
      await env.writeText(text);
      release(); // the secret is no longer on the clipboard
    },
    async flush() {
      flushedThrough = started;
      const secret = release();
      if (secret !== null) await clearIfStillHolds(env, secret);
    },
  };
}

export function browserClipboardEnv(): ClipboardEnv {
  return {
    writeText: (text) => navigator.clipboard.writeText(text),
    writeTextDeferred:
      typeof ClipboardItem !== "undefined" && typeof navigator.clipboard?.write === "function"
        ? async (text) => {
            const blob = text.then((t) => new Blob([t], { type: "text/plain" }));
            try {
              await navigator.clipboard.write([new ClipboardItem({ "text/plain": blob })]);
            } catch {
              // Browsers without promise support in ClipboardItem: plain writeText.
              // If the fetch itself failed, `await text` rethrows that error.
              await navigator.clipboard.writeText(await text);
            }
          }
        : undefined,
    async readTextIfPermitted() {
      // Only read when already granted: never trigger a permission prompt or paste menu.
      try {
        const status = await navigator.permissions.query({ name: "clipboard-read" as PermissionName });
        if (status.state !== "granted") return null;
        return await navigator.clipboard.readText();
      } catch {
        return null;
      }
    },
    hasFocus: () => document.hasFocus(),
    setTimeout: (fn, ms) => window.setTimeout(fn, ms),
    clearTimeout: (id) => window.clearTimeout(id),
  };
}
