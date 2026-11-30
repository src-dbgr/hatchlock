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

export function createSecretClipboard(env: ClipboardEnv, clearAfterMs = CLIPBOARD_CLEAR_MS): SecretClipboard {
  // The pending secret is kept only to compare it with the clipboard at clear time.
  let pending: { secret: string; timer: number } | null = null;

  const cancel = (): string | null => {
    if (pending === null) return null;
    env.clearTimeout(pending.timer);
    const { secret } = pending;
    pending = null;
    return secret;
  };

  return {
    async copySecret(source) {
      cancel(); // a new copy replaces the clipboard, so the old secret is gone anyway
      const secretPromise = Promise.resolve(source);
      if (env.writeTextDeferred) await env.writeTextDeferred(secretPromise);
      else await env.writeText(await secretPromise);
      const secret = await secretPromise;
      const timer = env.setTimeout(() => {
        const s = cancel();
        if (s !== null) void clearIfStillHolds(env, s);
      }, clearAfterMs);
      pending = { secret, timer };
    },
    async copyText(text) {
      cancel();
      await env.writeText(text);
    },
    async flush() {
      const s = cancel();
      if (s !== null) await clearIfStillHolds(env, s);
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
