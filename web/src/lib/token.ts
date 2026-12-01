export const TOKEN_KEY = "hatch-token";

const TOKEN_PATTERN = /^[A-Za-z0-9_-]+$/;

export interface TokenEnv {
  location: Pick<Location, "hash" | "pathname">;
  history: Pick<History, "replaceState">;
  storage: Pick<Storage, "getItem" | "setItem"> | null;
}

/** Reads `token` from a hash like `#token=abc` (other hash parameters are ignored). */
export function tokenFromHash(hash: string): string | null {
  if (!hash.startsWith("#")) return null;
  const value = new URLSearchParams(hash.slice(1)).get("token");
  return value !== null && TOKEN_PATTERN.test(value) ? value : null;
}

/**
 * Token bootstrap (docs/API.md): hash -> sessionStorage -> replaceState.
 * Returns the session token, or null if the app was not started from the command line.
 */
export function bootstrapToken(env: TokenEnv): string | null {
  const fromHash = tokenFromHash(env.location.hash);
  if (fromHash !== null) {
    try {
      env.storage?.setItem(TOKEN_KEY, fromHash);
    } catch {
      // storage unavailable: the token lives in memory for this page only
    }
    env.history.replaceState(null, "", env.location.pathname);
    return fromHash;
  }
  try {
    const stored = env.storage?.getItem(TOKEN_KEY) ?? null;
    return stored !== null && TOKEN_PATTERN.test(stored) ? stored : null;
  } catch {
    return null;
  }
}

export function browserTokenEnv(): TokenEnv {
  let storage: Storage | null = null;
  try {
    storage = window.sessionStorage;
  } catch {
    storage = null;
  }
  return { location: window.location, history: window.history, storage };
}
