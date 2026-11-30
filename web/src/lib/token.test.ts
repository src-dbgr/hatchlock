import { describe, expect, it, vi } from "vitest";
import { TOKEN_KEY, bootstrapToken, tokenFromHash, type TokenEnv } from "./token";

function env(hash: string, stored: string | null = null) {
  const data = new Map<string, string>();
  if (stored !== null) data.set(TOKEN_KEY, stored);
  const replaceState = vi.fn();
  const e: TokenEnv = {
    location: { hash, pathname: "/" },
    history: { replaceState },
    storage: { getItem: (k) => data.get(k) ?? null, setItem: (k, v) => void data.set(k, v) },
  };
  return { e, data, replaceState };
}

const TOKEN = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_abcde";

describe("token bootstrap", () => {
  it("takes the token from the hash, stores it and cleans the address bar", () => {
    const { e, data, replaceState } = env(`#token=${TOKEN}`);
    expect(bootstrapToken(e)).toBe(TOKEN);
    expect(data.get(TOKEN_KEY)).toBe(TOKEN);
    expect(replaceState).toHaveBeenCalledWith(null, "", "/");
  });

  it("prefers a new hash token over a stored one", () => {
    const { e, data } = env("#token=new", "old");
    expect(bootstrapToken(e)).toBe("new");
    expect(data.get(TOKEN_KEY)).toBe("new");
  });

  it("falls back to sessionStorage after a reload", () => {
    const { e, replaceState } = env("", TOKEN);
    expect(bootstrapToken(e)).toBe(TOKEN);
    expect(replaceState).not.toHaveBeenCalled();
  });

  it("returns null without any token", () => {
    expect(bootstrapToken(env("").e)).toBeNull();
    expect(bootstrapToken(env("#other=1").e)).toBeNull();
  });

  it("still works when storage throws", () => {
    const { e } = env(`#token=${TOKEN}`);
    e.storage = {
      getItem: () => {
        throw new Error("denied");
      },
      setItem: () => {
        throw new Error("denied");
      },
    };
    expect(bootstrapToken(e)).toBe(TOKEN);
  });

  it("rejects tokens with unexpected characters", () => {
    expect(tokenFromHash("#token=a<b")).toBeNull();
    expect(tokenFromHash("#token=")).toBeNull();
    expect(tokenFromHash("token=abc")).toBeNull();
    expect(tokenFromHash("#token=abc&x=1")).toBe("abc");
  });
});
