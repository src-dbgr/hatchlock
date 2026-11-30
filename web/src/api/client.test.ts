import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  api,
  ApiError,
  kindForStatus,
  setSessionToken,
  UNLOCK_FAILURE_MESSAGES,
  unlockFailure,
  vaultFailure,
  vaultFailureMessage,
} from "./client";

type FetchArgs = [input: string, init: RequestInit];

function mockFetch(response: Response | Error) {
  const fn = vi.fn<(...args: FetchArgs) => Promise<Response>>(async () => {
    if (response instanceof Error) throw response;
    return response;
  });
  vi.stubGlobal("fetch", fn);
  return fn;
}

const jsonResponse = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });

beforeEach(() => setSessionToken("tok_123"));
afterEach(() => {
  vi.unstubAllGlobals();
  setSessionToken(null);
});

describe("api client", () => {
  it("sends the bearer token with every request", async () => {
    const fetch = mockFetch(jsonResponse(200, { state: "LOCKED", kdf: {}, idleLockSeconds: 600, minMasterLength: 12 }));
    const state = await api.state();
    expect(state.state).toBe("LOCKED");
    const [url, init] = fetch.mock.calls[0]!;
    expect(url).toBe("/api/state");
    expect(new Headers(init.headers).get("Authorization")).toBe("Bearer tok_123");
    expect(init.cache).toBe("no-store");
  });

  it("posts the unlock frame as octet-stream and wipes it after sending", async () => {
    let sent: number[] = [];
    const fetch = vi.fn(async (_url: string, init: RequestInit) => {
      sent = [...(init.body as Uint8Array)]; // snapshot before the client zeroes it
      return new Response(null, { status: 204 });
    });
    vi.stubGlobal("fetch", fetch);
    const key = new TextEncoder().encode("spmk1:abc");
    await api.unlock("pässwörd 🔑", key);
    const [url, init] = fetch.mock.calls[0]!;
    expect(url).toBe("/api/unlock");
    expect(init.method).toBe("POST");
    expect(new Headers(init.headers).get("Content-Type")).toBe("application/octet-stream");
    const pass = new TextEncoder().encode("pässwörd 🔑");
    expect(sent).toEqual([0, 9, ...key, ...pass]);
    expect((init.body as Uint8Array).every((b) => b === 0)).toBe(true); // wiped after sending
  });

  it("sends a zero-length key file prefix without a key file", async () => {
    let sent: number[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (_url: string, init: RequestInit) => {
        sent = [...(init.body as Uint8Array)];
        return new Response(null, { status: 204 });
      }),
    );
    await api.createVault("abc");
    expect(sent).toEqual([0, 0, 0x61, 0x62, 0x63]);
  });

  it("reads the error reason and maps unlock failures", async () => {
    mockFetch(jsonResponse(401, { error: "Wrong key file", reason: "WRONG_KEY_FILE" }));
    const err = await api.unlock("x").catch((e: unknown) => e);
    expect((err as ApiError).reason).toBe("WRONG_KEY_FILE");
    expect(unlockFailure(err)).toBe("wrongKeyFile");
    expect(unlockFailure(new ApiError(401, "m", "WRONG_MASTER"))).toBe("wrongMaster");
    expect(unlockFailure(new ApiError(401, "m"))).toBe("wrongMaster");
    expect(unlockFailure(new ApiError(400, "m", "KEY_FILE_REQUIRED"))).toBe("keyFileRequired");
    expect(unlockFailure(new ApiError(400, "too short"))).toBeNull();
    expect(unlockFailure(new Error("x"))).toBeNull();
    expect(UNLOCK_FAILURE_MESSAGES.wrongKeyFile).toBe("Wrong key file");
    expect(UNLOCK_FAILURE_MESSAGES.wrongMaster).toBe("Wrong master passphrase");
  });

  it("puts the key file as raw bytes and wipes them", async () => {
    const fetch = mockFetch(new Response(null, { status: 204 }));
    const bytes = new TextEncoder().encode("spmk1:abc");
    await api.setKeyFile(bytes);
    const [url, init] = fetch.mock.calls[0]!;
    expect(url).toBe("/api/vault/keyfile");
    expect(init.method).toBe("PUT");
    expect(new Headers(init.headers).get("Content-Type")).toBe("application/octet-stream");
    expect(bytes.every((b) => b === 0)).toBe(true);
  });

  it("maps 401 to wrongPassphrase with the server message", async () => {
    mockFetch(jsonResponse(401, { error: "wrong master passphrase" }));
    const err = await api.unlock("x").catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect((err as ApiError).kind).toBe("wrongPassphrase");
    expect((err as ApiError).message).toBe("wrong master passphrase");
  });

  it("maps 423 to locked", async () => {
    mockFetch(jsonResponse(423, { error: "vault is locked" }));
    await expect(api.listEntries()).rejects.toMatchObject({ status: 423, kind: "locked" });
  });

  it("uses a fallback message when the body is not JSON", async () => {
    mockFetch(new Response("<html>", { status: 503 }));
    await expect(api.listEntries()).rejects.toMatchObject({ kind: "shutdown", message: "Restart the app." });
  });

  it("maps a failed fetch to a network error", async () => {
    mockFetch(new TypeError("Failed to fetch"));
    await expect(api.lock()).rejects.toMatchObject({ status: 0, kind: "network" });
  });

  it("returns the password body as text and passes the history index", async () => {
    const fetch = mockFetch(new Response("s3cr3t!", { status: 200, headers: { "Content-Type": "text/plain" } }));
    await expect(api.password("a/b", 2)).resolves.toBe("s3cr3t!");
    expect(fetch.mock.calls[0]![0]).toBe("/api/entries/a%2Fb/password?history=2");
    expect(fetch.mock.calls[0]![1].method).toBe("POST");
  });

  it("sends JSON bodies for entries", async () => {
    const fetch = mockFetch(jsonResponse(201, { id: "1" }));
    await api.createEntry({ site: "s", url: "", username: "", notes: "", policy: { length: 32, classes: "luds" } });
    const init = fetch.mock.calls[0]![1];
    expect(new Headers(init.headers).get("Content-Type")).toBe("application/json");
    expect(JSON.parse(init.body as string)).toMatchObject({ site: "s", policy: { length: 32, classes: "luds" } });
  });

  it("classifies statuses", () => {
    expect(kindForStatus(400)).toBe("invalid");
    expect(kindForStatus(403)).toBe("session");
    expect(kindForStatus(404)).toBe("invalid");
    expect(kindForStatus(500)).toBe("other");
  });

  it("maps the vault reasons", async () => {
    mockFetch(jsonResponse(409, { error: "in use", reason: "VAULT_IN_USE" }));
    const err = await api.openVault("work").catch((e: unknown) => e);
    expect(vaultFailure(err)).toBe("inUse");
    expect(vaultFailureMessage("inUse", "work")).toBe("work is open in another instance (browser app or command line).");
    expect(vaultFailure(new ApiError(404, "x", "NO_SUCH_VAULT"))).toBe("noSuchVault");
    expect(vaultFailure(new ApiError(409, "x", "VAULT_EXISTS"))).toBe("exists");
    expect(vaultFailure(new ApiError(400, "invalid name"))).toBe("invalidName");
    expect(vaultFailure(new ApiError(423, "locked"))).toBeNull();
    expect(vaultFailure(new Error("x"))).toBeNull();
  });

  it("sends the vault name as JSON", async () => {
    const fetch = mockFetch(new Response(null, { status: 204 }));
    await api.newVault("work");
    const [url, init] = fetch.mock.calls[0]!;
    expect(url).toBe("/api/vaults");
    expect(init.method).toBe("POST");
    expect(new Headers(init.headers).get("Content-Type")).toBe("application/json");
    expect(JSON.parse(init.body as string)).toEqual({ name: "work" });
  });
});
