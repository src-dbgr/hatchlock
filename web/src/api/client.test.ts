import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { api, ApiError, kindForStatus, setSessionToken } from "./client";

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

  it("posts the passphrase as raw UTF-8 bytes and wipes the copy", async () => {
    const fetch = mockFetch(new Response(null, { status: 204 }));
    await api.unlock("pässwörd 🔑");
    const [url, init] = fetch.mock.calls[0]!;
    expect(url).toBe("/api/unlock");
    expect(init.method).toBe("POST");
    expect(new Headers(init.headers).get("Content-Type")).toBe("application/octet-stream");
    const body = init.body as Uint8Array;
    expect(body).toBeInstanceOf(Uint8Array);
    expect(body.every((b) => b === 0)).toBe(true); // wiped after sending
    expect(body.length).toBe(new TextEncoder().encode("pässwörd 🔑").length);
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
});
