import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  api,
  ApiError,
  hasReason,
  isFatal,
  kindForStatus,
  needsMasterForImport,
  setSessionToken,
  UNLOCK_FAILURE_MESSAGES,
  unlockFailure,
  vaultFailure,
  vaultFailureMessage,
} from "./client";
import { parseSecretFrame } from "../lib/secretFrame";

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
    const fetch = mockFetch(jsonResponse(200, { state: "LOCKED", kdf: {}, idleLockSeconds: 300, minMasterLength: 12 }));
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

  it("puts key file and master as a secret frame and wipes the frame", async () => {
    let sent: Uint8Array | null = null;
    let frame: Uint8Array | null = null;
    const fetch = vi.fn(async (_url: string, init: RequestInit) => {
      frame = init.body as Uint8Array;
      sent = frame.slice();
      return new Response(null, { status: 204 });
    });
    vi.stubGlobal("fetch", fetch);
    await api.setKeyFile(new TextEncoder().encode("spmk1:abc"), "master pass");
    const [url, init] = fetch.mock.calls[0]!;
    expect(url).toBe("/api/vault/keyfile");
    expect(init.method).toBe("PUT");
    expect(new Headers(init.headers).get("Content-Type")).toBe("application/octet-stream");
    const [key, master] = parseSecretFrame(sent!, 2).map((f) => new TextDecoder().decode(f));
    expect(key).toBe("spmk1:abc");
    expect(master).toBe("master pass");
    expect(frame!.every((b) => b === 0)).toBe(true);
  });

  it("removes the key file with the master as a one-field frame", async () => {
    let sent: Uint8Array | null = null;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (_url: string, init: RequestInit) => {
        expect(init.method).toBe("DELETE");
        sent = (init.body as Uint8Array).slice();
        return jsonResponse(409, { error: "no key file", reason: "NO_KEY_FILE" });
      }),
    );
    const err = await api.removeKeyFile("pw").catch((e: unknown) => e);
    expect(hasReason(err, "NO_KEY_FILE")).toBe(true);
    expect(new TextDecoder().decode(parseSecretFrame(sent!, 1)[0])).toBe("pw");
  });

  it("pings with POST /api/ping", async () => {
    const fetch = mockFetch(new Response(null, { status: 204 }));
    await api.ping();
    expect(fetch.mock.calls[0]![0]).toBe("/api/ping");
    expect(fetch.mock.calls[0]![1].method).toBe("POST");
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
    await expect(api.listEntries()).rejects.toMatchObject({ kind: "shutdown", message: "The app is shutting down. Start it again." });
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

  it("maps UNFINISHED_TRANSACTION and tells fatal errors apart", () => {
    expect(vaultFailure(new ApiError(409, "x", "UNFINISHED_TRANSACTION"))).toBe("unfinished");
    expect(isFatal(new ApiError(403, "x"))).toBe(true);
    expect(isFatal(new ApiError(0, "x"))).toBe(true);
    expect(isFatal(new ApiError(503, "x"))).toBe(true);
    expect(isFatal(new ApiError(409, "x"))).toBe(false);
    expect(isFatal(new ApiError(423, "x"))).toBe(false);
    expect(isFatal(new Error("x"))).toBe(false);
  });

  it("maps CURRENT_VAULT and MASTER_REQUIRED", () => {
    expect(vaultFailure(new ApiError(409, "x", "CURRENT_VAULT"))).toBe("currentVault");
    expect(vaultFailureMessage("currentVault", "work")).toBe("work is the open vault. Switch to another vault first.");
    expect(needsMasterForImport(new ApiError(400, "x", "MASTER_REQUIRED"))).toBe(true);
    expect(needsMasterForImport(new ApiError(400, "invalid token"))).toBe(false);
    expect(needsMasterForImport(new ApiError(401, "x", "MASTER_REQUIRED"))).toBe(false);
    expect(needsMasterForImport(new Error("x"))).toBe(false);
  });

  it("sends a stored entry as a secret frame and wipes it", async () => {
    let sent = new Uint8Array(0);
    let frame: Uint8Array | null = null;
    const fetch = vi.fn(async (_url: string, init: RequestInit) => {
      frame = init.body as Uint8Array;
      sent = new Uint8Array(frame); // snapshot before the client zeroes it
      return jsonResponse(201, { id: "1", kind: "STORED" });
    });
    vi.stubGlobal("fetch", fetch);
    await api.createStoredEntry({ site: "s", url: "", username: "u", notes: "" }, "pässword");
    const [url, init] = fetch.mock.calls[0]!;
    expect(url).toBe("/api/entries/stored");
    expect(new Headers(init.headers).get("Content-Type")).toBe("application/octet-stream");
    const [json, password] = parseSecretFrame(sent, 2);
    expect(JSON.parse(new TextDecoder().decode(json))).toEqual({ site: "s", url: "", username: "u", notes: "" });
    expect(new TextDecoder().decode(password)).toBe("pässword");
    expect([...frame!].every((b) => b === 0)).toBe(true);
  });

  it("puts a changed stored password as raw UTF-8", async () => {
    let sent: number[] = [];
    const fetch = vi.fn(async (_url: string, init: RequestInit) => {
      sent = [...(init.body as Uint8Array)];
      return jsonResponse(200, { id: "1" });
    });
    vi.stubGlobal("fetch", fetch);
    await api.changeStoredPassword("a/b", "ü1");
    expect(fetch.mock.calls[0]![0]).toBe("/api/entries/a%2Fb/password");
    expect(fetch.mock.calls[0]![1].method).toBe("PUT");
    expect(sent).toEqual([0xc3, 0xbc, 0x31]);
  });

  it("repeats a token import with the master as a secret frame", async () => {
    let sent = new Uint8Array(0);
    const fetch = vi.fn(async (_url: string, init: RequestInit) => {
      sent = new Uint8Array(init.body as Uint8Array);
      return jsonResponse(201, { id: "1" });
    });
    vi.stubGlobal("fetch", fetch);
    const entry = { site: "s", url: "", username: "", notes: "", token: "spm1:abc" };
    await api.importEntryWithMaster(entry, "master pass");
    expect(fetch.mock.calls[0]![0]).toBe("/api/entries/import-with-master");
    const [json, master] = parseSecretFrame(sent, 2);
    expect(JSON.parse(new TextDecoder().decode(json))).toEqual(entry);
    expect(new TextDecoder().decode(master)).toBe("master pass");
  });

  it("sends the master change frame: key file, current, new", async () => {
    let sent = new Uint8Array(0);
    vi.stubGlobal(
      "fetch",
      vi.fn(async (_url: string, init: RequestInit) => {
        sent = new Uint8Array(init.body as Uint8Array);
        return new Response(null, { status: 204 });
      }),
    );
    const key = new TextEncoder().encode("spmk1:k");
    await api.changeMaster(key, "old", "new one");
    const [k, cur, next] = parseSecretFrame(sent, 3).map((b) => new TextDecoder().decode(b));
    expect([k, cur, next]).toEqual(["spmk1:k", "old", "new one"]);
    await api.changeMaster(null, "old", "new one");
    expect([...sent.subarray(0, 4)]).toEqual([0, 0, 0, 0]);
  });

  it("posts the CSV for preview and import without zeroing it in between", async () => {
    const fetch = mockFetch(jsonResponse(200, { format: "Chrome", count: 1, duplicates: 0, skipped: 0, warnings: [], items: [] }));
    const csv = new TextEncoder().encode("name,url,username,password\n");
    await api.previewCsv(csv, "skip");
    expect(fetch.mock.calls[0]![0]).toBe("/api/import/csv?mode=preview&duplicates=skip");
    expect(new Headers(fetch.mock.calls[0]![1].headers).get("Content-Type")).toBe("application/octet-stream");
    expect(csv[0]).toBe(0x6e); // still intact for the import request
    mockFetch(jsonResponse(200, { imported: 1, duplicatesSkipped: 0, skipped: 0, warnings: [] }));
    await expect(api.importCsv(csv, "add")).resolves.toMatchObject({ imported: 1 });
  });

  it("sends vault management requests", async () => {
    const del = mockFetch(jsonResponse(200, { trashedTo: "/d/.trash/old-1.db" }));
    await expect(api.deleteVault("old")).resolves.toBe("/d/.trash/old-1.db");
    expect(del.mock.calls[0]![0]).toBe("/api/vaults/delete");
    expect(JSON.parse(del.mock.calls[0]![1].body as string)).toEqual({ name: "old" });
    const backup = mockFetch(jsonResponse(200, { file: "/d/backups/w-1.db" }));
    await expect(api.backupVault("w")).resolves.toBe("/d/backups/w-1.db");
    expect(backup.mock.calls[0]![0]).toBe("/api/vaults/backup");
    const renameFetch = mockFetch(new Response(null, { status: 204 }));
    await api.renameVault("work", "job");
    expect(renameFetch.mock.calls[0]![0]).toBe("/api/vaults/rename");
    expect(JSON.parse(renameFetch.mock.calls[0]![1].body as string)).toEqual({ from: "work", to: "job" });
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
