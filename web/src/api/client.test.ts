import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  api,
  ApiError,
  isFatal,
  isReadOnlyRefusal,
  kindForStatus,
  needsMasterForImport,
  setSessionToken,
  skippedValues,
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

  it("creates a vault with a secret frame: key file (empty: none), master and the two groups of the recovery code", async () => {
    let sent = new Uint8Array(0);
    let body: Uint8Array | null = null;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (_url: string, init: RequestInit) => {
        body = init.body as Uint8Array;
        sent = body.slice();
        return new Response(null, { status: 204 });
      }),
    );
    await api.createVault("abc", null, ["AB12C", "xyz9o"]);
    const fields = parseSecretFrame(sent, 4).map((f) => new TextDecoder().decode(f));
    expect(fields).toEqual(["", "abc", "AB12C", "xyz9o"]);
    expect(body!.every((b) => b === 0)).toBe(true); // wiped after sending
  });

  it("reads an offered recovery code with its groups and number, and refuses anything else", async () => {
    const code = "spmr1:B5KBH-M7QDP-G6JRH-9FCHG-1W9CW-9YAHQ-B0VJP-MKAF9-5ZGNB-4RNDK-S6QB1";
    const offer = (headers: Record<string, string>, text = code) => () =>
      new Response(text, { status: 200, headers: { "Content-Type": "text/plain; charset=utf-8", ...headers } });
    vi.stubGlobal("fetch", vi.fn(async () => offer({ "X-Recovery-Groups": "3,9", "X-Recovery-Sequence": "2" })()));
    expect(await api.newRecoveryCode(null)).toEqual({ code, groups: [3, 9], sequence: 2 });
    for (const [groups, text] of [["9,3", code], ["0,3", code], ["3,12", code], ["3", code], ["3,9", "not a code"]] as const) {
      vi.stubGlobal("fetch", vi.fn(async () => offer({ "X-Recovery-Groups": groups, "X-Recovery-Sequence": "2" }, text)()));
      await expect(api.newRecoveryCode(null)).rejects.toBeInstanceOf(ApiError);
    }
  });

  it("sends the recovery code, the new master slot spec and the groups as secret frames", async () => {
    const bodies: Uint8Array[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (_url: string, init: RequestInit) => {
        bodies.push((init.body as Uint8Array).slice());
        return new Response(null, { status: 204 });
      }),
    );
    await api.recoverFinish({ kind: "none" }, "new master!", ["AAAAA", "BBBBB"]);
    await api.commitRecoveryCode(["CCCCC", "DDDDD"]);
    const text = (f: Uint8Array) => new TextDecoder().decode(f);
    expect(parseSecretFrame(bodies[0]!, 5).map(text)).toEqual(["\u0000", "", "new master!", "AAAAA", "BBBBB"]);
    expect(parseSecretFrame(bodies[1]!, 2).map(text)).toEqual(["CCCCC", "DDDDD"]);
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

  it("puts a new master slot with PUT /api/vault/master (re-entry, key file choice, key text, new master) and wipes the frame", async () => {
    let sent: Uint8Array | null = null;
    let frame: Uint8Array | null = null;
    const fetch = vi.fn(async (_url: string, init: RequestInit) => {
      frame = init.body as Uint8Array;
      sent = frame.slice();
      return new Response(null, { status: 204 });
    });
    vi.stubGlobal("fetch", fetch);
    const current = new TextEncoder().encode("spmk1:old");
    const next = new TextEncoder().encode("spmk1:new");
    await api.setMaster({ master: "master pass", keyFile: current }, { kind: "file", bytes: next }, "master pass");
    const [url, init] = fetch.mock.calls[0]!;
    expect(url).toBe("/api/vault/master");
    expect(init.method).toBe("PUT");
    expect(new Headers(init.headers).get("Content-Type")).toBe("application/octet-stream");
    const fields = parseSecretFrame(sent!, 6);
    expect([...fields[0]!]).toEqual([1]);
    expect(new TextDecoder().decode(fields[1])).toBe("spmk1:old");
    expect(new TextDecoder().decode(fields[2])).toBe("master pass");
    expect([...fields[3]!]).toEqual([1]);
    expect(new TextDecoder().decode(fields[4])).toBe("spmk1:new");
    expect(new TextDecoder().decode(fields[5])).toBe("master pass");
    expect(frame!.every((b) => b === 0)).toBe(true);
    // the caller owns (and zeroes) the key file bytes
    expect(new TextDecoder().decode(current)).toBe("spmk1:old");
  });

  it("names the key file choice explicitly: 0 none, 2 the preloaded one, with an empty key text", async () => {
    const frames: Uint8Array[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (_url: string, init: RequestInit) => {
        frames.push((init.body as Uint8Array).slice());
        return new Response(null, { status: 204 });
      }),
    );
    await api.setMaster({ master: "old", keyFile: null }, { kind: "none" }, "new one");
    await api.setMaster({ master: "old", keyFile: null }, { kind: "preloaded" }, "new one");
    const [none, preloaded] = frames.map((f) => parseSecretFrame(f, 6));
    expect(none!.map((f) => f.length).slice(0, 5)).toEqual([1, 0, 3, 1, 0]);
    expect([...none![3]!]).toEqual([0]);
    expect([...preloaded![3]!]).toEqual([2]);
    expect(preloaded![4]!.length).toBe(0);
  });

  it("maps 409 VAULT_READ_ONLY to a read-only refusal with the server's message", async () => {
    mockFetch(jsonResponse(409, { error: "The vault folder cannot be written.", reason: "VAULT_READ_ONLY" }));
    const err = await api.updateEntry("1", { site: "s", url: "", username: "", notes: "" }).catch((e: unknown) => e);
    expect(isReadOnlyRefusal(err)).toBe(true);
    expect((err as ApiError).message).toBe("The vault folder cannot be written.");
    expect(isReadOnlyRefusal(new ApiError(409, "x", "VAULT_EXISTS"))).toBe(false);
  });

  it("retries the format update with POST /api/vault/update (re-entry, folder) and returns the state", async () => {
    let sent = new Uint8Array(0);
    const fetch = vi.fn(async (_url: string, init: RequestInit) => {
      sent = new Uint8Array(init.body as Uint8Array);
      return jsonResponse(200, { state: "UNLOCKED", format: 6, readOnly: null });
    });
    vi.stubGlobal("fetch", fetch);
    const state = await api.updateFormat({ master: "pw", keyFile: null }, "/media/usb");
    expect(fetch.mock.calls[0]![0]).toBe("/api/vault/update");
    expect(fetch.mock.calls[0]![1].method).toBe("POST");
    const fields = parseSecretFrame(sent, 4);
    expect([...fields[0]!]).toEqual([1]);
    expect(fields.slice(1).map((f) => new TextDecoder().decode(f))).toEqual(["", "pw", "/media/usb"]);
    expect(state.format).toBe(6);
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

  it("repeats a token import with a re-entry as a secret frame (JSON, kind, key file, master)", async () => {
    let sent = new Uint8Array(0);
    const fetch = vi.fn(async (_url: string, init: RequestInit) => {
      sent = new Uint8Array(init.body as Uint8Array);
      return jsonResponse(201, { id: "1" });
    });
    vi.stubGlobal("fetch", fetch);
    const entry = { site: "s", url: "", username: "", notes: "", token: "spm1:abc" };
    await api.importEntryWithMaster(entry, { master: "master pass", keyFile: new TextEncoder().encode("spmk1:k") });
    expect(fetch.mock.calls[0]![0]).toBe("/api/entries/import-with-master");
    const [json, kind, key, master] = parseSecretFrame(sent, 4);
    expect(JSON.parse(new TextDecoder().decode(json))).toEqual(entry);
    expect([...kind!]).toEqual([1]);
    expect(new TextDecoder().decode(key)).toBe("spmk1:k");
    expect(new TextDecoder().decode(master)).toBe("master pass");
  });

  it("sends the export frames with a re-entry: age = re-entry + export passphrase, csv = re-entry", async () => {
    const frames: { url: string; body: Uint8Array }[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init: RequestInit) => {
        frames.push({ url, body: new Uint8Array(init.body as Uint8Array) });
        return new Response("x", { status: 200, headers: { "X-Export-Entries": "1" } });
      }),
    );
    await api.exportEncrypted({ master: "pw", keyFile: null }, "export pass");
    await api.exportPlain({ master: "pw", keyFile: null });
    expect(frames.map((f) => f.url)).toEqual(["/api/export/age", "/api/export/csv"]);
    const age = parseSecretFrame(frames[0]!.body, 4);
    expect([...age[0]!]).toEqual([1]);
    expect(age.slice(1).map((f) => new TextDecoder().decode(f))).toEqual(["", "pw", "export pass"]);
    expect(parseSecretFrame(frames[1]!.body, 3).slice(1).map((f) => new TextDecoder().decode(f))).toEqual(["", "pw"]);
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

describe("skippedValues", () => {
  it("reads the percent-encoded JSON array of X-Export-Skipped", () => {
    const header = encodeURIComponent(JSON.stringify(["Visa: Code", "Café: password"]));
    expect(skippedValues(header)).toEqual(["Visa: Code", "Café: password"]);
  });

  it("is empty without the header or for anything malformed", () => {
    expect(skippedValues(null)).toEqual([]);
    expect(skippedValues("%E0%A4%A")).toEqual([]);
    expect(skippedValues(encodeURIComponent('{"a":1}'))).toEqual([]);
    expect(skippedValues(encodeURIComponent('["a", 2]'))).toEqual(["a"]);
  });
});
