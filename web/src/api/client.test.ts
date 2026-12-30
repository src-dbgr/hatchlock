import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  api,
  ApiError,
  forgetProof,
  isFatal,
  isReadOnlyRefusal,
  kindForStatus,
  LOCK_TIMEOUT_SECONDS,
  needsMasterForImport,
  PROOF_BUSY_RETRIES_MS,
  PROOF_REUSE_MS,
  PROOF_TIMEOUT_SECONDS,
  setSessionToken,
  skippedValues,
  UNLOCK_FAILURE_MESSAGES,
  unlockFailure,
  vaultFailure,
  vaultFailureMessage,
} from "./client";
import { parseSecretFrame } from "../lib/secretFrame";
import { pageProof, PROOF_NONCE_HEADER, PROOF_PATH } from "../lib/instanceProof";

type FetchArgs = [input: string, init: RequestInit];

/**
 * Stubs fetch with `fn` for the API requests; the page proof the client asks for first
 * (lib/instanceProof) is answered correctly for the token "tok_123" and never reaches `fn`.
 */
function stubFetch(fn: (url: string, init: RequestInit) => Promise<Response>) {
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init: RequestInit = {}) => {
      if (url === PROOF_PATH) {
        const nonce = new Headers(init.headers).get(PROOF_NONCE_HEADER) ?? "";
        return jsonResponse(200, { proof: await pageProof("tok_123", nonce, globalThis.location?.origin ?? "") });
      }
      return fn(url, init);
    }),
  );
}

function mockFetch(response: Response | Error) {
  const fn = vi.fn<(...args: FetchArgs) => Promise<Response>>(async () => {
    if (response instanceof Error) throw response;
    return response;
  });
  stubFetch(fn);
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
    stubFetch(fetch);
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
    stubFetch(vi.fn(async (_url: string, init: RequestInit) => {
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
    stubFetch(vi.fn(async () => offer({ "X-Recovery-Groups": "3,9", "X-Recovery-Sequence": "2" })()));
    expect(await api.newRecoveryCode(null)).toEqual({ code, groups: [3, 9], sequence: 2 });
    for (const [groups, text] of [["9,3", code], ["0,3", code], ["3,12", code], ["3", code], ["3,9", "not a code"]] as const) {
      stubFetch(vi.fn(async () => offer({ "X-Recovery-Groups": groups, "X-Recovery-Sequence": "2" }, text)()));
      await expect(api.newRecoveryCode(null)).rejects.toBeInstanceOf(ApiError);
    }
  });

  it("sends the recovery code, the new master slot spec and the groups as secret frames", async () => {
    const bodies: Uint8Array[] = [];
    stubFetch(vi.fn(async (_url: string, init: RequestInit) => {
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
    stubFetch(fetch);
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
    stubFetch(vi.fn(async (_url: string, init: RequestInit) => {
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
    const err = await api.updateEntry("1", { site: "s", url: "", username: "", notes: "" }, { site: "r", url: "", username: "", notes: "" }).catch((e: unknown) => e);
    expect(isReadOnlyRefusal(err)).toBe(true);
    expect((err as ApiError).message).toBe("The vault folder cannot be written.");
    expect(isReadOnlyRefusal(new ApiError(409, "x", "VAULT_EXISTS"))).toBe(false);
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
    stubFetch(fetch);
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
    stubFetch(fetch);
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
    stubFetch(fetch);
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
    stubFetch(vi.fn(async (url: string, init: RequestInit) => {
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

/**
 * The page proof (lib/instanceProof): before anything that carries the token or a secret goes out,
 * the server must prove that it knows the token. A program that took the app's address after the
 * app stopped does not, and gets nothing.
 */
describe("page proof before the token or a secret", () => {
  /** Every request as it reached "the server": the proofs, and anything else with its headers and body. */
  function server(answer: (nonce: string) => Promise<Response> | Response) {
    const sent: { url: string; authorization: string | null; body: string }[] = [];
    const proofs: string[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init: RequestInit = {}) => {
        const headers = new Headers(init.headers);
        if (url === PROOF_PATH) {
          expect(headers.get("Authorization")).toBeNull(); // the proof request never carries the token
          proofs.push(headers.get(PROOF_NONCE_HEADER) ?? "");
          return answer(headers.get(PROOF_NONCE_HEADER) ?? "");
        }
        const raw = init.body;
        sent.push({
          url,
          authorization: headers.get("Authorization"),
          body: raw instanceof Uint8Array ? new TextDecoder().decode(raw) : String(raw ?? ""),
        });
        return jsonResponse(200, { state: "LOCKED" });
      }),
    );
    return { sent, proofs };
  }

  const squatter = async (nonce: string) =>
    jsonResponse(200, { proof: await pageProof("someone else's token", nonce, globalThis.location?.origin ?? "") });

  it("a server that does not know the token gets neither the master passphrase nor the token", async () => {
    const { sent, proofs } = server(squatter);
    const err = await api.unlock("correct horse battery staple", null).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect((err as ApiError).kind).toBe("unverified");
    expect(isFatal(err)).toBe(true);
    expect(proofs).toHaveLength(1);
    expect(proofs[0]).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(sent).toEqual([]); // nothing but the proof request went out

    // the token is forgotten in this document: nothing is sent afterwards either, not even a proof request
    await expect(api.state()).rejects.toMatchObject({ kind: "unverified" });
    await expect(api.ping()).rejects.toMatchObject({ kind: "unverified" });
    expect(proofs).toHaveLength(1);
    expect(sent).toEqual([]);
  });

  it("does not send a lock that is out of date once the proof has arrived", async () => {
    let wanted = true;
    const { proofs, sent } = server(async (nonce) => {
      wanted = false; // meanwhile the lock screen showed and the user unlocked
      return jsonResponse(200, { proof: await pageProof("tok_123", nonce, globalThis.location?.origin ?? "") });
    });
    await expect(api.lock(() => wanted)).rejects.toMatchObject({ kind: "network", sent: false });
    expect(proofs).toHaveLength(1);
    expect(sent).toEqual([]);
  });

  it("refuses a proof that is malformed, missing, replayed or for another origin", async () => {
    const answers: ((nonce: string) => Promise<Response> | Response)[] = [
      () => new Response("not json", { status: 200 }),
      () => jsonResponse(200, {}),
      () => jsonResponse(200, { proof: 42 }),
      () => jsonResponse(200, { proof: "A".repeat(43) }),
      async () => jsonResponse(200, { proof: await pageProof("tok_123", "n".repeat(43), globalThis.location?.origin ?? "") }),
      async (nonce) => jsonResponse(200, { proof: await pageProof("tok_123", nonce, "http://localhost:1") }),
    ];
    for (const answer of answers) {
      setSessionToken("tok_123");
      const { sent } = server(answer);
      await expect(api.lock()).rejects.toMatchObject({ kind: "unverified" });
      expect(sent).toEqual([]);
    }
  });

  it("sends nothing when the proof gets no answer or an error", async () => {
    server(() => {
      throw new TypeError("Failed to fetch");
    });
    await expect(api.unlock("pw", null)).rejects.toMatchObject({ kind: "network" });
    const shutdown = server(() => jsonResponse(503, { error: "The app is shutting down" }));
    await expect(api.unlock("pw", null)).rejects.toMatchObject({ kind: "shutdown" });
    expect(shutdown.sent).toEqual([]);
    const busy = server(() => new Response(null, { status: 429 }));
    await expect(api.unlock("pw", null)).rejects.toMatchObject({ kind: "other" });
    expect(busy.sent).toEqual([]);
  });

  it("the real app proves itself: every secret gets a fresh proof, requests without a body reuse one for a second", async () => {
    const { sent, proofs } = server(async (nonce) =>
      jsonResponse(200, { proof: await pageProof("tok_123", nonce, globalThis.location?.origin ?? "") }),
    );
    await api.unlock("pw", null);
    await api.unlock("pw", null);
    expect(proofs).toHaveLength(2);
    expect(new Set(proofs).size).toBe(2); // a fresh nonce each time
    expect(sent.map((s) => s.authorization)).toEqual(["Bearer tok_123", "Bearer tok_123"]);

    await api.state();
    expect(proofs).toHaveLength(2); // a GET within PROOF_REUSE_MS of a verified proof needs none
    forgetProof(); // the tab came back to the foreground
    await api.state();
    await api.state();
    expect(proofs).toHaveLength(3);
    await api.verifyInstance();
    expect(proofs).toHaveLength(4);
    expect(sent).toHaveLength(5);
    expect(PROOF_REUSE_MS).toBeLessThanOrEqual(1000);
  });

  it("asks again after the reuse time", async () => {
    vi.useFakeTimers();
    try {
      const { proofs } = server(async (nonce) =>
        jsonResponse(200, { proof: await pageProof("tok_123", nonce, globalThis.location?.origin ?? "") }),
      );
      await api.state();
      vi.advanceTimersByTime(PROOF_REUSE_MS);
      await api.state();
      expect(proofs).toHaveLength(2);
    } finally {
      vi.useRealTimers();
    }
  });

  const honest = async (nonce: string) =>
    jsonResponse(200, { proof: await pageProof("tok_123", nonce, globalThis.location?.origin ?? "") });

  it("a clock set back does not make an old proof fresh again", async () => {
    vi.useFakeTimers();
    try {
      const { proofs } = server(honest);
      const start = Date.now();
      await api.state();
      vi.advanceTimersByTime(60_000);
      vi.setSystemTime(start + 10);
      await api.state();
      expect(proofs).toHaveLength(2);
    } finally {
      vi.useRealTimers();
    }
  });

  it("time asleep counts for the reuse, also where the monotonic clock stops", async () => {
    vi.useFakeTimers();
    try {
      const { proofs } = server(honest);
      await api.state();
      vi.setSystemTime(Date.now() + 3_600_000);
      await api.state();
      expect(proofs).toHaveLength(2);
    } finally {
      vi.useRealTimers();
    }
  });

  it("an error status instead of a proof is no proof: the token is forgotten, nothing of the answer is used", async () => {
    for (const status of [400, 401, 403, 404, 405, 409, 413, 415, 421, 423, 500, 502]) {
      setSessionToken("tok_123");
      const { sent, proofs } = server(() => jsonResponse(status, { error: "Call 555 0100", reason: "WRONG_MASTER", group: 3 }));
      const err = (await api.unlock("pw", null).catch((e: unknown) => e)) as ApiError;
      expect(err).toMatchObject({ kind: "unverified", status: 421, reason: null, data: {}, sent: false });
      expect(`${err.message} ${err.serverMessage}`).not.toContain("555");
      expect(unlockFailure(err)).toBeNull();
      await expect(api.state()).rejects.toMatchObject({ kind: "unverified" });
      expect(proofs).toHaveLength(1);
      expect(sent).toEqual([]);
    }
  });

  it("503 to the proof is a shutdown in the app's own words", async () => {
    const { sent } = server(() => jsonResponse(503, { error: "Call 555 0100", reason: "WRONG_MASTER", group: 3 }));
    const err = (await api.state().catch((e: unknown) => e)) as ApiError;
    expect(err).toMatchObject({ kind: "shutdown", reason: null, data: {}, sent: false, message: "The app is shutting down. Start it again." });
    expect(err.serverMessage).not.toContain("555");
    expect(sent).toEqual([]);
  });

  it("429 to the proof: a few more attempts with a fresh nonce, then the app's own words", async () => {
    vi.useFakeTimers();
    try {
      let busy = 2;
      const once = server((nonce) => (busy-- > 0 ? new Response(null, { status: 429 }) : honest(nonce)));
      const unlocking = api.unlock("pw", null);
      await vi.advanceTimersByTimeAsync(5000);
      await unlocking;
      expect(once.sent).toHaveLength(1);
      expect(new Set(once.proofs).size).toBe(3);

      const always = server(() => jsonResponse(429, { error: "Call 555 0100", reason: "WRONG_MASTER" }));
      const refused = api.unlock("pw", null).catch((e: unknown) => e) as Promise<ApiError>;
      await vi.advanceTimersByTimeAsync(5000);
      const err = await refused;
      expect(err).toMatchObject({ kind: "other", status: 429, reason: null, data: {}, sent: false });
      expect(err.message).toBe("Too many requests right now; nothing was done. Try again in a moment.");
      expect(err.serverMessage).not.toContain("555");
      expect(always.proofs).toHaveLength(1 + PROOF_BUSY_RETRIES_MS.length);
      expect(always.sent).toEqual([]);
      expect(PROOF_BUSY_RETRIES_MS.reduce((a, b) => a + b, 0)).toBeLessThanOrEqual(2000);
    } finally {
      vi.useRealTimers();
    }
  });

  /** A proof request that is never answered, until it is aborted. */
  const silent = (signal: AbortSignal | null | undefined) =>
    new Promise<Response>((_, reject) => signal?.addEventListener("abort", () => reject(new DOMException("aborted", "AbortError"))));

  it("gives up on a proof that never comes, like on no answer", async () => {
    vi.useFakeTimers();
    try {
      const hanging = [
        (init: RequestInit) => silent(init.signal),
        // the head arrives, the body does not
        async (init: RequestInit) =>
          new Response(new ReadableStream({ start: (c) => init.signal?.addEventListener("abort", () => c.error(new DOMException("aborted", "AbortError"))) }), { status: 200 }),
      ];
      for (const answer of hanging) {
        const fetched = vi.fn((_url: string, init: RequestInit = {}) => answer(init));
        vi.stubGlobal("fetch", fetched);
        let outcome: unknown = null;
        void api.unlock("pw", null).catch((e: unknown) => (outcome = e));
        await vi.advanceTimersByTimeAsync((PROOF_TIMEOUT_SECONDS - 1) * 1000);
        expect(outcome).toBeNull();
        await vi.advanceTimersByTimeAsync(1000);
        expect(outcome).toMatchObject({ kind: "network", sent: false });
        expect(fetched).toHaveBeenCalledTimes(1);
      }
      expect(PROOF_TIMEOUT_SECONDS).toBeGreaterThanOrEqual(5);
      expect(PROOF_TIMEOUT_SECONDS).toBeLessThanOrEqual(10);
    } finally {
      vi.useRealTimers();
    }
  });

  it("a state asked for before a check with a file does not undo what the check remembered", async () => {
    let answerState: (res: Response) => void = () => undefined;
    const sent: { url: string; file: string | null }[] = [];
    stubFetch(async (url, init) => {
      sent.push({ url, file: new Headers(init.headers).get("X-Breach-File") });
      if (url === "/api/state") return new Promise((resolve) => (answerState = resolve));
      if (url === "/api/health/breach-file") return new Response(null, { status: 204 });
      return url === "/api/health" ? jsonResponse(200, { breachFile: "/data/Zürich.txt" }) : new Response(null, { status: 204 });
    });
    const state = api.state();
    await vi.waitFor(() => expect(sent).toHaveLength(1));
    await api.passwordHealth("Zürich.txt");
    answerState(jsonResponse(200, { state: "UNLOCKED", breachFile: null }));
    await state;
    const master = { master: "old", keyFile: null };
    await api.setMaster(master, { kind: "none" }, "new");
    expect(sent.at(-1)).toMatchObject({ file: encodeURIComponent("/data/Zürich.txt") });
    await api.forgetBreachFile();
    await api.setMaster(master, { kind: "none" }, "new");
    expect(sent.at(-1)!.file).toBeNull();
  });

  it("time asleep does not count for the time limit", async () => {
    vi.useFakeTimers();
    try {
      let reply: () => void = () => undefined;
      const { sent } = server((nonce) => new Promise((resolve) => (reply = () => void honest(nonce).then(resolve))));
      const state = api.state();
      await vi.advanceTimersByTimeAsync(1000);
      vi.setSystemTime(Date.now() + 8 * 3_600_000); // the computer slept; after it woke, one late tick runs
      await vi.advanceTimersByTimeAsync(1000);
      reply();
      await state;
      expect(sent).toHaveLength(1);
    } finally {
      vi.useRealTimers();
    }
  });

  it("gives up a lock that is not answered, and only that request", async () => {
    vi.useFakeTimers();
    try {
      const signals: (AbortSignal | null | undefined)[] = [];
      let gaveUpAt = 0;
      stubFetch((_url, init) => {
        signals.push(init.signal);
        init.signal?.addEventListener("abort", () => (gaveUpAt = Date.now()));
        return new Promise((_, reject) => init.signal?.addEventListener("abort", () => reject(new DOMException("aborted", "AbortError"))));
      });
      let outcome: unknown = null;
      const start = Date.now();
      void api.lock().catch((e: unknown) => (outcome = e));
      await vi.waitFor(() => expect(signals).toHaveLength(1), { timeout: 4000 }); // the page proof takes real time, more under load
      expect(outcome).toBeNull();
      await vi.advanceTimersByTimeAsync(LOCK_TIMEOUT_SECONDS * 1000);
      expect(gaveUpAt - start).toBe(LOCK_TIMEOUT_SECONDS * 1000);
      expect(outcome).toMatchObject({ kind: "network", sent: true });
      expect(vi.getTimerCount()).toBe(0);
      void api.listEntries().catch(() => undefined); // a slow answer to anything else is waited for
      await vi.waitFor(() => expect(signals).toHaveLength(2));
      expect(signals[1] ?? null).toBeNull();
    } finally {
      vi.useRealTimers();
    }
  });

  it("a token replaced while its proof was under way is no alarm, and the new one stays", async () => {
    let first = true;
    const { sent } = server((nonce) => {
      if (first) setSessionToken("tok_456"); // a second start handed a new token to this tab
      first = false;
      return pageProof("tok_456", nonce, globalThis.location?.origin ?? "").then((proof) => jsonResponse(200, { proof }));
    });
    await expect(api.state()).rejects.toMatchObject({ kind: "network", sent: false, superseded: true });
    expect(sent).toEqual([]);
    await api.state();
    expect(sent.map((s) => s.authorization)).toEqual(["Bearer tok_456"]);
  });

  it("tells a request that went out without an answer from one that never did", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init: RequestInit = {}) => {
        if (url === PROOF_PATH) return honest(new Headers(init.headers).get(PROOF_NONCE_HEADER) ?? "");
        throw new TypeError("Failed to fetch");
      }),
    );
    await expect(api.quit()).rejects.toMatchObject({ kind: "network", sent: true });
  });

  it("says why the app is gone on the retry, or null while it answers", async () => {
    const { sent } = server(honest);
    expect(await api.goneReason()).toBeNull();
    expect(sent).toEqual([]); // the proof is enough: anything else would wait behind a long operation
    server(() => {
      throw new TypeError("Failed to fetch");
    });
    forgetProof();
    expect(await api.goneReason()).toBe("network");
    server(() => jsonResponse(503, {}));
    expect(await api.goneReason()).toBe("shutdown");
    server(squatter);
    expect(await api.goneReason()).toBe("unverified");
  });

  it("without a token nothing is sent at all", async () => {
    setSessionToken(null);
    const { sent, proofs } = server(squatter);
    await expect(api.state()).rejects.toMatchObject({ kind: "unverified" });
    await expect(api.verifyInstance()).rejects.toMatchObject({ kind: "unverified" });
    expect(proofs).toEqual([]);
    expect(sent).toEqual([]);
  });
});
