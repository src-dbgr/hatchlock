import { scryptSync } from "node:crypto";
import { entropyBits } from "./entropy.ts";
import { suggestPassphrase } from "./passphrase.ts";
import { parseSecretFrame } from "../src/lib/secretFrame.ts";
import { parseUnlockFrame } from "../src/lib/unlockFrame.ts";
import { DEV_KEY_FILE, HttpError, mockDevice, newKeyFileText, validatePolicy, type ReadOnlyReason, type MockSlot, type MockVault, type RecoveryOfferState } from "./vault.ts";
import { VaultDirectory } from "./vaults.ts";
import { MockBridge } from "./bridge.ts";
import { pageProof, PROOF_PATH } from "../src/lib/instanceProof.ts";

export const BODY_LIMIT = 64 * 1024;
export const CSV_LIMIT = 5 * 1024 * 1024;
/** An encrypted export of up to 5 MiB of CSV, plus its passphrase, in a secret frame. */
export const AGE_IMPORT_LIMIT = CSV_LIMIT + 128 * 1024;
/** An age file or a password-protected Bitwarden export (base64: four thirds of the content) of 5 MiB. */
export const ENCRYPTED_IMPORT_LIMIT = Math.floor((CSV_LIMIT + 16) / 3) * 4 + 64 * 1024 + 4096;
/** An attachment of up to 1 MiB with its name, in a secret frame. */
export const UPLOAD_LIMIT = 1024 * 1024 + 4096;
export const SAMPLE_MASTER = "correct horse battery staple";

export interface MockRequest {
  method: string;
  /** Path plus query, e.g. "/api/import/csv?mode=preview". */
  url: string;
  headers: Record<string, string | undefined>;
  body: Buffer;
}

export interface MockResponse {
  status: number;
  headers: Record<string, string>;
  /** Text, or the bytes of a download (an attachment). */
  body: string | Uint8Array<ArrayBuffer>;
}

export interface MockOptions {
  token?: string;
  idleLockSeconds?: number;
  /** State of the vault "vault". */
  initial?: "unlocked" | "locked" | "uninitialized";
  /** "required" | "preloaded": "vault" is protected with DEV_KEY_FILE. */
  keyFile?: "required" | "preloaded" | "";
  /** Simulated server latency (Argon2id etc.); tests pass a no-op. */
  delay?: (ms: number) => Promise<void>;
  now?: () => number;
  /** Version in GET /api/state; null like a development build. Default MOCK_VERSION. */
  version?: string | null;
  /** "vault" was written by a newer version with this vault format (state TOO_NEW). */
  tooNewFormat?: number;
  /** The first version that reads the TOO_NEW vault; unknown if not given. */
  tooNewVersion?: string;
  /** File names of possible sync conflict copies in the vault folder (GET /api/vaults). */
  conflictCopies?: string[];
  /** "vault" is open read-only for this reason (GET /api/state "readOnly"; writes answer 409 VAULT_READ_ONLY). */
  readOnly?: ReadOnlyReason;
  /** The Pwned Passwords file remembered from an earlier start. */
  breachFile?: string;
  /** The browser bridge: "demo" with pairings, a notice and a request; "off" not running. Default: running, empty. */
  bridge?: "demo" | "off";
  /** The folder sync: "demo" syncs and has two changes of unlock methods waiting; "rekeyed": another computer re-keyed the vault too. Default: not set up. */
  sync?: "demo" | "rekeyed";
}

/** A change of an unlock method on another computer, as GET /api/sync/slots answers it. */
export interface MockHeldSlot {
  token: string;
  slot: MockSlot;
  added: boolean;
  from: { device: string; label: string | null; at: string | null }[];
  needsKeyFile: boolean;
  dropsKeyFile: boolean;
  conflict: boolean;
  possible: boolean;
}

/** A new unlock method from "iMac"; `digit` makes its token. */
export function mockHeldSlot(digit: string, kind: MockSlot["kind"], values: Partial<MockHeldSlot> = {}): MockHeldSlot {
  const kindCode = { master: 1, passkey: 2, recovery: 3, device: 4 }[kind] ?? 9;
  return {
    token: digit.repeat(64),
    slot: { ...mockDevice(digit.repeat(32)), kind, kindCode, platform: null, protection: null, construction: null, removable: false },
    added: true, from: [{ device: "77aa01ab", label: "iMac", at: "2026-12-14T10:02:00Z" }],
    needsKeyFile: false, dropsKeyFile: false, conflict: false, possible: true, ...values,
  };
}

export const MOCK_REKEY_JOB = "ab".repeat(16);

/** A re-key of "MacBook", as POST /api/sync/rekey/preview finds it. */
const MOCK_FOUND_REKEY = {
  id: "cd".repeat(16), file: "77aa01ab.hlsync", device: "MacBook", publishedAt: "2026-12-30T10:02:00Z", rekeyedAt: "2026-12-30T10:00:00Z",
  concurrent: false, givenUp: false, formerUnknown: false, fromRemoved: false, thisComputerRemoved: false, needsKeyFile: false,
  recoveryCode: { exists: true, sequence: 2, created: null }, slots: [], added: 1, copies: 2, deletedHere: 0, unopened: [], unread: [], tooMany: false, earlier: [],
};

/** The version the mock reports (a real release, so the release-notes link works in dev). */
export const MOCK_VERSION = "1.1.0";

/** True when the request is a route the mock answers (everything under /api). */
export const isApiPath = (pathname: string): boolean => pathname === "/api" || pathname.startsWith("/api/");

/**
 * In-memory implementation of docs/API.md, independent of any HTTP server: the Vite
 * dev plugin and the component tests both drive it.
 *
 * Vaults: "vault" (see options), "work" (locked, key file DEV_KEY_FILE), "busy"
 * (always VAULT_IN_USE), "unfinished" (rename/delete: 409 UNFINISHED_TRANSACTION).
 * Tokens this vault never made answer 400 MASTER_REQUIRED.
 */
export class MockServer {
  readonly token: string;
  readonly dir: VaultDirectory;
  /** After /api/quit the "server" is gone: the adapters simulate a refused connection. */
  quit = false;
  /** Counts POST /api/ping, for tests and the dev log. */
  pings = 0;
  /** The browser bridge (pairings belong to the computer, not to a vault). */
  readonly bridge: MockBridge;
  private lastRequest: number;
  private readonly delay: (ms: number) => Promise<void>;
  private readonly now: () => number;

  /** The remembered Pwned Passwords file (GET /api/state "breachFile"). */
  breachFile: string | null;
  /** The folder sync of the open vault (GET /api/state "sync"); null: none. A test that plays another computer raises "merges". */
  sync: { state: "SYNCING" | "SYNCED" | "PAUSED"; problem: string | null; complete: string | null; waiting: boolean } | null = null;
  merges = 1;
  /** GET /api/sync while it syncs, and what the next POST /api/sync/leave with tellOthers answers. */
  syncFolder: { folder: string; exchange: string; label: string } | null = null;
  /** The vault that a join makes. */
  joinName = "";
  /** The other computers that sync the vault. `syncIncomplete`: removing one needs "anyway". */
  syncDevices: { id: string; label: string | null; added: string; heard: string | null; file: string | null }[] = [
    { id: "77aa01ab", label: "iMac", added: "2026-12-02T09:00:00Z", heard: new Date(Date.now() - 3_600_000).toISOString(), file: "TAKEN_IN" },
  ];
  syncOtherKey = false;
  syncPausing: { id: string; file: string; device: string | null }[] = [];
  /** What the next POST /api/sync/ignore answers for a file that is there. */
  ignoreResult: "DONE" | "RUNNING" = "DONE";
  syncBrought: { at: string; from: { id: string; label: string | null }[]; added: number; updated: number; removed: number; copies: number; settings: string[] }[] = [];
  syncIncomplete = false;
  leaveResult: "LEFT" | "FAILED" | "RUNNING" = "LEFT";
  vaultCopiedBy: string | null = null;
  /** The unlock methods of other computers that wait (GET /api/sync/slots); `master`: what opens a new master slot. */
  held: { change: MockHeldSlot; master?: string; keyFile?: string }[] = [];
  /** The other computers that the user has not seen yet (GET /api/sync/new-devices). */
  newDevices: { id: string; label: string | null; added: string | null; removed: string | null }[] = [];
  slotNews = 1;
  /** What POST and GET /api/sync/join answer, one after the other; then the vault is joined. */
  joinAnswers: (MockResponse | "RUNNING" | "NONE")[] = [];
  /** Another computer's re-key: the master passphrase chosen for it, and what the preview finds. */
  rekeyMaster = "a new master passphrase";
  rekeyFound: Record<string, unknown> = {};
  rekeyTaken: Record<string, unknown> | null = {};
  /** What /api/sync/rekey/… answers, one after the other (RUNNING: 202, or 200 to a GET); then it does what was asked for. */
  rekeyAnswers: (MockResponse | "RUNNING")[] = [];
  private rekeyAsked: "preview" | "take" | "keep" = "preview";
  waitingMaster: { keyFile: boolean } | null = null;
  masterAtUnlock: "TAKEN_OVER" | "WAITS" | null = null;

  constructor(options: MockOptions = {}) {
    this.breachFile = options.breachFile ?? null;
    this.token = options.token ?? "dev";
    this.delay = options.delay ?? ((ms) => new Promise((r) => setTimeout(r, ms)));
    this.now = options.now ?? (() => Date.now());
    const idle = options.idleLockSeconds ?? 300;
    this.dir = new VaultDirectory(Number.isFinite(idle) && idle > 0 ? idle : 300, 12);
    this.dir.version = options.version === undefined ? MOCK_VERSION : options.version;
    const keyFileMode = options.keyFile ?? "";
    const withKeyFile = keyFileMode === "required" || keyFileMode === "preloaded";
    const initial = options.initial ?? (withKeyFile ? "locked" : "unlocked");
    if (initial === "locked" || initial === "unlocked") {
      this.dir.current.seed(SAMPLE_MASTER, initial === "unlocked");
      if (withKeyFile) this.dir.current.setSeedKeyFile(DEV_KEY_FILE, keyFileMode === "preloaded");
    }
    if (options.readOnly !== undefined) this.dir.current.makeReadOnly(options.readOnly);
    if (options.tooNewFormat !== undefined) this.dir.current.makeTooNew(options.tooNewFormat, options.tooNewVersion ?? null);
    this.dir.conflictCopies = options.conflictCopies ?? [];
    const work = this.dir.make();
    work.seed(SAMPLE_MASTER, false);
    work.setSeedKeyFile(DEV_KEY_FILE, false);
    this.dir.add("work", work);
    const busy = this.dir.make();
    busy.seed(SAMPLE_MASTER, false);
    this.dir.add("busy", busy);
    const unfinished = this.dir.make();
    unfinished.seed(SAMPLE_MASTER, false);
    this.dir.add("unfinished", unfinished);
    this.lastRequest = this.now();
    this.bridge = new MockBridge(this.now);
    if (options.bridge === "demo") this.bridge.demo();
    if (options.sync === "rekeyed") {
      this.sync = { state: "PAUSED", problem: "OTHER_KEY", complete: null, waiting: false };
      this.syncPausing = [{ id: "a".repeat(32), file: "77aa01ab.hlsync", device: "77aa01ab" }];
      this.rekeyFound = { concurrent: true, formerUnknown: true };
    }
    if (options.sync === "demo") {
      this.sync = { state: "SYNCED", problem: null, complete: new Date(this.now()).toISOString(), waiting: false };
      this.hold(mockHeldSlot("a", "master"), { master: "a new master passphrase" });
      this.hold({ ...mockHeldSlot("b", "recovery"), conflict: true });
      this.syncDevices.push({ id: "5c10d2e4", label: "Old laptop", added: "2026-11-02T09:00:00Z", heard: new Date(this.now() - 30 * 86_400_000).toISOString(), file: "MISSING" });
      this.syncBrought = [{ at: new Date(this.now()).toISOString(), from: [{ id: "77aa01ab", label: "iMac" }], added: 2, updated: 1, removed: 0, copies: 1, settings: [] }];
      this.newDevices = [{ id: "77aa01ab", label: "iMac", added: "2026-12-02T09:00:00Z", removed: null }];
    }
    if (options.bridge === "off") {
      this.bridge.available = false;
      const folder = "/home/me/.local/state/hatchlock/instances";
      this.bridge.unavailable = {
        reason: "BRIDGE_INSTANCE_FOLDER_NOT_PRIVATE",
        data: { folder },
        message: `The browser connection is off: The folder ${folder} is not private (it is a link, it belongs to another user, or others may change it). Hatchlock does not start the browser app; the hatch commands work.`,
      };
    }
  }

  bodyLimit(method: string, pathname: string): number {
    if (method === "POST" && (pathname === "/api/import/age" || pathname === "/api/import/encrypted")) return ENCRYPTED_IMPORT_LIMIT;
    if (method === "POST" && /^\/api\/entries\/[^/]+\/attachments$/.test(pathname)) return UPLOAD_LIMIT;
    return method === "POST" && pathname === "/api/import/csv" ? CSV_LIMIT : BODY_LIMIT;
  }

  async handle(req: MockRequest): Promise<MockResponse> {
    try {
      return await this.route(req);
    } catch (err) {
      if (err instanceof HttpError) return error(err.status, err.message, err.reason, err.fields);
      throw err;
    } finally {
      req.body.fill(0);
    }
  }

  /** A change of an unlock method arrives from another computer. */
  hold(change: MockHeldSlot, opens: { master?: string; keyFile?: string } = {}): void {
    this.held.push({ change, ...opens });
    this.slotNews++;
  }

  /** docs/API.md "Folder sync", the join included. */
  private async routeSync(route: string, vault: MockVault, body: Buffer): Promise<MockResponse> {
    if (route === "POST /api/sync/join" || route === "GET /api/sync/join") {
      if (route.startsWith("POST")) this.joinName = utf8(frameFields(body, 7)[0]!);
      await this.delay(800);
      const next = route.startsWith("GET") && this.joinName === "" ? "NONE" : this.joinAnswers.shift();
      const none = { device: null, publishedAt: null, removed: null };
      if (next === "RUNNING") return json(202, { result: "RUNNING", ...none });
      if (next === "NONE") return json(200, { result: "NONE", ...none });
      if (next !== undefined) return next;
      const joined = this.dir.make();
      joined.seed(SAMPLE_MASTER, true);
      this.dir.current.lock();
      this.dir.add(this.joinName, joined);
      this.dir.open({ name: this.joinName });
      joined.state = "UNLOCKED";
      this.sync = { state: "SYNCED", problem: null, complete: new Date(this.now()).toISOString(), waiting: false };
      return json(200, { result: "JOINED", device: "iMac", publishedAt: "2026-12-14T10:02:00Z", removed: false });
    }
    if (route === `GET /api/sync/rekey/${MOCK_REKEY_JOB}`) return this.rekeyAnswer(vault, 200);
    vault.requireUnlocked();
    const syncing = this.sync !== null;
    if (route === "GET /api/sync") {
      const at = syncing ? (this.syncFolder ?? { folder: "/home/me/Dropbox", exchange: "family", label: "MacBook" }) : null;
      return json(200, {
        folder: at?.folder ?? null, exchange: at?.exchange ?? null, label: at?.label ?? null,
        devices: at === null ? [] : [
          { id: "3f9c01ab", label: at.label, added: "2026-12-01T09:00:00Z", self: true, heard: null, file: null },
          ...this.syncDevices.map((d) => ({ ...d, self: false })),
        ],
        vaultCopiedBy: this.vaultCopiedBy,
        otherKey: syncing && this.syncOtherKey,
        pausing: syncing ? this.syncPausing : [],
        brought: syncing ? this.syncBrought : [],
      });
    }
    if (route === "POST /api/sync") {
      const { folder, exchange, label } = parseJson(body) as { folder: string; exchange: string; label: string };
      if (!/^(\/|[A-Za-z]:\\)/.test(folder)) throw new HttpError(400, "Not the full path of a folder on this computer", "SYNC_FOLDER_INVALID", { problem: "relative" });
      await this.delay(500);
      this.syncFolder = { folder, exchange, label };
      this.sync = { state: "SYNCED", problem: null, complete: new Date(this.now()).toISOString(), waiting: false };
      return empty();
    }
    if (!syncing && route !== "POST /api/sync/leave") throw new HttpError(409, "This computer does not sync the vault", "SYNC_OFF");
    if (route === "POST /api/sync/now") return empty();
    if (route === "POST /api/sync/ignore") {
      const { id } = parseJson(body) as { id: string };
      if (!this.syncPausing.some((f) => f.id === id)) return json(200, { result: "GONE" });
      if (this.ignoreResult === "DONE") {
        this.syncPausing = this.syncPausing.filter((f) => f.id !== id);
        if (this.syncPausing.length === 0) this.sync = { state: "SYNCED", problem: null, complete: new Date(this.now()).toISOString(), waiting: false };
      }
      return json(200, { result: this.ignoreResult });
    }
    if (route === "POST /api/sync/rekey/preview") {
      const fields = frameFields(body, 4);
      if (utf8(fields[3]!) !== this.rekeyMaster) throw new HttpError(401, "Wrong master passphrase", "WRONG_MASTER", { of: "rekey" });
      this.rekeyAsked = "preview";
      await this.delay(1500);
      return this.rekeyAnswer(vault, 202);
    }
    if (route === "POST /api/sync/rekey/take" || route === "POST /api/sync/rekey/keep") {
      const fields = frameFields(body, RE_ENTRY_FIELDS + 3);
      const reEntry = readReEntry(fields, 0);
      vault.verifyReEntry(reEntry.keyFile, reEntry.master);
      this.rekeyAsked = route.endsWith("take") ? "take" : "keep";
      await this.delay(1500);
      return this.rekeyAnswer(vault, 202);
    }
    if (route === "POST /api/sync/leave") {
      const { tellOthers } = parseJson(body) as { tellOthers: boolean };
      const result = tellOthers ? this.leaveResult : "LEFT";
      if (result === "LEFT") {
        this.sync = null;
        this.held = [];
        this.newDevices = [];
      }
      return json(200, { result });
    }
    if (route === "GET /api/sync/slots") return json(200, this.held.map((h) => h.change));
    if (route === "GET /api/sync/new-devices") return json(200, this.newDevices);
    if (route === "POST /api/sync/new-devices/seen") {
      const { ids } = parseJson(body) as { ids: string[] };
      this.newDevices = this.newDevices.filter((d) => !ids.includes(d.id));
      this.slotNews++;
      return empty();
    }
    if (route === "POST /api/sync/devices/remove") {
      const fields = frameFields(body, RE_ENTRY_FIELDS + 2);
      const reEntry = readReEntry(fields, 0);
      const id = ascii(fields[RE_ENTRY_FIELDS]!);
      const refuse = (problem: string) => new HttpError(409, "The computer was not removed", "SYNC_DEVICE_REFUSED", { problem });
      if (this.syncIncomplete && ascii(fields[RE_ENTRY_FIELDS + 1]!) !== "anyway") throw refuse("NOT_SYNCED");
      if (!this.syncDevices.some((d) => d.id === id)) throw refuse("GONE");
      await this.delay(1000);
      vault.verifyReEntry(reEntry.keyFile, reEntry.master);
      this.syncDevices = this.syncDevices.filter((d) => d.id !== id);
      this.newDevices = this.newDevices.filter((d) => d.id !== id);
      this.slotNews++;
      return empty();
    }
    const decide = (token: string, allowed: (c: MockHeldSlot) => boolean) => {
      const found = this.held.find((h) => h.change.token === token);
      const problem = found === undefined ? "GONE" : allowed(found.change) ? null : "NOT_POSSIBLE";
      if (problem !== null) throw new HttpError(409, "This change of an unlock method cannot be made", "SLOT_CHANGE_REFUSED", { problem });
      return found!;
    };
    const done = (token: string) => {
      this.held = this.held.filter((h) => h.change.token !== token);
      this.slotNews++;
      return empty();
    };
    if (route === "POST /api/sync/slots/master") {
      const fields = frameFields(body, 3);
      const token = ascii(fields[0]!);
      const found = decide(token, (c) => c.possible);
      if (found.keyFile !== undefined && fields[1]!.length === 0) throw new HttpError(400, "This vault needs its key file", "KEY_FILE_REQUIRED");
      if (found.keyFile !== undefined && ascii(fields[1]!).trim() !== found.keyFile) throw new HttpError(401, "Wrong key file", "WRONG_KEY_FILE");
      await this.delay(1000);
      if (utf8(fields[2]!) !== found.master) throw new HttpError(401, "Wrong master passphrase", "WRONG_MASTER");
      this.masterAtUnlock = null;
      return done(token);
    }
    if (route === "POST /api/sync/slots/confirm" || route === "POST /api/sync/slots/keep") {
      const fields = frameFields(body, RE_ENTRY_FIELDS + 1);
      const reEntry = readReEntry(fields, 0);
      const token = ascii(fields[RE_ENTRY_FIELDS]!);
      decide(token, (c) => (route.endsWith("/keep") ? c.conflict : c.possible));
      await this.delay(1000);
      vault.verifyReEntry(reEntry.keyFile, reEntry.master);
      return done(token);
    }
    return error(404, "Not found");
  }

  /** What became of the last /api/sync/rekey/… request; `running`: the status while it goes on. */
  private rekeyAnswer(vault: MockVault, running: number): MockResponse {
    const next = this.rekeyAnswers.shift();
    // after a lock nothing is told that names entries
    const locked = vault.state !== "UNLOCKED";
    const answer = (result: string, values: object = {}) => ({ result, job: MOCK_REKEY_JOB, found: null, taken: null, ...values });
    if (next === "RUNNING") return json(running, answer("RUNNING"));
    if (next !== undefined) return next;
    if (this.rekeyAsked === "preview" && locked) return error(409, "The app was locked meanwhile", "VAULT_STATE", { state: "LOCKED" });
    if (this.rekeyAsked === "preview") return json(200, answer("FOUND", { found: { ...MOCK_FOUND_REKEY, ...this.rekeyFound } }));
    this.syncPausing = [];
    if (this.sync !== null) this.sync = { state: "SYNCED", problem: null, complete: new Date(this.now()).toISOString(), waiting: false };
    if (this.rekeyAsked === "keep") return json(200, answer("KEPT"));
    if (this.rekeyTaken === null) vault.lock();
    return json(200, answer("TAKEN", { taken: this.rekeyTaken === null || locked ? null : {
      added: [], copies: [], deletedHere: [], notAdded: [], droppedSlots: [], rotationList: true, earlier: [], ...this.rekeyTaken,
    } }));
  }

  private async route(req: MockRequest): Promise<MockResponse> {
    const url = new URL(req.url, "http://mock.invalid");
    const method = req.method;
    if (method === "OPTIONS") return error(403, "forbidden");
    // The page proof (docs/API.md GET /api/proof): no token; bound to the origin the tab sees (its Host).
    if (url.pathname === PROOF_PATH) {
      if (method !== "GET") return error(405, "Method not allowed");
      const nonce = req.headers["x-hatchlock-proof-nonce"];
      if (nonce === undefined || !/^[A-Za-z0-9_-]{43}$/.test(nonce)) return error(400, "Invalid nonce");
      return json(200, { proof: await pageProof(this.token, nonce, `http://${req.headers.host ?? ""}`) });
    }
    if (req.headers.authorization !== `Bearer ${this.token}`) return error(403, "missing or invalid token");

    const dir = this.dir;
    const vault = dir.current;
    // Auto-lock after idleLockSeconds without activity: every request (ping included), except those
    // that a page makes without its user (docs/API.md, "Auto-lock").
    const now = this.now();
    if (now - this.lastRequest > vault.idleLockSeconds * 1000) vault.lock();
    const passive = ["/api/state", "/api/sync/join", "/api/entries", "/api/trash", "/api/sync/slots", "/api/sync/new-devices"];
    const noActivity = method === "GET" && (passive.includes(url.pathname) || url.pathname.startsWith("/api/sync/rekey/") || /^\/api\/entries\/[^/]+\/fields\/[^/]+\/code$/.test(url.pathname));
    if (!noActivity) this.lastRequest = now;

    const path = url.pathname;
    const route = `${method} ${path}`;
    const body = req.body;
    if (REMOVED_ROUTES.has(route)) return error(404, "Not found");
    checkContentType(route, req.headers["content-type"], body.length);

    // The restricted state RECOVERING (docs/API.md) allows only the end of the recover flow, the
    // state, a suggestion, the keep-alive, lock and quit.
    if (!ALWAYS_ROUTES.has(route) && vault.state === "RECOVERING" && route !== "POST /api/recover/finish") {
      return error(423, "The vault is being recovered: set a new master passphrase and confirm the new recovery code, or cancel.", "RECOVERING");
    }

    if (route === "GET /api/state") {
      const unlocked = vault.state === "UNLOCKED";
      return json(200, { ...dir.info(), bridge: this.bridge.info(unlocked, unlocked ? vault.browserAccess : null), breachFile: this.breachFile, sync: unlocked ? this.sync : null, merges: this.merges,
        slotNews: this.slotNews, waitingMaster: vault.state === "LOCKED" ? this.waitingMaster : null, masterAtUnlock: unlocked ? this.masterAtUnlock : null });
    }
    if (path === "/api/sync" || path.startsWith("/api/sync/")) return this.routeSync(route, vault, body);
    const browsers = this.routeBrowsers(method, path, body);
    if (browsers !== null) return browsers;
    if (route === "GET /api/vaults") return json(200, dir.list());
    if (route === "POST /api/vaults/open") {
      dir.open(parseJson(body));
      return empty();
    }
    if (route === "POST /api/vaults") {
      dir.create(parseJson(body));
      return empty();
    }
    if (route === "POST /api/vaults/rename") {
      dir.rename(parseJson(body));
      return empty();
    }
    if (route === "POST /api/vaults/delete") return json(200, { trashedTo: dir.delete(parseJson(body)) });
    if (route === "POST /api/vaults/backup") {
      await this.delay(400);
      return json(200, { file: dir.backup(parseJson(body)) });
    }
    if (route === "PUT /api/vault/master") {
      vault.requireUnlocked();
      const fields = frameFields(body, RE_ENTRY_FIELDS + 3);
      const reEntry = readReEntry(fields, 0);
      const newKeyFile = vault.newKeyFileOf(choiceOf(fields[RE_ENTRY_FIELDS]!), ascii(fields[RE_ENTRY_FIELDS + 1]!));
      const next = utf8(fields[RE_ENTRY_FIELDS + 2]!);
      await this.delay(3000); // two Argon2id runs
      vault.setMaster(reEntry.keyFile, reEntry.master, newKeyFile, next);
      return empty();
    }
    if (route === "POST /api/vault/rekey/new" || route === "POST /api/vault/rekey") {
      vault.requireUnlocked();
      const commit = route === "POST /api/vault/rekey";
      const fields = frameFields(body, RE_ENTRY_FIELDS + 4 + (commit ? 2 : 0));
      const reEntry = readReEntry(fields, 0);
      const newKeyFile = vault.newKeyFileOf(choiceOf(fields[RE_ENTRY_FIELDS]!), ascii(fields[RE_ENTRY_FIELDS + 1]!));
      const next = utf8(fields[RE_ENTRY_FIELDS + 2]!);
      const consentField = fields[RE_ENTRY_FIELDS + 3]!;
      if (consentField.length !== 1 || consentField[0]! > 1) throw new HttpError(400, "Malformed request", "MALFORMED_REQUEST");
      const consent = consentField[0] === 1;
      if (!commit) {
        await this.delay(1000);
        return offerResponse(vault.offerRekey(reEntry.keyFile, reEntry.master, next, consent));
      }
      await this.delay(3000);
      return json(200, vault.rekey(reEntry.keyFile, reEntry.master, newKeyFile, next, consent,
        utf8(fields[RE_ENTRY_FIELDS + 4]!), utf8(fields[RE_ENTRY_FIELDS + 5]!)));
    }
    if (route === "GET /api/rotation") return json(200, vault.rotationList());
    if (route === "POST /api/rotation/forget") {
      const reEntry = readReEntry(frameFields(body, RE_ENTRY_FIELDS), 0);
      return json(200, vault.forgetBeforeRekey(reEntry.keyFile, reEntry.master));
    }
    const rotationDone = /^POST \/api\/rotation\/([^/]+)\/done$/.exec(route);
    if (rotationDone !== null) {
      vault.rotationDone(rotationDone[1]!);
      return empty();
    }
    if (route === "POST /api/vault/merge") {
      vault.requireUnlocked();
      const { file } = parseJson(body) as { file?: unknown };
      if (typeof file !== "string" || !dir.conflictCopies.includes(file)) {
        throw new HttpError(400, "Choose one of the possible conflict copies of the vault folder", "VALUE_REQUIRED", { what: "file" });
      }
      await this.delay(800);
      return json(200, vault.mergeCopy(file));
    }
    if (route === "POST /api/vault/merge/trash") {
      vault.requireUnlocked();
      const { file, sha256 } = parseJson(body) as { file?: unknown; sha256?: unknown };
      if (typeof file !== "string" || !dir.conflictCopies.includes(file)) {
        throw new HttpError(400, "Choose one of the possible conflict copies of the vault folder", "VALUE_REQUIRED", { what: "file" });
      }
      if (typeof sha256 !== "string") throw new HttpError(400, "The hash of the merged file is missing", "VALUE_REQUIRED", { what: "sha256" });
      if (sha256 !== vault.copyHash(file)) {
        throw new HttpError(409, `The file "${file}" has changed since it was merged`, "COPY_CHANGED", { file });
      }
      dir.conflictCopies = dir.conflictCopies.filter((f) => f !== file);
      return json(200, { trashedTo: `${dir.directory}/.trash/${file}` });
    }
    if (route === "GET /api/vault/backups") return json(200, { files: vault.listOldCopies() });
    if (route === "POST /api/vault/backups/trash") {
      return json(200, { trashed: vault.trashOldCopies(parseJson(body), `${dir.directory}/.trash`) });
    }
    if (route === "POST /api/vault") {
      // key file text, master, the two groups of the recovery code offered before
      const [keyFile, master, first, second] = frameFields(body, 4);
      if (master!.length === 0) throw new HttpError(400, "The master passphrase is required");
      await this.delay(2500); // Argon2id for the master and the recovery code
      vault.createVault(utf8(master!), ascii(keyFile!).trim(), utf8(first!), utf8(second!));
      return empty();
    }
    if (route === "POST /api/unlock") {
      let frame;
      try {
        frame = parseUnlockFrame(body);
      } catch {
        throw new HttpError(400, "invalid unlock body");
      }
      const keyFile = ascii(frame.keyFile);
      const master = utf8(frame.passphrase);
      await this.delay(1000);
      vault.unlock(master, keyFile);
      return empty();
    }
    if (route === "GET /api/slots") return json(200, vault.slotList());
    if (route === "POST /api/slots/remove") {
      const fields = frameFields(body, RE_ENTRY_FIELDS + 1);
      const reEntry = readReEntry(fields, 0);
      const id = ascii(fields[RE_ENTRY_FIELDS]!);
      if (!/^[0-9a-fA-F]{32}$/.test(id)) throw new HttpError(400, "Malformed request", "MALFORMED_REQUEST");
      await this.delay(1000); // Argon2id for the re-entry
      return json(200, vault.removeDeviceSlot(reEntry.keyFile, reEntry.master, id));
    }
    if (route === "POST /api/slots/recovery/new") {
      const reEntry = body.length === 0 ? null : readReEntry(frameFields(body, RE_ENTRY_FIELDS), 0);
      if (reEntry !== null) await this.delay(1000);
      return offerResponse(vault.offerRecoveryCode(reEntry));
    }
    if (route === "POST /api/slots/recovery") {
      const [first, second] = frameFields(body, 2);
      await this.delay(1500); // Argon2id for the recovery code
      vault.commitRecoveryCode(utf8(first!), utf8(second!));
      return empty();
    }
    if (route === "POST /api/recover/start") {
      const [code] = frameFields(body, 1);
      await this.delay(1500);
      return offerResponse(vault.recoverStart(utf8(code!)));
    }
    if (route === "POST /api/recover/finish") {
      const fields = frameFields(body, 5);
      const newKeyFile = vault.newKeyFileOf(choiceOf(fields[0]!), ascii(fields[1]!));
      await this.delay(3000); // Argon2id for the master and the recovery code
      vault.recoverFinish(newKeyFile, utf8(fields[2]!), utf8(fields[3]!), utf8(fields[4]!));
      return empty();
    }
    if (route === "POST /api/keyfile/new") return text(200, newKeyFileText());
    if (route === "POST /api/passphrase") {
      // any vault state, like the server: the create screen asks before the vault exists
      const suggestion = suggestPassphrase(url.search.replace(/^\?/, ""));
      const res = text(200, suggestion.passphrase);
      res.headers["X-Passphrase-Words"] = String(suggestion.words);
      res.headers["X-Passphrase-Bits"] = String(suggestion.bits);
      return res;
    }
    if (route === "POST /api/lock") {
      vault.lock();
      return empty();
    }
    if (route === "POST /api/ping") {
      this.pings++;
      return empty();
    }
    if (route === "POST /api/quit") {
      this.quit = true;
      return empty();
    }
    if (route === "POST /api/policy") {
      const policy = validatePolicy(parseJson(body));
      const bits = entropyBits(policy.length, policy.classes);
      return json(200, { entropyBits: round1(bits), groverBits: round1(bits / 2), recommended: bits >= 128 });
    }
    if (route === "GET /api/entries") return json(200, vault.list().map(roundEntry));
    if (route === "POST /api/entries") return json(201, roundEntry(vault.create(parseJson(body))));
    if (route === "POST /api/entries/import") return json(201, roundEntry(vault.importToken(parseJson(body))));
    if (route === "POST /api/entries/import-with-master") {
      vault.requireUnlocked();
      const fields = frameFields(body, 1 + RE_ENTRY_FIELDS);
      const parsed = parseJson(Buffer.from(fields[0]!));
      const reEntry = readReEntry(fields, 1);
      await this.delay(1000); // derives the key of the foreign token
      return json(201, roundEntry(vault.importTokenWithMaster(parsed, reEntry.keyFile, reEntry.master)));
    }
    if (route === "POST /api/entries/stored") {
      const [fields, password] = frameFields(body, 2);
      const parsed = parseJson(Buffer.from(fields!));
      return json(201, roundEntry(vault.createStored(parsed, utf8(password!))));
    }
    if (route === "POST /api/export/age") {
      vault.requireUnlocked();
      const fields = frameFields(body, RE_ENTRY_FIELDS + 1);
      const reEntry = readReEntry(fields, 0);
      const pass = utf8(fields[RE_ENTRY_FIELDS]!);
      if (pass === "") throw new HttpError(400, "The export passphrase is required");
      if ([...pass].length < 12) throw new HttpError(400, "The export passphrase needs at least 12 characters");
      await this.delay(1500); // Argon2id for the master
      vault.verifyReEntry(reEntry.keyFile, reEntry.master);
      await this.delay(1500); // scrypt
      const csv = vault.exportCsv();
      return exportResponse("application/octet-stream", ".csv.age", dir.info().vault.name, vault.size(), mockAge(csv, pass), vault.lastExportSkipped);
    }
    if (route === "POST /api/export/json-age") {
      vault.requireUnlocked();
      const fields = frameFields(body, RE_ENTRY_FIELDS + 1);
      const reEntry = readReEntry(fields, 0);
      const pass = utf8(fields[RE_ENTRY_FIELDS]!);
      if (pass === "") throw new HttpError(400, "The export passphrase is required");
      if ([...pass].length < 12) throw new HttpError(400, "The export passphrase needs at least 12 characters");
      await this.delay(1500);
      vault.verifyReEntry(reEntry.keyFile, reEntry.master);
      await this.delay(1500);
      const content = vault.exportJson();
      return exportResponse("application/octet-stream", ".json.age", dir.info().vault.name, vault.size(), mockAge(content, pass), vault.lastExportSkipped, vault.exportJsonNotices());
    }
    if (route === "POST /api/export/selected") {
      vault.requireUnlocked();
      const fields = frameFields(body, RE_ENTRY_FIELDS + 2);
      const reEntry = readReEntry(fields, 0);
      const pass = utf8(fields[RE_ENTRY_FIELDS]!);
      const idText = utf8(fields[RE_ENTRY_FIELDS + 1]!).trim();
      if (idText === "") throw new HttpError(400, "Select at least one entry to export", "NO_ENTRIES_SELECTED");
      const ids = new Set(idText.split(",").map((id) => id.trim()));
      if (pass === "") throw new HttpError(400, "The export passphrase is required");
      if ([...pass].length < 12) throw new HttpError(400, "The export passphrase needs at least 12 characters");
      await this.delay(1500);
      vault.verifyReEntry(reEntry.keyFile, reEntry.master);
      await this.delay(1500);
      const content = vault.exportJson(ids);
      return exportResponse("application/octet-stream", "-selection.json.age", dir.info().vault.name, ids.size, mockAge(content, pass), vault.lastExportSkipped, vault.exportJsonNotices(ids));
    }
    if (route === "POST /api/export/json") {
      vault.requireUnlocked();
      const reEntry = readReEntry(frameFields(body, RE_ENTRY_FIELDS), 0);
      await this.delay(1500);
      vault.verifyReEntry(reEntry.keyFile, reEntry.master);
      const content = vault.exportJson();
      return exportResponse("application/json; charset=utf-8", ".json", dir.info().vault.name, vault.size(), content, vault.lastExportSkipped, vault.exportJsonNotices());
    }
    if (route === "POST /api/export/csv") {
      vault.requireUnlocked();
      const reEntry = readReEntry(frameFields(body, RE_ENTRY_FIELDS), 0);
      await this.delay(1500);
      vault.verifyReEntry(reEntry.keyFile, reEntry.master);
      const csv = vault.exportCsv();
      return exportResponse("text/csv; charset=utf-8", ".csv", dir.info().vault.name, vault.size(), csv, vault.lastExportSkipped);
    }
    if (route === "POST /api/import/age" || route === "POST /api/import/encrypted") {
      vault.requireUnlocked();
      const mode = url.searchParams.get("mode");
      const duplicates = url.searchParams.get("duplicates") ?? "skip";
      if (mode !== "preview" && mode !== "import") throw new HttpError(400, "mode must be preview or import");
      if (duplicates !== "skip" && duplicates !== "add") throw new HttpError(400, "duplicates must be skip or add");
      const [passphrase, file] = frameFields(body, 2);
      if (passphrase!.length === 0) throw new HttpError(400, "The export passphrase is required");
      await this.delay(1500); // scrypt
      const content = utf8(file!);
      const csv = content.trimStart().startsWith("{") ? openMockBitwarden(content, utf8(passphrase!)) : openMockAge(content, utf8(passphrase!));
      return json(200, vault.csv(csv, mode, duplicates));
    }
    if (route === "POST /api/import/csv") {
      const mode = url.searchParams.get("mode");
      const duplicates = url.searchParams.get("duplicates") ?? "skip";
      if (mode !== "preview" && mode !== "import") throw new HttpError(400, "mode must be preview or import");
      if (duplicates !== "skip" && duplicates !== "add") throw new HttpError(400, "duplicates must be skip or add");
      await this.delay(mode === "import" ? 800 : 300);
      return json(200, vault.csv(body, mode, duplicates));
    }

    const format7 = await this.routeFormat7(method, path, body);
    if (format7 !== null) return format7;

    const m = /^\/api\/entries\/([^/]+)(\/rotate|\/password)?$/.exec(path);
    if (m) {
      const id = decodeURIComponent(m[1]!);
      const sub = m[2] ?? "";
      if (method === "PUT" && sub === "") return json(200, roundEntry(vault.update(id, parseJson(body))));
      if (method === "DELETE" && sub === "") {
        vault.remove(id);
        return empty();
      }
      if (method === "POST" && sub === "/rotate") return json(200, roundEntry(vault.rotate(id, parseJson(body))));
      if (method === "PUT" && sub === "/password") return json(200, roundEntry(vault.changePassword(id, utf8(body))));
      if (method === "POST" && sub === "/password") {
        return text(200, vault.password(id, url.searchParams.get("history")));
      }
    }
    return error(404, "not found");
  }

  /** The browser bridge's part of the API (docs/API.md "Browsers"); null: another route. */
  private routeBrowsers(method: string, path: string, body: Buffer): MockResponse | null {
    const vault = this.dir.current;
    const bridge = this.bridge;
    const route = `${method} ${path}`;
    if (route === "PUT /api/settings/browser-access") {
      vault.requireUnlocked();
      const enabled = (parseJson(body) as { enabled?: unknown }).enabled;
      if (typeof enabled !== "boolean") throw new HttpError(400, "enabled is required");
      vault.requireWritable();
      vault.browserAccess = enabled;
      return json(200, { browserAccess: vault.browserAccess });
    }
    if (!path.startsWith("/api/browsers")) return null;
    vault.requireUnlocked();
    if (route === "GET /api/browsers") return json(200, bridge.list(vault.browserAccess));
    if (route === "POST /api/browsers/pairings/remove-all") return json(200, { removed: bridge.removeAll() });
    if (route === "GET /api/browsers/hosts") return json(200, bridge.hostsReport());
    if (route === "POST /api/browsers/hosts/setup") return json(200, bridge.setUpHosts());
    if (route === "POST /api/browsers/hosts/remove") return json(200, bridge.removeHosts());
    if (route === "POST /api/browsers/pairing/cancel") {
      bridge.pending = null;
      return empty();
    }
    if (route === "POST /api/browsers/notices/seen") {
      const ids = (parseJson(body) as { ids?: unknown }).ids;
      bridge.seen(Array.isArray(ids) ? ids.filter((i): i is string => typeof i === "string") : null);
      return empty();
    }
    const w = /^\/api\/browsers\/pairings\/([0-9a-f]{32})\/write$/.exec(path);
    if (w && method === "PUT") {
      const enabled = (parseJson(body) as { enabled?: unknown }).enabled;
      if (typeof enabled !== "boolean") return error(400, "enabled is required");
      bridge.setWrite(w[1]!, enabled);
      return json(200, { write: enabled });
    }
    const ids = /^\/api\/browsers\/pairings\/([0-9a-f]{32})\/identities$/.exec(path);
    if (ids && method === "PUT") {
      const enabled = (parseJson(body) as { enabled?: unknown }).enabled;
      if (typeof enabled !== "boolean") return error(400, "enabled is required");
      bridge.setIdentities(ids[1]!, enabled);
      return json(200, { identities: enabled });
    }
    const p = /^\/api\/browsers\/pairings\/([0-9a-f]{32})$/.exec(path);
    if (p && method === "DELETE") {
      bridge.remove(p[1]!);
      return empty();
    }
    const h = /^\/api\/browsers\/health\/([0-9a-f]{16})\/shown$/.exec(path);
    if (h && method === "POST") {
      bridge.healthShown(h[1]!);
      return empty();
    }
    const k = /^\/api\/browsers\/picks\/([0-9a-f]{16})\/(choose|cancel|sites)$/.exec(path);
    if (k && method === "POST" && k[2] === "sites") {
      const { entry } = parseJson(body) as { entry?: unknown };
      if (bridge.pick === null || bridge.pick.id !== k[1] || typeof entry !== "string") return error(404, "Not found");
      return json(200, mockSites(vault.getDetails(entry).urls, bridge.pick.origin));
    }
    if (k && method === "POST") {
      if (k[2] === "cancel") {
        bridge.cancelPick(k[1]!);
        return empty();
      }
      const { entry, addWebsite, otherSite } = parseJson(body) as { entry?: unknown; addWebsite?: unknown; otherSite?: unknown };
      if (typeof entry !== "string") return error(400, "entry is required");
      const details = vault.getDetails(entry);
      if (details.kind !== "login" || details.trashed !== null) return error(404, "Not found");
      const origin = bridge.pick?.origin ?? "";
      if (addWebsite === true) vault.requireWritable();
      if (addWebsite === true && otherSite !== true && !mockSites(details.urls, origin).related) {
        return error(400, "This page is none of the login's websites: confirm adding it", "VALUE_REQUIRED", { what: "otherSite" });
      }
      bridge.choosePick(k[1]!, entry, addWebsite === true);
      if (addWebsite === true && !details.urls.includes(origin)) {
        vault.editContent(entry, { ...details, urls: [...details.urls, origin] });
      }
      return empty();
    }
    const c = /^\/api\/browsers\/confirmations\/([0-9a-f]{16})\/(allow|refuse|remove-pairing|reprompt)$/.exec(path);
    if (c && method === "POST") {
      const id = c[1]!;
      switch (c[2]) {
        case "allow":
          bridge.allow(id);
          break;
        case "refuse":
          bridge.refuse(id);
          break;
        case "remove-pairing":
          bridge.removePairingOf(id);
          break;
        default: {
          const reEntry = readReEntry(frameFields(body, RE_ENTRY_FIELDS), 0);
          vault.verifyReEntry(reEntry.keyFile, reEntry.master);
          bridge.grant(id);
        }
      }
      return empty();
    }
    return error(404, "Not found");
  }

  /** Kinds, fields, codes, re-prompt, attachments, the trash and settings (vault format 7); null: another route. */
  private async routeFormat7(method: string, path: string, body: Buffer): Promise<MockResponse | null> {
    const vault = this.dir.current;
    const route = `${method} ${path}`;
    if (route === "GET /api/settings") {
      vault.requireUnlocked();
      return json(200, { cardNumberHint: vault.cardNumberHint, browserAccess: vault.browserAccess });
    }
    if (route === "GET /api/trash") return json(200, vault.trash().map(roundEntry));
    if (route === "GET /api/health") return json(200, vault.passwordHealth());
    if (route === "POST /api/health") {
      const breachFile = (parseJson(body) as { breachFile?: unknown }).breachFile;
      if (typeof breachFile !== "string" || breachFile.trim() === "") {
        throw new HttpError(400, "The path of the Pwned Passwords file is required", "VALUE_REQUIRED", { what: "breachFile" });
      }
      const report = vault.passwordHealth(breachFile.trim());
      this.breachFile = breachFile.trim();
      return json(200, { ...report, breachFile: this.breachFile, breachFileRemembered: "saved" });
    }
    if (route === "DELETE /api/health/breach-file") {
      vault.requireUnlocked();
      this.breachFile = null;
      return empty();
    }
    if (route === "POST /api/tags/rename") return json(200, vault.renameTag(parseJson(body)));
    if (route === "POST /api/reprompt") {
      const reEntry = readReEntry(frameFields(body, RE_ENTRY_FIELDS), 0);
      await this.delay(1000); // Argon2id
      return json(200, { openUntil: vault.openReprompt(reEntry.keyFile, reEntry.master) });
    }
    if (route === "POST /api/entries/login") {
      const fields = frameFieldsAtLeast(body);
      if (fields.length < 2) throw new HttpError(400, "Malformed request");
      const parsed = parseJson(Buffer.from(fields[0]!));
      return json(201, roundEntry(vault.createLogin(parsed, utf8(fields[1]!), fields.slice(2).map(utf8))));
    }
    if (route === "POST /api/entries/kinds") {
      const fields = frameFieldsAtLeast(body);
      const parsed = parseJson(Buffer.from(fields[0]!));
      return json(201, vault.createKind(parsed, fields.slice(1).map(utf8)));
    }
    const a = /^\/api\/entries\/([^/]+)\/attachments(?:\/([^/]+)(\/content)?)?$/.exec(path);
    if (a) {
      const id = decodeURIComponent(a[1]!);
      const attachment = a[2] === undefined ? null : decodeURIComponent(a[2]);
      if (attachment === null && method === "GET") return json(200, vault.attachments(id));
      if (attachment === null && method === "POST") {
        const [name, content] = frameFields(body, 2);
        return json(201, vault.attach(id, utf8(name!), content!));
      }
      if (attachment !== null && a[3] === "/content" && method === "POST") {
        const file = vault.attachmentContent(id, attachment);
        return {
          status: 200,
          headers: {
            ...SECURITY_HEADERS,
            "Content-Type": "application/octet-stream",
            "Content-Disposition": `attachment; filename="${file.name.replace(/[^\x20-\x7e]|["\\]/g, "_")}"; filename*=UTF-8''${encodeURIComponent(file.name)}`,
          },
          body: new Uint8Array(file.bytes),
        };
      }
      if (attachment !== null && a[3] === undefined && method === "DELETE") {
        vault.detach(id, attachment);
        return empty();
      }
      return error(405, "Method not allowed");
    }
    const f = /^\/api\/entries\/([^/]+)\/fields(?:\/([^/]+)(\/value|\/code)?)?$/.exec(path);
    if (f) {
      const id = decodeURIComponent(f[1]!);
      const field = f[2] === undefined ? null : decodeURIComponent(f[2]);
      const sub = f[3] ?? "";
      if (field === null && method === "POST") {
        const [spec, secret] = frameFields(body, 2);
        return json(201, vault.addField(id, parseJson(Buffer.from(spec!)), utf8(secret!)));
      }
      if (field === null && method === "PUT") return json(200, vault.reorderFields(id, parseJson(body)));
      if (field !== null && sub === "" && method === "PUT") {
        const [spec, secret] = frameFields(body, 2);
        return json(200, vault.updateField(id, field, parseJson(Buffer.from(spec!)), utf8(secret!)));
      }
      if (field !== null && sub === "" && method === "DELETE") return json(200, vault.removeField(id, field, body.length === 0 ? undefined : parseJson(body)));
      if (field !== null && sub === "/value" && method === "POST") return text(200, vault.fieldValue(id, field));
      if (field !== null && sub === "/code" && method === "GET") return json(200, vault.fieldCode(id, field, this.now()));
      return error(405, "Method not allowed");
    }
    const e = /^\/api\/entries\/([^/]+)(\/content|\/trash|\/restore|\/keep-version|\/delete-version)?$/.exec(path);
    if (e) {
      const id = decodeURIComponent(e[1]!);
      const sub = e[2] ?? "";
      if (method === "GET" && sub === "") return json(200, vault.getDetails(id));
      if (method === "PUT" && sub === "/content") return json(200, vault.editContent(id, parseJson(body)));
      if (method === "POST" && sub === "/trash") return json(200, roundEntry(vault.moveToTrash(id)));
      if (method === "POST" && sub === "/restore") return json(200, roundEntry(vault.restore(id)));
      if (method === "POST" && sub === "/keep-version") return json(200, vault.keepConflictVersion(id));
      if (method === "POST" && sub === "/delete-version") {
        vault.deleteConflictVersion(id);
        return empty();
      }
    }
    return null;
  }
}

/** Every JSON body is an object; `null` (or any other non-object) is a 400 like on the server. */
function parseJson(body: Uint8Array): unknown {
  let value: unknown;
  try {
    value = JSON.parse(utf8(body));
  } catch {
    throw new HttpError(400, "invalid JSON");
  }
  if (typeof value !== "object" || value === null || Array.isArray(value)) throw new HttpError(400, "JSON object expected");
  return value;
}

/** A secret frame of any number of fields (at least one), e.g. POST /api/entries/kinds. */
function frameFieldsAtLeast(body: Uint8Array): Uint8Array[] {
  const fields: Uint8Array[] = [];
  let offset = 0;
  while (offset < body.length) {
    if (offset + 4 > body.length) throw new HttpError(400, "Malformed request");
    const n = new DataView(body.buffer, body.byteOffset + offset, 4).getUint32(0);
    if (offset + 4 + n > body.length) throw new HttpError(400, "Malformed request");
    fields.push(body.subarray(offset + 4, offset + 4 + n));
    offset += 4 + n;
  }
  if (fields.length === 0) throw new HttpError(400, "Malformed request");
  return fields;
}

function frameFields(body: Uint8Array, n: number): Uint8Array[] {
  try {
    return parseSecretFrame(body, n);
  } catch {
    throw new HttpError(400, "Malformed request");
  }
}

/** Fields of a master re-entry (docs/API.md "Re-entry"): kind (one byte, 1), key file text, passphrase. */
const RE_ENTRY_FIELDS = 3;

/** A master re-entry at `index`; key file "" = none (the server then uses the preloaded one). */
function readReEntry(fields: Uint8Array[], index: number): { keyFile: string; master: string } {
  const kind = fields[index]!;
  if (kind.length !== 1) throw new HttpError(400, "Malformed request");
  if (kind[0] !== 1) throw new HttpError(400, "This version confirms sensitive operations with the master passphrase only");
  const master = utf8(fields[index + 2]!);
  if (master === "") throw new HttpError(400, "The master passphrase is required");
  return { keyFile: ascii(fields[index + 1]!).trim(), master };
}

/** The key file choice byte of a master slot spec. */
function choiceOf(field: Uint8Array): number {
  if (field.length !== 1) throw new HttpError(400, "Malformed request");
  return field[0]!;
}

const utf8 = (b: Uint8Array): string => Buffer.from(b).toString("utf8");
const ascii = (b: Uint8Array): string => Buffer.from(b).toString("ascii");

const round1 = (v: number): number => Math.round(v * 10) / 10;

function roundEntry<T extends { entropyBits: number | null }>(e: T): T {
  return { ...e, entropyBits: e.entropyBits === null ? null : round1(e.entropyBits) };
}

const SECURITY_HEADERS: Record<string, string> = {
  "Cache-Control": "no-store",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "Cross-Origin-Opener-Policy": "same-origin",
  "Cross-Origin-Resource-Policy": "same-origin",
};

function json(status: number, value: unknown): MockResponse {
  return { status, headers: { ...SECURITY_HEADERS, "Content-Type": "application/json" }, body: JSON.stringify(value) };
}

function text(status: number, value: string): MockResponse {
  return { status, headers: { ...SECURITY_HEADERS, "Content-Type": "text/plain; charset=utf-8" }, body: value };
}

function empty(): MockResponse {
  return { status: 204, headers: { ...SECURITY_HEADERS }, body: "" };
}

export function error(status: number, message: string, reason: string | null = null, fields: Record<string, unknown> = {}): MockResponse {
  return json(status, reason === null ? { ...fields, error: message } : { ...fields, error: message, reason });
}

/** A recovery code offered (POST /api/slots/recovery/new, POST /api/recover/start): the code, its groups and number in headers. */
function offerResponse(offer: RecoveryOfferState): MockResponse {
  const res = text(200, offer.code);
  res.headers["X-Recovery-Groups"] = `${offer.groups[0]},${offer.groups[1]}`;
  res.headers["X-Recovery-Sequence"] = String(offer.sequence);
  return res;
}

/** Allowed in the restricted state RECOVERING. */
const ALWAYS_ROUTES = new Set(["GET /api/state", "POST /api/lock", "POST /api/quit", "POST /api/ping", "POST /api/passphrase"]);

/**
 * The mock's stand-in for an age file: the real header line, then the SHA-256 of the
 * passphrase and the CSV in base64. NOT encryption – dev and tests only; the real server
 * writes age v1 (docs/API.md).
 */
/** A password-hashing KDF (scrypt), not a plain hash, even in the mock: the check never invites copying a weak pattern. */
function mockPassphraseCheck(passphrase: string): string {
  return scryptSync(passphrase, "hatchlock-mock-age", 32, { N: 1 << 14, r: 8, p: 1 }).toString("base64");
}

function mockAge(csv: string, passphrase: string): string {
  const check = mockPassphraseCheck(passphrase);
  return `age-encryption.org/v1\n-> scrypt bW9jay1zYWx0LW5vdC1yZWFs 20\n${check}\n--- mock\n${Buffer.from(csv, "utf8").toString("base64")}`;
}

function openMockAge(file: string, passphrase: string): Uint8Array {
  if (!file.startsWith("age-encryption.org/")) throw new HttpError(400, "This is not an age file.", "NOT_AN_AGE_FILE");
  const lines = file.split("\n");
  if (lines.length !== 5 || lines[3] !== "--- mock") {
    throw new HttpError(400, "The age file is damaged or was modified: malformed header line.", "AGE_DAMAGED");
  }
  if (mockPassphraseCheck(passphrase) !== lines[2]) {
    throw new HttpError(401, "Wrong passphrase for this file (or it was not encrypted with a passphrase you know).", "WRONG_EXPORT_PASSPHRASE");
  }
  return new Uint8Array(Buffer.from(lines[4]!, "base64"));
}

/**
 * The mock's stand-in for a password-protected Bitwarden export: {"encrypted":true,"passwordProtected":true,
 * "salt":<the password>,"data":<base64 of the JSON>}. NOT encryption – dev and tests only; the real server
 * opens Bitwarden's files (PBKDF2 or Argon2id, AES-CBC with HMAC, docs/API.md).
 */
function openMockBitwarden(file: string, password: string): Uint8Array {
  let doc: { encrypted?: boolean; passwordProtected?: boolean; salt?: string; data?: string };
  try {
    doc = JSON.parse(file) as typeof doc;
  } catch {
    throw new HttpError(400, "The file is not valid JSON");
  }
  if (doc.encrypted !== true || doc.passwordProtected !== true) throw new HttpError(400, "This is not an age file.", "NOT_AN_AGE_FILE");
  if (doc.salt !== password) throw new HttpError(401, "Wrong password for this Bitwarden export", "WRONG_EXPORT_PASSPHRASE");
  return new Uint8Array(Buffer.from(doc.data ?? "", "base64"));
}

function exportResponse(
  type: string,
  extension: string,
  vaultName: string,
  count: number,
  body: string,
  skipped: string[] = [],
  notices: { reason: string; data: Record<string, unknown>; message: string }[] | null = null,
): MockResponse {
  const date = new Date().toISOString().slice(0, 10);
  return {
    status: 200,
    headers: {
      ...SECURITY_HEADERS,
      "Content-Type": type,
      "Content-Disposition": `attachment; filename="hatchlock-${vaultName}-${date}${extension}"`,
      "X-Export-Entries": String(count),
      // values left out because they are damaged: a percent-encoded JSON array (docs/API.md "Export")
      ...(skipped.length > 0 ? { "X-Export-Skipped": encodeURIComponent(JSON.stringify(skipped)) } : {}),
      // the complete export: its warnings in English and with their codes (docs/API.md "Message codes")
      ...(notices !== null
        ? {
            "X-Export-Warnings": encodeURIComponent(JSON.stringify(notices.map((n) => n.message))),
            "X-Export-Notices": encodeURIComponent(JSON.stringify(notices)),
          }
        : {}),
    },
    body,
  };
}

const OCTET_ROUTES = new Set([
  "POST /api/vault",
  "POST /api/slots/recovery",
  "POST /api/recover/start",
  "POST /api/recover/finish",
  "POST /api/unlock",
  "PUT /api/vault/master",
  "POST /api/vault/rekey/new",
  "POST /api/vault/rekey",
  "POST /api/entries/stored",
  "POST /api/entries/import-with-master",
  "POST /api/import/csv",
  "POST /api/import/age",
  "POST /api/import/encrypted",
  "POST /api/export/age",
  "POST /api/export/json-age",
  "POST /api/export/selected",
  "POST /api/export/json",
  "POST /api/export/csv",
  "POST /api/reprompt",
  "POST /api/entries/kinds",
  "POST /api/entries/login",
  "POST /api/rotation/forget",
  "POST /api/slots/remove",
  "POST /api/sync/devices/remove",
  "POST /api/sync/slots/master",
  "POST /api/sync/slots/confirm",
  "POST /api/sync/slots/keep",
  "POST /api/sync/join",
  "POST /api/sync/rekey/preview",
  "POST /api/sync/rekey/take",
  "POST /api/sync/rekey/keep",
]);

/** Replaced by PUT /api/vault/master in vault format 6: the server answers 404. */
const REMOVED_ROUTES = new Set(["POST /api/vault/master", "PUT /api/vault/keyfile", "DELETE /api/vault/keyfile"]);

const isOctetRoute = (route: string): boolean =>
  OCTET_ROUTES.has(route) ||
  /^PUT \/api\/entries\/[^/]+\/password$/.test(route) ||
  /^(POST|PUT) \/api\/entries\/[^/]+\/fields(\/[^/]+)?$/.test(route) && !/^PUT \/api\/entries\/[^/]+\/fields$/.test(route) ||
  /^POST \/api\/entries\/[^/]+\/attachments$/.test(route) ||
  /^POST \/api\/browsers\/confirmations\/[^/]+\/reprompt$/.test(route);

/** 415 like the real server: octet-stream for secrets, JSON for JSON endpoints with a body. */
function checkContentType(route: string, header: string | undefined, bodyLength: number): void {
  const type = (header ?? "").split(";")[0]!.trim().toLowerCase();
  if (route === "POST /api/slots/recovery/new" && bodyLength === 0) return; // without a re-entry: no body
  if (isOctetRoute(route) || route === "POST /api/slots/recovery/new") {
    if (type !== "application/octet-stream") throw new HttpError(415, "expected application/octet-stream");
  } else if (bodyLength > 0 && type !== "application/json") {
    throw new HttpError(415, "expected application/json");
  }
}

/** The mock's sites of websites: the last two labels of the host (the app uses the Public Suffix List). */
function mockSites(urls: readonly string[], page: string): { sites: string[]; related: boolean } {
  const site = (url: string): string | null => {
    try {
      const host = new URL(url).hostname;
      return host.split(".").slice(-2).join(".");
    } catch {
      return null;
    }
  };
  const sites = [...new Set(urls.map(site).filter((s): s is string => s !== null))];
  return { sites, related: sites.includes(site(page) ?? "") };
}
