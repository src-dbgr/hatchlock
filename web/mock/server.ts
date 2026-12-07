import { scryptSync } from "node:crypto";
import { entropyBits } from "./entropy.ts";
import { suggestPassphrase } from "./passphrase.ts";
import { parseSecretFrame } from "../src/lib/secretFrame.ts";
import { parseUnlockFrame } from "../src/lib/unlockFrame.ts";
import { DEV_KEY_FILE, HttpError, newKeyFileText, validatePolicy, type ReadOnlyReason, type RecoveryOfferState } from "./vault.ts";
import { VaultDirectory } from "./vaults.ts";

export const BODY_LIMIT = 64 * 1024;
export const CSV_LIMIT = 5 * 1024 * 1024;
/** An encrypted export of up to 5 MiB of CSV, plus its passphrase, in a secret frame. */
export const AGE_IMPORT_LIMIT = CSV_LIMIT + 128 * 1024;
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
  body: string;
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
  /** File names of possible sync conflict copies in the vault folder (GET /api/vaults). */
  conflictCopies?: string[];
  /** "vault" is open read-only for this reason (GET /api/state "readOnly"; writes answer 409 VAULT_READ_ONLY). */
  readOnly?: ReadOnlyReason;
  /** "vault" was just updated to format 6 by its unlock (GET /api/state "formatUpdate", until it is locked). */
  formatUpdate?: { fromFormat: number; backup: string };
  /** "missing": "vault" has no recovery code yet ({M}, updated from format 5): the mandatory step is due. */
  recoveryCode?: "missing";
}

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
  private lastRequest: number;
  private readonly delay: (ms: number) => Promise<void>;
  private readonly now: () => number;

  constructor(options: MockOptions = {}) {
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
    if (options.formatUpdate !== undefined) this.dir.current.setFormatUpdate(options.formatUpdate);
    if (options.recoveryCode === "missing") this.dir.current.makeRecoveryCodeMissing();
    if (options.tooNewFormat !== undefined) this.dir.current.makeTooNew(options.tooNewFormat);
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
  }

  bodyLimit(method: string, pathname: string): number {
    if (method === "POST" && pathname === "/api/import/age") return AGE_IMPORT_LIMIT;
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

  private async route(req: MockRequest): Promise<MockResponse> {
    const url = new URL(req.url, "http://mock.invalid");
    const method = req.method;
    if (method === "OPTIONS") return error(403, "forbidden");
    if (req.headers.authorization !== `Bearer ${this.token}`) return error(403, "missing or invalid token");

    const dir = this.dir;
    const vault = dir.current;
    // Auto-lock after idleLockSeconds without API requests; every request (ping included) is
    // activity, except GET /api/state (the tab asks it when it becomes visible again).
    const now = this.now();
    if (now - this.lastRequest > vault.idleLockSeconds * 1000) vault.lock();
    if (!(method === "GET" && url.pathname === "/api/state")) this.lastRequest = now;

    const path = url.pathname;
    const route = `${method} ${path}`;
    const body = req.body;
    if (REMOVED_ROUTES.has(route)) return error(404, "Not found");
    checkContentType(route, req.headers["content-type"], body.length);

    // The restricted states (docs/API.md): RECOVERING allows only the end of the recover flow,
    // RECOVERY_CODE_REQUIRED only the steps that create the code; both the state, a suggestion,
    // the keep-alive, lock and quit.
    if (!ALWAYS_ROUTES.has(route)) {
      if (vault.state === "RECOVERING" && route !== "POST /api/recover/finish") {
        return error(423, "The vault is being recovered: set a new master passphrase and confirm the new recovery code, or cancel.", "RECOVERING");
      }
      if (vault.recoveryCodeDue() && route !== "POST /api/slots/recovery/new" && route !== "POST /api/slots/recovery") {
        return error(423, "Create the recovery code of this vault first; it opens once you have.", "RECOVERY_CODE_REQUIRED");
      }
    }

    if (route === "GET /api/state") return json(200, dir.info());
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
    if (route === "POST /api/vault/update") {
      vault.requireUnlocked();
      const fields = frameFields(body, RE_ENTRY_FIELDS + 1);
      const reEntry = readReEntry(fields, 0);
      const folder = utf8(fields[RE_ENTRY_FIELDS]!);
      await this.delay(2500); // Argon2id, backup, update
      vault.updateFormat(reEntry.keyFile, reEntry.master, folder, dir.currentName, dir.directory);
      return json(200, dir.info());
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
      return exportResponse("application/octet-stream", ".csv.age", dir.info().vault.name, vault.size(), mockAge(vault.exportCsv(), pass));
    }
    if (route === "POST /api/export/csv") {
      vault.requireUnlocked();
      const reEntry = readReEntry(frameFields(body, RE_ENTRY_FIELDS), 0);
      await this.delay(1500);
      vault.verifyReEntry(reEntry.keyFile, reEntry.master);
      return exportResponse("text/csv; charset=utf-8", ".csv", dir.info().vault.name, vault.size(), vault.exportCsv());
    }
    if (route === "POST /api/import/age") {
      vault.requireUnlocked();
      const mode = url.searchParams.get("mode");
      const duplicates = url.searchParams.get("duplicates") ?? "skip";
      if (mode !== "preview" && mode !== "import") throw new HttpError(400, "mode must be preview or import");
      if (duplicates !== "skip" && duplicates !== "add") throw new HttpError(400, "duplicates must be skip or add");
      const [passphrase, file] = frameFields(body, 2);
      if (passphrase!.length === 0) throw new HttpError(400, "The export passphrase is required");
      await this.delay(1500); // scrypt
      const csv = openMockAge(utf8(file!), utf8(passphrase!));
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

    const m = /^\/api\/entries\/([^/]+)(\/rotate|\/password|\/notes)?$/.exec(path);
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
      if (method === "POST" && sub === "/notes") return text(200, vault.movedNotes(id));
      if (method === "POST" && sub === "/password") {
        return text(200, vault.password(id, url.searchParams.get("history")));
      }
    }
    return error(404, "not found");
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

/** Allowed in the restricted states RECOVERING and RECOVERY_CODE_REQUIRED. */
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

function exportResponse(type: string, extension: string, vaultName: string, count: number, body: string): MockResponse {
  const date = new Date().toISOString().slice(0, 10);
  return {
    status: 200,
    headers: {
      ...SECURITY_HEADERS,
      "Content-Type": type,
      "Content-Disposition": `attachment; filename="hatchlock-${vaultName}-${date}${extension}"`,
      "X-Export-Entries": String(count),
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
  "POST /api/vault/update",
  "POST /api/entries/stored",
  "POST /api/entries/import-with-master",
  "POST /api/import/csv",
  "POST /api/import/age",
  "POST /api/export/age",
  "POST /api/export/csv",
]);

/** Replaced by PUT /api/vault/master in vault format 6: the server answers 404. */
const REMOVED_ROUTES = new Set(["POST /api/vault/master", "PUT /api/vault/keyfile", "DELETE /api/vault/keyfile"]);

const isOctetRoute = (route: string): boolean => OCTET_ROUTES.has(route) || /^PUT \/api\/entries\/[^/]+\/password$/.test(route);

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
