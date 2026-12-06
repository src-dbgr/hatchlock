import { createHmac, randomBytes, randomUUID } from "node:crypto";
import { parseCsv } from "./csv.ts";
import { entropyBits } from "./entropy.ts";
import { HttpError } from "./errors.ts";

export { HttpError };

// In-memory stand-in for the Java backend. NOT cryptographically meaningful: dev only.

export interface Policy {
  length: number;
  classes: string;
}

export interface Entry {
  id: string;
  site: string;
  url: string;
  username: string;
  notes: string;
  kind: "GENERATED" | "STORED";
  token: string | null;
  policy: Policy | null;
  entropyBits: number | null;
  historyCount: number;
  created: string;
  updated: string;
}

type Secret = { kind: "GENERATED"; token: string; policy: Policy } | { kind: "STORED"; password: string };

interface Fields {
  site: string;
  url: string;
  username: string;
  notes: string;
}

interface StoredEntry extends Fields {
  id: string;
  created: string;
  updated: string;
  current: Secret;
  history: Secret[]; // most recent first
}

/** Fixed key file for MOCK_KEYFILE=required|preloaded (dev only, not a secret). */
export const DEV_KEY_FILE = "spmk1:DEVDEVDEVDEVDEVDEVDEVDEVDEVDEVDEVDEVDEVDEVDEVDEV";

const KEY_FILE_PATTERN = /^spmk1:[A-Za-z0-9_-]{48}$/;

export function newKeyFileText(): string {
  return `spmk1:${randomBytes(36).toString("base64url")}\n`;
}

function validKeyFile(text: string): string {
  if (!KEY_FILE_PATTERN.test(text)) throw new HttpError(400, "invalid key file");
  return text;
}

const ALPHABETS: Record<string, string> = {
  l: "abcdefghijklmnopqrstuvwxyz",
  u: "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
  d: "0123456789",
  s: "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~",
};

const MAX_HISTORY = 5;
const MAX_STORED_PASSWORD = 4096;

export function validatePolicy(value: unknown): Policy {
  if (typeof value !== "object" || value === null) throw new HttpError(400, "policy is missing");
  const { length, classes } = value as Record<string, unknown>;
  if (typeof length !== "number" || !Number.isInteger(length) || length < 8 || length > 128) {
    throw new HttpError(400, "length must be between 8 and 128");
  }
  if (typeof classes !== "string" || classes.length === 0 || !/^l?u?d?s?$/.test(classes)) {
    throw new HttpError(400, "classes must be a non-empty subset of \"luds\" in that order");
  }
  const bits = entropyBits(length, classes);
  if (bits < 64) throw new HttpError(400, `policy too weak: ${bits.toFixed(1)} bits (minimum 64)`);
  return { length, classes };
}

function text(value: unknown, field: string, max: number, required = false): string {
  if (value === undefined || value === null) value = "";
  if (typeof value !== "string") throw new HttpError(400, `${field} must be a string`);
  const length = value.length; // UTF-16 code units, like Java's String.length
  if (required && value.trim() === "") throw new HttpError(400, `${field} is required`);
  if (length > max) throw new HttpError(400, `${field} is longer than ${max} characters`);
  return value;
}

function fields(body: unknown): Fields {
  if (typeof body !== "object" || body === null) throw new HttpError(400, "JSON object expected");
  const b = body as Record<string, unknown>;
  return {
    site: text(b.site, "site", 200, true).trim(),
    url: text(b.url, "url", 2000).trim(),
    username: text(b.username, "username", 200).trim(),
    notes: text(b.notes, "notes", 4000),
  };
}

function storedPassword(password: string): string {
  const n = password.length; // UTF-16 code units, like the server
  if (n === 0) throw new HttpError(400, "the password is empty");
  if (n > MAX_STORED_PASSWORD) throw new HttpError(400, `the password is longer than ${MAX_STORED_PASSWORD} characters`);
  return password;
}

/** The server's message for a vault of a newer format (VaultFormat.tooNewMessage). */
function tooNewMessage(format: number): string {
  const install = format === 6 ? "Install Hatchlock 2.0 or newer to open it." : "Install the latest Hatchlock to open it.";
  return `This vault was created or updated by a newer Hatchlock (vault format ${format}); this version reads vault formats up to 5. ${install} Nothing was changed.`;
}

/** The vault format this version writes. */
export const CURRENT_FORMAT = 6;

export type ReadOnlyReason = "NOT_INTERACTIVE" | "BACKUP_COPY" | "NOT_WRITABLE" | "UPDATE_FAILED" | "NEWER_SLOT";

/** Messages like the server's (SqliteVault), for a vault of the older format 5 where it matters. */
const READ_ONLY_MESSAGES: Record<ReadOnlyReason, string> = {
  NOT_INTERACTIVE:
    "This vault has the older format 5, and only an interactive unlock updates it to format 6: open it once in the app, or run any hatch command in a terminal. Until then it opens read-only.",
  BACKUP_COPY:
    "This file is a copy in backups/, which is opened read-only and never updated. To use it as a vault, take it in under a new name: hatch vaults restore /home/dev/.hatchlock/backups/vault.db <name>",
  NOT_WRITABLE: "The vault folder cannot be written (a read-only medium or folder), so the vault is opened read-only.",
  UPDATE_FAILED:
    "This vault could not be updated to format 6, so it is open read-only in its format 5: No space left on device Nothing was changed; the next unlock tries again.",
  NEWER_SLOT:
    "This vault has a way to unlock it that only a newer Hatchlock knows, so this version opens it read-only. Install the latest Hatchlock to change it.",
};

export interface ReadOnlyState {
  reason: ReadOnlyReason;
  message: string;
  mayUpdate: boolean;
}

/** An absolute folder path (POSIX or Windows), like the server's check; 400 otherwise. */
function backupFolder(text: string): string {
  const folder = text.trim();
  if (folder === "") throw new HttpError(400, "Choose a folder for the backup");
  if (!folder.startsWith("/") && !/^[A-Za-z]:[\\/]/.test(folder)) throw new HttpError(400, "Give the full path of the folder");
  return folder.length > 1 ? folder.replace(/[\\/]+$/, "") : folder;
}

function newToken(): string {
  return `spm1:${randomBytes(80).toString("base64url")}`;
}

const duplicateKey = (site: string, username: string): string => `${site.toLowerCase()}\n${username.toLowerCase()}`;

export type DuplicateMode = "skip" | "add";

export class MockVault {
  state: "UNINITIALIZED" | "LOCKED" | "UNLOCKED" | "TOO_NEW" = "UNINITIALIZED";
  /** Vault format of a TOO_NEW vault (written by a newer version), else 0. */
  private tooNewFormat = 0;
  private master: string | null = null;
  /** Derivation secret, fixed at creation: changing the master keeps every password. */
  private seedSecret = randomBytes(32).toString("hex");
  /** Key file text protecting the vault, or null. */
  private keyFile: string | null = null;
  /** Simulates `--keyfile <file>` on the start command. */
  preloadedKeyFile: string | null = null;
  private entries = new Map<string, StoredEntry>();
  /** Tokens made by this vault ("same salt"); any other token needs the master (MASTER_REQUIRED). */
  private knownTokens = new Set<string>();
  /** Vault format of an existing vault (an older one only with makeReadOnly("UPDATE_FAILED" | "NOT_INTERACTIVE")). */
  private format = CURRENT_FORMAT;
  /** Why nothing can be written (GET /api/state "readOnly"); null: writable. */
  readOnly: ReadOnlyState | null = null;
  /** The unlock that updated the format, told until the vault is locked. */
  formatUpdate: { fromFormat: number; backup: string } | null = null;

  constructor(
    readonly idleLockSeconds: number,
    readonly minMasterLength: number,
  ) {}

  seed(master: string, unlocked: boolean): void {
    this.master = master;
    this.state = "UNLOCKED";
    const add = (site: string, url: string, username: string, notes: string, policy: Policy, rotations = 0) => {
      const e = this.create({ site, url, username, notes, policy });
      for (let i = 0; i < rotations; i++) this.rotate(e.id, { policy });
    };
    add("github.com", "https://github.com/login", "octocat", "", { length: 32, classes: "luds" }, 2);
    add("Bank", "https://bank.example", "jane.doe", "Customer number on the card.", { length: 20, classes: "lud" });
    add("router admin", "http://192.168.1.1", "admin", "", { length: 16, classes: "ld" });
    add("mail.example.org", "", "jane@example.org", "", { length: 64, classes: "luds" }, 1);
    add("Wi-Fi", "javascript:alert(1)", "", "URL is not http(s), so it is not shown as a link.", {
      length: 24,
      classes: "lu",
    });
    const library = this.createStored({ site: "City library", url: "https://library.example", username: "1234-5678", notes: "PIN only digits." }, "4711");
    this.changePassword(library.id, "0815");
    this.createStored({ site: "netflix.com", url: "https://www.netflix.com/login", username: "jane@example.org", notes: "" }, "Summer2019!");
    this.state = unlocked ? "UNLOCKED" : "LOCKED";
  }

  /** Turns this vault into one a newer version wrote (format 6 is read from version 2.0 on). */
  makeTooNew(format: number): void {
    this.state = "TOO_NEW";
    this.tooNewFormat = format;
  }

  /**
   * Opens the vault read-only (tests and dev): every writing request answers 409 VAULT_READ_ONLY
   * with the message. UPDATE_FAILED and NOT_INTERACTIVE leave it in the older format 5; only
   * UPDATE_FAILED may be retried (POST /api/vault/update). null makes it writable again.
   */
  makeReadOnly(reason: ReadOnlyReason | null, message?: string): void {
    if (reason === null) {
      this.readOnly = null;
      this.format = CURRENT_FORMAT;
      return;
    }
    this.readOnly = { reason, message: message ?? READ_ONLY_MESSAGES[reason], mayUpdate: reason === "UPDATE_FAILED" };
    this.format = reason === "UPDATE_FAILED" || reason === "NOT_INTERACTIVE" ? 5 : CURRENT_FORMAT;
  }

  /** Like an unlock that updated the vault to format 6 (tests and dev); cleared by lock(). */
  setFormatUpdate(update: { fromFormat: number; backup: string } | null): void {
    this.formatUpdate = update;
  }

  private requireWritable(): void {
    if (this.readOnly !== null) throw new HttpError(409, this.readOnly.message, "VAULT_READ_ONLY");
  }

  private tooNewError(): HttpError {
    return new HttpError(409, tooNewMessage(this.tooNewFormat), "VAULT_TOO_NEW");
  }

  info() {
    return {
      tooNew:
        this.state === "TOO_NEW"
          ? {
              format: this.tooNewFormat,
              requiredVersion: this.tooNewFormat === 6 ? "2.0" : null,
              message: tooNewMessage(this.tooNewFormat),
              backups: [] as string[],
            }
          : null,
      state: this.state,
      kdf: { memoryMiB: 1024, iterations: 2, parallelism: 4 },
      idleLockSeconds: this.idleLockSeconds,
      minMasterLength: this.minMasterLength,
      keyFile: { required: this.keyFile !== null, preloaded: this.preloadedKeyFile !== null },
      format: this.state === "UNINITIALIZED" || this.state === "TOO_NEW" ? 0 : this.format,
      readOnly: this.state === "UNINITIALIZED" || this.state === "TOO_NEW" ? null : this.readOnly,
      slots: { master: this.master !== null && this.state !== "TOO_NEW", keyFile: this.keyFile !== null, passkeys: 0, recovery: false, devices: 0, unknown: 0 },
      formatUpdate: this.state === "UNLOCKED" ? this.formatUpdate : null,
    };
  }

  setSeedKeyFile(text: string | null, preloaded: boolean): void {
    this.keyFile = text;
    this.preloadedKeyFile = preloaded ? text : null;
  }

  private checkMinLength(master: string): void {
    if ([...master.normalize("NFC")].length < this.minMasterLength) {
      throw new HttpError(400, `master passphrase must have at least ${this.minMasterLength} characters`);
    }
  }

  createVault(master: string, keyFile: string): void {
    if (this.state === "TOO_NEW") throw this.tooNewError();
    if (this.state !== "UNINITIALIZED") throw new HttpError(409, "vault already exists");
    this.checkMinLength(master);
    this.keyFile = keyFile === "" ? null : validKeyFile(keyFile);
    this.master = master.normalize("NFC");
    this.state = "UNLOCKED";
  }

  /** Key file and master check shared by unlock, master change and import-with-master. */
  private checkCredentials(master: string, keyFileFromRequest: string | null): void {
    if (keyFileFromRequest !== null) {
      const keyFile = keyFileFromRequest !== "" ? keyFileFromRequest : (this.preloadedKeyFile ?? "");
      if (this.keyFile !== null) {
        if (keyFile === "") throw new HttpError(400, "This vault needs its key file", "KEY_FILE_REQUIRED");
        if (keyFile !== this.keyFile) throw new HttpError(401, "Wrong key file", "WRONG_KEY_FILE");
      }
    }
    if (master.normalize("NFC") !== this.master) throw new HttpError(401, "Wrong master passphrase", "WRONG_MASTER");
  }

  unlock(master: string, keyFileFromRequest: string): void {
    if (this.state === "TOO_NEW") throw this.tooNewError();
    if (this.state === "UNINITIALIZED") throw new HttpError(409, "vault does not exist yet");
    this.checkCredentials(master, keyFileFromRequest);
    this.state = "UNLOCKED";
  }

  /**
   * The key file of a master slot spec (PUT /api/vault/master): choice 0 none, 1 the text given,
   * 2 the key file given at start. Like the server's newKeyFileOf: 400 for anything else.
   */
  newKeyFileOf(choice: number, text: string): string | null {
    switch (choice) {
      case 0:
        if (text !== "") throw new HttpError(400, "Malformed request");
        return null;
      case 1:
        if (text === "") throw new HttpError(400, "The key file is missing");
        return validKeyFile(text.trim());
      case 2:
        if (text !== "") throw new HttpError(400, "Malformed request");
        if (this.preloadedKeyFile === null) throw new HttpError(400, "The app was not started with --keyfile");
        return this.preloadedKeyFile;
      default:
        throw new HttpError(400, "Malformed request");
    }
  }

  /**
   * PUT /api/vault/master: a new master slot, the only way to change the master passphrase or the
   * key file. The re-entry is the current master and key file ("" = none or the preloaded one);
   * `newKeyFile` is the key file of the new slot (null = none). Like the server: 409
   * VAULT_READ_ONLY, then 400 SAME_MASTER (same passphrase after NFC and the same key file,
   * whether or not the re-entry is right), then the re-entry (KEY_FILE_REQUIRED, WRONG_KEY_FILE,
   * WRONG_MASTER).
   */
  setMaster(reEntryKeyFile: string, reEntryMaster: string, newKeyFile: string | null, newMaster: string): void {
    this.requireUnlocked();
    this.checkMinLength(newMaster);
    this.requireWritable();
    const sameMaster = reEntryMaster.normalize("NFC") === newMaster.normalize("NFC");
    if (sameMaster && newKeyFile === this.keyFile) {
      throw new HttpError(400, "The new master passphrase is the same as the current one.", "SAME_MASTER");
    }
    this.checkCredentials(reEntryMaster, reEntryKeyFile);
    this.master = newMaster.normalize("NFC");
    this.keyFile = newKeyFile;
  }

  /** Checks a re-entry (an export): the key file of a vault with one, then the master. Writes nothing. */
  verifyReEntry(keyFile: string, master: string): void {
    this.requireUnlocked();
    this.checkCredentials(master, keyFile);
  }

  /**
   * POST /api/vault/update: retries the failed update of the older format with the backup in
   * `folder` (absolute). Only for UPDATE_FAILED; another read-only reason answers 409
   * VAULT_READ_ONLY, a vault of the current format 409. Returns nothing; the state tells the update.
   */
  updateFormat(keyFile: string, master: string, folder: string, vaultName: string, vaultFolder: string): void {
    this.requireUnlocked();
    const target = backupFolder(folder);
    if (target === vaultFolder) {
      throw new HttpError(400, "Choose another folder than the vault's own: a copy there would be taken for a vault.");
    }
    if (this.readOnly === null && this.format === CURRENT_FORMAT) throw new HttpError(409, "The vault has the current format already");
    if (this.readOnly !== null && !this.readOnly.mayUpdate) throw new HttpError(409, this.readOnly.message, "VAULT_READ_ONLY");
    this.checkCredentials(master, keyFile);
    const fromFormat = this.format;
    this.format = CURRENT_FORMAT;
    this.readOnly = null;
    const separator = /^[A-Za-z]:/.test(target) ? "\\" : "/";
    this.formatUpdate = { fromFormat, backup: `${target === "/" ? "" : target}${separator}${vaultName}-format${fromFormat}.db` };
    this.oldCopies = [...this.oldCopies, this.formatUpdate.backup].sort();
  }

  /** Copies of this vault that open with an earlier master (GET /api/vault/backups); tests set them. */
  private oldCopies: string[] = [];

  setOldCopies(files: readonly string[]): void {
    this.oldCopies = [...files].sort();
  }

  /** GET /api/vault/backups: unlocked only (423 when locked). */
  listOldCopies(): string[] {
    this.requireUnlocked();
    return [...this.oldCopies];
  }

  /**
   * POST /api/vault/backups/trash: moves listed copies into `trash`; 400 for an empty list or a
   * file that is not in the current list (nothing is moved then). Returns the new paths.
   */
  trashOldCopies(body: unknown, trash: string): string[] {
    this.requireUnlocked();
    const files = typeof body === "object" && body !== null ? (body as Record<string, unknown>).files : undefined;
    if (!Array.isArray(files) || files.length === 0) throw new HttpError(400, "No files given");
    for (const file of files) {
      if (typeof file !== "string" || !this.oldCopies.includes(file)) throw new HttpError(400, `Not a copy of this vault: ${String(file)}`);
    }
    const chosen = files as string[];
    this.oldCopies = this.oldCopies.filter((f) => !chosen.includes(f));
    return chosen.map((f) => `${trash}/${f.slice(f.lastIndexOf("/") + 1)}`);
  }

  lock(): void {
    if (this.state === "UNLOCKED") this.state = "LOCKED";
    this.formatUpdate = null;
  }

  requireUnlocked(): void {
    if (this.state === "TOO_NEW") throw this.tooNewError();
    if (this.state === "UNINITIALIZED") throw new HttpError(409, "vault does not exist yet");
    if (this.state !== "UNLOCKED") throw new HttpError(423, "vault is locked");
  }

  private get(id: string): StoredEntry {
    const e = this.entries.get(id);
    if (!e) throw new HttpError(404, "entry not found");
    return e;
  }

  private view(e: StoredEntry): Entry {
    const base = { id: e.id, site: e.site, url: e.url, username: e.username, notes: e.notes, historyCount: e.history.length, created: e.created, updated: e.updated };
    const c = e.current;
    return c.kind === "GENERATED"
      ? { ...base, kind: "GENERATED", token: c.token, policy: { ...c.policy }, entropyBits: entropyBits(c.policy.length, c.policy.classes) }
      : { ...base, kind: "STORED", token: null, policy: null, entropyBits: null };
  }

  list(): Entry[] {
    this.requireUnlocked();
    return [...this.entries.values()]
      .map((e) => this.view(e))
      .sort((a, b) => a.site.localeCompare(b.site) || a.username.localeCompare(b.username));
  }

  create(body: unknown): Entry {
    this.requireUnlocked();
    this.requireWritable();
    const f = fields(body);
    const policy = validatePolicy((body as Record<string, unknown>).policy);
    const token = newToken();
    this.knownTokens.add(token);
    return this.store(f, { kind: "GENERATED", token, policy });
  }

  createStored(body: unknown, password: string): Entry {
    this.requireUnlocked();
    this.requireWritable();
    return this.store(fields(body), { kind: "STORED", password: storedPassword(password) });
  }

  private parseToken(body: unknown): { f: Fields; token: string } {
    const f = fields(body);
    const raw = (body as Record<string, unknown>).token;
    const token = typeof raw === "string" ? raw.replace(/\s+/g, "") : "";
    if (!/^spm1:[A-Za-z0-9_-]{40,}$/.test(token)) throw new HttpError(400, "invalid token (expected spm1:…)");
    return { f, token };
  }

  /** Tokens this vault never made count as "other salt" and need the master once. */
  importToken(body: unknown): Entry {
    this.requireUnlocked();
    this.requireWritable();
    const { f, token } = this.parseToken(body);
    if (!this.knownTokens.has(token)) {
      throw new HttpError(400, "This token was made outside this vault; the master passphrase is needed once", "MASTER_REQUIRED");
    }
    return this.store(f, { kind: "GENERATED", token, policy: { length: 32, classes: "luds" } });
  }

  importTokenWithMaster(body: unknown, keyFile: string, master: string): Entry {
    this.requireUnlocked();
    this.requireWritable();
    const { f, token } = this.parseToken(body);
    this.checkCredentials(master, keyFile);
    this.knownTokens.add(token);
    return this.store(f, { kind: "GENERATED", token, policy: { length: 32, classes: "luds" } });
  }

  private store(f: Fields, secret: Secret): Entry {
    const now = new Date().toISOString();
    const stored: StoredEntry = { id: randomUUID(), ...f, created: now, updated: now, current: secret, history: [] };
    this.entries.set(stored.id, stored);
    return this.view(stored);
  }

  update(id: string, body: unknown): Entry {
    this.requireUnlocked();
    this.requireWritable();
    const e = this.get(id);
    Object.assign(e, fields(body), { updated: new Date().toISOString() });
    return this.view(e);
  }

  private replaceSecret(e: StoredEntry, next: Secret): void {
    e.history.unshift(e.current);
    e.history.length = Math.min(e.history.length, MAX_HISTORY);
    e.current = next;
    e.updated = new Date().toISOString();
  }

  /** New generated password; a STORED entry becomes GENERATED, its password moves into the history. */
  rotate(id: string, body: unknown): Entry {
    this.requireUnlocked();
    this.requireWritable();
    const e = this.get(id);
    const policy = validatePolicy((body as Record<string, unknown> | null)?.policy);
    const token = newToken();
    this.knownTokens.add(token);
    this.replaceSecret(e, { kind: "GENERATED", token, policy });
    return this.view(e);
  }

  changePassword(id: string, password: string): Entry {
    this.requireUnlocked();
    this.requireWritable();
    const e = this.get(id);
    if (e.current.kind !== "STORED") throw new HttpError(409, "this entry has a generated password – use rotate");
    this.replaceSecret(e, { kind: "STORED", password: storedPassword(password) });
    return this.view(e);
  }

  remove(id: string): void {
    this.requireUnlocked();
    this.requireWritable();
    this.get(id);
    this.entries.delete(id);
  }

  password(id: string, historyParam: string | null): string {
    this.requireUnlocked();
    const e = this.get(id);
    let source = e.current;
    if (historyParam !== null) {
      const n = Number(historyParam);
      if (!Number.isInteger(n) || n < 0 || n >= e.history.length) throw new HttpError(404, "no such previous password");
      source = e.history[n]!;
    }
    return source.kind === "STORED" ? source.password : derive(this.seedSecret, source.token, source.policy);
  }

  /** Every entry with its current password as Bitwarden CSV, like the server (token in "fields"). */
  exportCsv(): string {
    this.requireUnlocked();
    const quote = (v: string) => `"${v.replaceAll('"', '""')}"`;
    const header = "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp";
    const rows = [...this.entries.values()].map((e) => {
      const password = e.current.kind === "STORED" ? e.current.password : derive(this.seedSecret, e.current.token, e.current.policy);
      const fields = e.current.kind === "GENERATED" ? `hatchlock-token: ${e.current.token}` : "";
      return ["", "", "login", e.site, e.notes, fields, "0", e.url, e.username, password, ""].map(quote).join(",");
    });
    return [header, ...rows].map((line) => `${line}\r\n`).join("");
  }

  /** Number of entries (for X-Export-Entries). */
  size(): number {
    return this.entries.size;
  }

  /** CSV preview (no passwords) or import (all rows at once, after validating the whole file). */
  csv(bytes: Uint8Array, mode: "preview" | "import", duplicates: DuplicateMode) {
    this.requireUnlocked();
    const parsed = parseCsv(bytes);
    const seen = new Set([...this.entries.values()].map((e) => duplicateKey(e.site, e.username)));
    const rows = parsed.rows.map((row) => {
      const key = duplicateKey(row.site, row.username);
      const duplicate = seen.has(key);
      seen.add(key);
      return { row, duplicate };
    });
    const dupCount = rows.filter((r) => r.duplicate).length;
    if (mode === "preview") {
      return {
        format: parsed.format,
        count: rows.length,
        duplicates: dupCount,
        skipped: parsed.skipped,
        warnings: parsed.warnings,
        items: rows.map(({ row, duplicate }) => ({ site: row.site, username: row.username, url: row.url, duplicate })),
      };
    }
    this.requireWritable();
    let imported = 0;
    for (const { row, duplicate } of rows) {
      if (duplicate && duplicates === "skip") continue;
      this.store({ site: row.site, url: row.url, username: row.username, notes: row.notes }, { kind: "STORED", password: row.password });
      imported++;
    }
    return {
      imported,
      duplicatesSkipped: duplicates === "skip" ? dupCount : 0,
      skipped: parsed.skipped,
      warnings: parsed.warnings,
      generated: 0, // the mock keeps every imported password as a saved one
    };
  }
}

/** Deterministic fake password (HMAC stream + rejection sampling + class check). */
function derive(secret: string, token: string, policy: Policy): string {
  const alphabet = [...policy.classes].map((c) => ALPHABETS[c] ?? "").join("");
  const n = alphabet.length;
  const limit = 256 - (256 % n);
  for (let attempt = 0; ; attempt++) {
    let out = "";
    let block = 0;
    while (out.length < policy.length) {
      const bytes = createHmac("sha512", secret).update(`${token}/${attempt}/${block++}`).digest();
      for (const b of bytes) {
        if (b < limit) out += alphabet[b % n];
        if (out.length === policy.length) break;
      }
    }
    const ok = [...policy.classes].every((c) => [...out].some((ch) => (ALPHABETS[c] ?? "").includes(ch)));
    if (ok) return out;
  }
}
