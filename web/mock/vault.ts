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

  /** Like the server: the same passphrase after NFC is refused, whether or not it is the current one. */
  requireNewMaster(current: string, next: string): void {
    if (current.normalize("NFC") === next.normalize("NFC")) {
      throw new HttpError(400, "The new master passphrase is the same as the current one.", "SAME_MASTER");
    }
  }

  changeMaster(keyFile: string, current: string, next: string): void {
    this.requireUnlocked();
    this.requireNewMaster(current, next);
    this.checkCredentials(current, keyFile);
    this.checkMinLength(next);
    this.master = next.normalize("NFC");
  }

  /** PUT /api/vault/keyfile: the current master is checked first (401 WRONG_MASTER). */
  protectWithKeyFile(text: string, master: string): void {
    this.requireUnlocked();
    this.checkCredentials(master, null);
    this.keyFile = validKeyFile(text);
  }

  /** DELETE /api/vault/keyfile: master first, then 409 NO_KEY_FILE. */
  removeKeyFile(master: string): void {
    this.requireUnlocked();
    this.checkCredentials(master, null);
    if (this.keyFile === null) throw new HttpError(409, "the vault has no key file", "NO_KEY_FILE");
    this.keyFile = null;
  }

  lock(): void {
    if (this.state === "UNLOCKED") this.state = "LOCKED";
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
    const f = fields(body);
    const policy = validatePolicy((body as Record<string, unknown>).policy);
    const token = newToken();
    this.knownTokens.add(token);
    return this.store(f, { kind: "GENERATED", token, policy });
  }

  createStored(body: unknown, password: string): Entry {
    this.requireUnlocked();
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
    const { f, token } = this.parseToken(body);
    if (!this.knownTokens.has(token)) {
      throw new HttpError(400, "This token was made outside this vault; the master passphrase is needed once", "MASTER_REQUIRED");
    }
    return this.store(f, { kind: "GENERATED", token, policy: { length: 32, classes: "luds" } });
  }

  importTokenWithMaster(body: unknown, master: string): Entry {
    this.requireUnlocked();
    const { f, token } = this.parseToken(body);
    this.checkCredentials(master, null);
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
    const e = this.get(id);
    const policy = validatePolicy((body as Record<string, unknown> | null)?.policy);
    const token = newToken();
    this.knownTokens.add(token);
    this.replaceSecret(e, { kind: "GENERATED", token, policy });
    return this.view(e);
  }

  changePassword(id: string, password: string): Entry {
    this.requireUnlocked();
    const e = this.get(id);
    if (e.current.kind !== "STORED") throw new HttpError(409, "this entry has a generated password – use rotate");
    this.replaceSecret(e, { kind: "STORED", password: storedPassword(password) });
    return this.view(e);
  }

  remove(id: string): void {
    this.requireUnlocked();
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

  /** Checks the master of the unlocked vault (re-authentication before an export): 401 WRONG_MASTER. */
  verifyMaster(master: string): void {
    this.requireUnlocked();
    this.checkCredentials(master, null);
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
