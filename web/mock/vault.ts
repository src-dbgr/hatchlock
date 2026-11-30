import { createHmac, randomBytes, randomUUID } from "node:crypto";
import { entropyBits } from "./entropy.ts";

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
  token: string;
  policy: Policy;
  entropyBits: number;
  historyCount: number;
  created: string;
  updated: string;
}

interface StoredEntry {
  entry: Omit<Entry, "historyCount">;
  history: { token: string; policy: Policy }[]; // most recent first
}

export class HttpError extends Error {
  constructor(
    readonly status: number,
    message: string,
    readonly reason: string | null = null,
  ) {
    super(message);
  }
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
  const length = [...value].length;
  if (required && value.trim() === "") throw new HttpError(400, `${field} is required`);
  if (length > max) throw new HttpError(400, `${field} is longer than ${max} characters`);
  return value;
}

function fields(body: unknown): { site: string; url: string; username: string; notes: string } {
  if (typeof body !== "object" || body === null) throw new HttpError(400, "JSON object expected");
  const b = body as Record<string, unknown>;
  return {
    site: text(b.site, "site", 200, true).trim(),
    url: text(b.url, "url", 2000).trim(),
    username: text(b.username, "username", 200),
    notes: text(b.notes, "notes", 4000),
  };
}

function newToken(): string {
  return `spm1:${randomBytes(80).toString("base64url")}`;
}

export class MockVault {
  state: "UNINITIALIZED" | "LOCKED" | "UNLOCKED" = "UNINITIALIZED";
  private master: string | null = null;
  /** Key file text protecting the vault, or null. */
  private keyFile: string | null = null;
  /** Simulates `--keyfile <file>` on the start command. */
  preloadedKeyFile: string | null = null;
  private entries = new Map<string, StoredEntry>();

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
    this.state = unlocked ? "UNLOCKED" : "LOCKED";
  }

  info() {
    return {
      state: this.state,
      kdf: { memoryMiB: 1024, iterations: 2, parallelism: 4 },
      idleLockSeconds: this.idleLockSeconds,
      minMasterLength: this.minMasterLength,
      keyFile: { required: this.keyFile !== null, preloaded: this.preloadedKeyFile !== null },
    };
  }

  setSeedKeyFile(text: string, preloaded: boolean): void {
    this.keyFile = text;
    this.preloadedKeyFile = preloaded ? text : null;
  }

  createVault(master: string, keyFile: string): void {
    if (this.state !== "UNINITIALIZED") throw new HttpError(409, "vault already exists");
    if ([...master.normalize("NFC")].length < this.minMasterLength) {
      throw new HttpError(400, `master passphrase must have at least ${this.minMasterLength} characters`);
    }
    this.keyFile = keyFile === "" ? null : validKeyFile(keyFile);
    this.master = master.normalize("NFC");
    this.state = "UNLOCKED";
  }

  unlock(master: string, keyFileFromRequest: string): void {
    if (this.state === "UNINITIALIZED") throw new HttpError(409, "vault does not exist yet");
    const keyFile = keyFileFromRequest !== "" ? keyFileFromRequest : (this.preloadedKeyFile ?? "");
    if (this.keyFile !== null) {
      if (keyFile === "") throw new HttpError(400, "This vault needs its key file", "KEY_FILE_REQUIRED");
      if (keyFile !== this.keyFile) throw new HttpError(401, "Wrong key file", "WRONG_KEY_FILE");
    }
    if (master.normalize("NFC") !== this.master) throw new HttpError(401, "Wrong master passphrase", "WRONG_MASTER");
    this.state = "UNLOCKED";
  }

  protectWithKeyFile(text: string): void {
    this.requireUnlocked();
    this.keyFile = validKeyFile(text);
  }

  removeKeyFile(): void {
    this.requireUnlocked();
    if (this.keyFile === null) throw new HttpError(409, "the vault has no key file");
    this.keyFile = null;
  }

  lock(): void {
    if (this.state === "UNLOCKED") this.state = "LOCKED";
  }

  requireUnlocked(): void {
    if (this.state === "UNINITIALIZED") throw new HttpError(409, "vault does not exist yet");
    if (this.state !== "UNLOCKED") throw new HttpError(423, "vault is locked");
  }

  private get(id: string): StoredEntry {
    const e = this.entries.get(id);
    if (!e) throw new HttpError(404, "entry not found");
    return e;
  }

  private view(e: StoredEntry): Entry {
    return { ...e.entry, policy: { ...e.entry.policy }, historyCount: e.history.length };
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
    return this.store(f, newToken(), policy);
  }

  importToken(body: unknown): Entry {
    this.requireUnlocked();
    const f = fields(body);
    const raw = (body as Record<string, unknown>).token;
    const token = typeof raw === "string" ? raw.replace(/\s+/g, "") : "";
    if (!/^spm1:[A-Za-z0-9_-]{40,}$/.test(token)) throw new HttpError(400, "invalid token (expected spm1:…)");
    return this.store(f, token, { length: 32, classes: "luds" });
  }

  private store(f: ReturnType<typeof fields>, token: string, policy: Policy): Entry {
    const now = new Date().toISOString();
    const stored: StoredEntry = {
      entry: { id: randomUUID(), ...f, token, policy, entropyBits: entropyBits(policy.length, policy.classes), created: now, updated: now },
      history: [],
    };
    this.entries.set(stored.entry.id, stored);
    return this.view(stored);
  }

  update(id: string, body: unknown): Entry {
    this.requireUnlocked();
    const e = this.get(id);
    Object.assign(e.entry, fields(body), { updated: new Date().toISOString() });
    return this.view(e);
  }

  rotate(id: string, body: unknown): Entry {
    this.requireUnlocked();
    const e = this.get(id);
    const policy = validatePolicy((body as Record<string, unknown> | null)?.policy);
    e.history.unshift({ token: e.entry.token, policy: e.entry.policy });
    e.history.length = Math.min(e.history.length, MAX_HISTORY);
    Object.assign(e.entry, {
      token: newToken(),
      policy,
      entropyBits: entropyBits(policy.length, policy.classes),
      updated: new Date().toISOString(),
    });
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
    let source: { token: string; policy: Policy } = e.entry;
    if (historyParam !== null) {
      const n = Number(historyParam);
      if (!Number.isInteger(n) || n < 0 || n >= e.history.length) throw new HttpError(400, "invalid history index");
      source = e.history[n]!;
    }
    return derive(this.master ?? "", source.token, source.policy);
  }
}

/** Deterministic fake password (HMAC stream + rejection sampling + class check). */
function derive(master: string, token: string, policy: Policy): string {
  const alphabet = [...policy.classes].map((c) => ALPHABETS[c] ?? "").join("");
  const n = alphabet.length;
  const limit = 256 - (256 % n);
  for (let attempt = 0; ; attempt++) {
    let out = "";
    let block = 0;
    while (out.length < policy.length) {
      const bytes = createHmac("sha512", master).update(`${token}/${attempt}/${block++}`).digest();
      for (const b of bytes) {
        if (b < limit) out += alphabet[b % n];
        if (out.length === policy.length) break;
      }
    }
    const ok = [...policy.classes].every((c) => [...out].some((ch) => (ALPHABETS[c] ?? "").includes(ch)));
    if (ok) return out;
  }
}
