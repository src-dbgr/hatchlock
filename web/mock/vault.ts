import { createHash, createHmac, randomBytes, randomUUID } from "node:crypto";
import { parseCsv } from "./csv.ts";
import { entropyBits } from "./entropy.ts";
import { HttpError } from "./errors.ts";
import {
  attachmentName,
  expiresOf,
  fieldRequestOf,
  hiddenValue,
  LIMITS,
  normaliseTotp,
  ROLES,
  string,
  tagsOf,
  totpCode,
  urlsOf,
  WRITABLE_KINDS,
  type FieldKind,
  type FieldRequest,
} from "./format7.ts";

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
  entryKind: string;
  details: Omit<EntryDetails, "id" | "title" | "username" | "notes" | "created" | "updated">;
}

/** A field as the API shows it: never a hidden or TOTP value. */
export interface FieldView {
  id: string;
  kind: string;
  label: string;
  role: string;
  value: string | null;
  hint: string | null;
  known: boolean;
}

export interface EntryDetails {
  id: string;
  kind: string;
  title: string;
  username: string;
  urls: string[];
  notes: string;
  fields: FieldView[];
  tags: string[];
  favorite: boolean;
  expires: string | null;
  reprompt: boolean;
  hasPassword: boolean;
  readOnly: boolean;
  trashed: string | null;
  rev: number;
  created: string;
  updated: string;
  /** a conflict copy: the entry it was split from, why, and where that entry is now (concept folder-sync 5.4) */
  conflict: { of: string; why: string; main: "entry" | "trash" | "gone"; mainAttachments: boolean } | null;
}

interface StoredField {
  id: string;
  kind: FieldKind;
  label: string;
  role: string;
  /** text and date */
  value: string | null;
  /** hidden and TOTP (the normalised otpauth URI) */
  secret: string | null;
}

interface StoredAttachment {
  id: string;
  name: string;
  created: string;
  bytes: Buffer;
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
  /** null: an entry without a password (every kind but login) */
  current: Secret | null;
  history: Secret[]; // most recent first
  /** when the current password was set (ext.passwordSet); undefined or null: not known */
  passwordSetAt?: string | null;
  // format 7; `site` is the title, `url` the first website
  kind: string;
  urls: string[];
  tags: string[];
  favorite: boolean;
  expires: string | null;
  reprompt: boolean;
  fields: StoredField[];
  attachments: StoredAttachment[];
  trashed: string | null;
  rev: number;
  /** written by a newer version (tests): shown, not changed */
  readOnly?: boolean;
  /** a conflict copy (concept folder-sync 5.4): the entry it was split from, and why */
  conflict?: { of: string; why: string } | null;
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

/** The vault format this version writes. */
export const CURRENT_FORMAT = 7;

/** The server's message for a vault of a newer format (VaultFormat.tooNewMessage). */
function tooNewMessage(format: number, requiredVersion: string | null): string {
  const install = requiredVersion !== null ? `Install Hatchlock ${requiredVersion} or newer to open it.` : "Install the latest Hatchlock to open it.";
  return `This vault was created or updated by a newer Hatchlock (vault format ${format}); this version reads vault format ${CURRENT_FORMAT}. ${install} Nothing was changed.`;
}

export type ReadOnlyReason = "BACKUP_COPY" | "NOT_WRITABLE" | "NEWER_SLOT";

/** Messages and data like the server's (SqliteVault; VAULT_READ_ONLY in docs/API.md). */
const READ_ONLY_MESSAGES: Record<ReadOnlyReason, { message: string; data: Record<string, unknown> }> = {
  BACKUP_COPY: {
    message:
      "This file is a copy that Hatchlock saved (in backups/), which is opened read-only. To use it as a vault, take it in under a new name: hatch vaults restore /home/dev/.hatchlock/backups/vault.db <name>",
    data: { folder: "backups", file: "/home/dev/.hatchlock/backups/vault.db" },
  },
  NOT_WRITABLE: {
    message: "The vault folder cannot be written (a read-only medium or folder), so the vault is opened read-only.",
    data: { what: "folder" },
  },
  NEWER_SLOT: {
    message:
      "This vault has a way to unlock it that only a newer Hatchlock knows, so this version opens it read-only. Install the latest Hatchlock to change it.",
    data: {},
  },
};

/** Crockford's base32 alphabet of recovery codes. */
const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/**
 * A new recovery code like the server's (spmr1: and 11 groups of 5). The mock has no checksum: a
 * code of the right form that is not the vault's is a wrong code, U or another character a typo.
 */
export function newRecoveryCode(): string {
  const bytes = randomBytes(55);
  const digits = [...bytes].map((b) => CROCKFORD[b % 32]).join("");
  return `spmr1:${digits.match(/.{5}/g)!.join("-")}`;
}

/** The 55 characters of a typed code (prefix, case, spaces, hyphens, aliases as on the server); 400 otherwise. */
function recoveryDigits(typed: string): string {
  let text = typed.trim();
  if (text.toLowerCase().startsWith("spmr1:")) text = text.slice(6);
  let digits = "";
  for (const c of text) {
    if (/[ \t\n\r-]/.test(c)) continue; // the white space of the spec only
    const upper = c.toUpperCase();
    const value = upper === "O" ? "0" : upper === "I" || upper === "L" ? "1" : upper;
    if (!CROCKFORD.includes(value)) {
      const group = Math.floor(digits.length / 5) + 1;
      throw new HttpError(400, `${upper === "U" ? "U is not used in recovery codes" : "A recovery code has only the digits 0-9 and the letters A-Z except U"}; check group ${group}.`, "RECOVERY_CODE_TYPO", {
        problem: "CHARACTER",
        letterU: upper === "U",
        group,
      });
    }
    digits += value;
  }
  if (digits.length !== 55) {
    throw new HttpError(400, `A recovery code has 55 characters (11 groups of 5); this one has ${digits.length}.`, "RECOVERY_CODE_TYPO", {
      problem: "LENGTH",
      length: digits.length,
    });
  }
  return digits;
}

/** A recovery code offered and not committed yet. */
export interface RecoveryOfferState {
  code: string;
  groups: [number, number];
  sequence: number;
  purpose: "CREATE" | "REGENERATE" | "RECOVER" | "REKEY";
}

export interface ReadOnlyState {
  reason: ReadOnlyReason;
  message: string;
  data: Record<string, unknown>;
}

function newToken(): string {
  return `spm1:${randomBytes(80).toString("base64url")}`;
}

const duplicateKey = (site: string, username: string): string => `${site.toLowerCase()}\n${username.toLowerCase()}`;

export type DuplicateMode = "skip" | "add";

/** A key slot as GET /api/slots answers it (docs/API.md "Key slots"). */
export interface MockSlot {
  id: string;
  shortId: string;
  kind: string;
  kindCode: number;
  newer: boolean;
  label: string;
  created: string | null;
  platform: string | null;
  protection: string | null;
  protectionUnknown: boolean;
  model: string | null;
  modelUnknown: boolean;
  construction: string | null;
  constructionUnknown: boolean;
  removable: boolean;
}

/** A device slot of a native app; `id` is 32 hex digits. */
export function mockDevice(id: string, values: Partial<MockSlot> = {}): MockSlot {
  return {
    id, shortId: id.slice(0, 8), kind: "device", kindCode: 4, newer: false, label: "", created: "2026-12-01T09:00:00Z",
    platform: "iOS", protection: "biometry", protectionUnknown: false, model: null, modelUnknown: false,
    construction: "se-hybrid-1", constructionUnknown: false, removable: true, ...values,
  };
}

/** A passkey slot of the mock: like the server it keeps no secret of it (here a hash of the PRF output). */
export interface MockPasskey {
  id: string;
  label: string;
  created: string;
  credentialId: Buffer;
  prfSalt: Buffer;
  transports: string[];
  prfHash: string;
}

/** A passkey assertion as read from a request (docs/API.md "Passkey assertion"). */
export interface MockAssertion {
  credentialId: Buffer;
  authenticatorData: Buffer;
  clientDataJSON: Buffer;
  prf: Buffer;
}

/** What `readReEntry` hands on as the master passphrase once a passkey confirmed the request. */
export const PASSKEY_CONFIRMED = "\0confirmed with a passkey";

const sha256 = (bytes: Buffer): string => createHash("sha256").update(bytes).digest("hex");

export class MockVault {
  state: "UNINITIALIZED" | "LOCKED" | "UNLOCKED" | "TOO_NEW" | "RECOVERING" = "UNINITIALIZED";
  /** The vault's recovery code (canonical text), its number and date; null before the vault exists. */
  private recovery: { code: string; sequence: number; created: string } | null = null;
  /** The code offered last, until committed or the vault is locked. */
  private pending: RecoveryOfferState | null = null;
  /** Vault format of a TOO_NEW vault (written by a newer version), else 0. */
  private tooNewFormat = 0;
  /** The first version that reads a TOO_NEW vault; null if unknown. */
  private tooNewVersion: string | null = null;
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
  /** Why nothing can be written (GET /api/state "readOnly"); null: writable. */
  readOnly: ReadOnlyState | null = null;

  constructor(
    readonly idleLockSeconds: number,
    readonly minMasterLength: number,
  ) {}

  seed(master: string, unlocked: boolean): void {
    this.master = master;
    this.state = "UNLOCKED";
    this.recovery = { code: newRecoveryCode(), sequence: 1, created: "2026-12-01T09:00:00Z" };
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
    const netflix = this.createStored({ site: "netflix.com", url: "https://www.netflix.com/login", username: "jane@example.org", notes: "" }, "Summer2019!");
    this.entries.get(netflix.id)!.passwordSetAt = new Date(Date.now() - 2 * 365 * 86_400_000).toISOString();
    // the same account twice, as an import from two password managers leaves it ("Possible duplicates")
    this.createStored({ site: "Example Store", url: "https://www.store.example/account", username: "jane@example.org", notes: "" }, "Tidy-Lantern-Orbit-58");
    add("store.example", "", "Jane@example.org", "Imported from the old password manager.", { length: 24, classes: "luds" });
    this.seedFormat7();
    this.state = unlocked ? "UNLOCKED" : "LOCKED";
  }

  /** Entries of format 7: kinds, fields, tags, a favourite, expiry dates, re-prompt and the trash. */
  private seedFormat7(): void {
    const github = this.entries.get(this.idOf("github.com"))!;
    Object.assign(github, { tags: ["work", "dev"], favorite: true, urls: [github.url, "https://gist.github.com"] });
    github.fields.push({ id: randomUUID(), kind: "totp", label: "One-time code", role: "", value: null, secret: normaliseTotp("JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP") });
    github.fields.push({ id: randomUUID(), kind: "text", label: "Recovery e-mail", role: "", value: "octo@backup.example", secret: null });
    this.entries.get(this.idOf("Bank"))!.tags = ["finance"];
    const today = new Date();
    const soon = `${today.getFullYear()}-${String(today.getMonth() + 1).padStart(2, "0")}`; // this month: expires within 30 days
    const field = (kind: FieldKind, label: string, role: string, value: string) => ({ kind, label, role, value });
    const create = (body: Record<string, unknown>, fields: { kind: FieldKind; label: string; role: string; value: string }[]) =>
      this.createKind(
        {
          urls: [],
          notes: "",
          tags: [],
          favorite: false,
          expires: null,
          ...body,
          fields: fields.map((f) => ({ ...f, value: f.kind === "text" || f.kind === "date" ? f.value : null })),
        },
        fields.filter((f) => f.kind === "hidden" || f.kind === "totp").map((f) => f.value),
      );
    create({ kind: "card", title: "Visa", tags: ["finance"], expires: soon, urls: ["https://bank.example/cards"] }, [
      field("text", "Holder", "card.holder", "Jane Doe"),
      field("hidden", "Number", "card.number", "4242 4242 4242 4242"),
      field("date", "Expiry", "card.expiry", soon),
      field("hidden", "CVV", "card.cvv", "123"),
      field("text", "Brand", "card.brand", "Visa"),
    ]);
    create({ kind: "identity", title: "Jane Doe", reprompt: true, tags: ["personal"] }, [
      field("text", "Name", "id.name", "Jane Doe"),
      field("text", "E-mail", "id.email", "jane@example.org"),
      field("date", "Birth date", "id.birthdate", "1990-04-01"),
      field("hidden", "Passport", "id.document", "X1234567"),
    ]);
    create({ kind: "note", title: "Wi-Fi guest network", notes: "Network: guest\nAsk at the desk for the password." }, []);
    create({ kind: "other", title: "Gym locker", expires: "2026-01-31" }, [field("text", "Locker", "", "117"), field("hidden", "Combination", "", "4-19-27")]);
    const old = create({ kind: "note", title: "Old forum recovery codes", notes: "No longer needed." }, []);
    this.entries.get(old.id)!.trashed = new Date(Date.now() - 3 * 86_400_000).toISOString();
  }

  /** The vault's current recovery code (tests and dev; the server never tells it). */
  currentRecoveryCode(): string | null {
    return this.recovery?.code ?? null;
  }

  private offer(purpose: RecoveryOfferState["purpose"], sequence: number): RecoveryOfferState {
    const first = 1 + Math.floor(Math.random() * 11);
    let second = first;
    while (second === first) second = 1 + Math.floor(Math.random() * 11);
    this.pending = { code: newRecoveryCode(), groups: [Math.min(first, second), Math.max(first, second)], sequence, purpose };
    return this.pending;
  }

  /** The pending code for one of `purposes`, confirmed by the two groups; 409 RECOVERY_CODE_EXPIRED, 400 RECOVERY_CODE_CONFIRMATION. */
  private confirmed(first: string, second: string, ...purposes: RecoveryOfferState["purpose"][]): RecoveryOfferState {
    const pending = this.pending;
    if (pending === null || !purposes.includes(pending.purpose)) {
      throw new HttpError(409, "The recovery code shown is no longer valid (the vault was locked meanwhile). Nothing was saved. Destroy the sheet you just wrote; it does not open the vault. Start again to get a new code.", "RECOVERY_CODE_EXPIRED");
    }
    const groups = pending.code.slice(6).split("-");
    const typed = (text: string) => text.replace(/[ \t\n\r-]/g, "").toUpperCase().replaceAll("O", "0").replace(/[IL]/g, "1");
    const wrong = [first, second].flatMap((text, i) => (typed(text) === groups[pending.groups[i]! - 1] ? [] : [pending.groups[i]!]));
    if (wrong.length > 0) {
      const which = wrong.length === 1 ? `Group ${wrong[0]} does not match` : `Groups ${wrong[0]} and ${wrong[1]} do not match`;
      throw new HttpError(400, `${which} the recovery code. Check what you wrote down.`, "RECOVERY_CODE_CONFIRMATION", {
        groups: wrong,
      });
    }
    return pending;
  }

  /** POST /api/slots/recovery/new: before the vault exists (no re-entry), or a new one (re-entry). */
  offerRecoveryCode(reEntry: { keyFile: string; master: string } | null): RecoveryOfferState {
    if (this.state === "TOO_NEW") throw this.tooNewError();
    if (this.state === "UNINITIALIZED") return this.offer("CREATE", 1);
    this.requireUnlocked();
    this.requireWritable();
    if (reEntry === null) throw new HttpError(400, "A new recovery code replaces the current one: confirm it with your master passphrase or a passkey.", "RE_ENTRY_REQUIRED", { purpose: "recoveryCode" });
    this.checkCredentials(reEntry.master, reEntry.keyFile);
    return this.offer("REGENERATE", (this.recovery?.sequence ?? 0) + 1);
  }

  /** POST /api/slots/recovery */
  commitRecoveryCode(first: string, second: string): void {
    this.requireUnlocked();
    this.requireWritable();
    const pending = this.confirmed(first, second, "REGENERATE");
    if (this.failNextRecoveryCommit) {
      this.failNextRecoveryCommit = false;
      this.pending = null;
      throw new HttpError(
        500,
        "The new recovery code could not be saved (No space left on device). The code shown was not stored and opens nothing: destroy the sheet you just wrote. Your previous recovery code stays valid.",
        "RECOVERY_CODE_NOT_SAVED",
      );
    }
    this.recovery = { code: pending.code, sequence: pending.sequence, created: new Date().toISOString() };
    this.pending = null;
  }

  /** Tests: the next commit of a recovery code fails like a full disk. */
  failNextRecoveryCommit = false;

  /** POST /api/recover/start: the locked vault, the code as typed; enters RECOVERING with a new code. */
  recoverStart(typed: string): RecoveryOfferState {
    if (this.state === "TOO_NEW") throw this.tooNewError();
    if (this.state === "UNINITIALIZED") throw new HttpError(409, "The vault does not exist yet");
    if (this.state !== "LOCKED") throw new HttpError(409, "Lock the vault before you recover it");
    if (this.readOnly !== null) throw new HttpError(409, this.readOnly.message, "VAULT_READ_ONLY", { ...this.readOnly.data, readOnly: this.readOnly.reason });
    if (this.recovery === null) throw new HttpError(409, "This vault has no recovery code.", "NO_RECOVERY_CODE");
    const digits = recoveryDigits(typed);
    if (digits !== this.recovery.code.slice(6).replaceAll("-", "")) {
      throw new HttpError(401, "This recovery code does not open this vault. If you have several sheets, use the newest one.", "WRONG_RECOVERY_CODE");
    }
    this.state = "RECOVERING";
    this.passkeyTested = false;
    return this.offer("RECOVER", this.recovery.sequence + 1);
  }

  /** POST /api/recover/finish: new master (and key file), the new code; one step, then unlocked. */
  recoverFinish(newKeyFile: string | null, master: string, first: string, second: string): void {
    if (this.state !== "RECOVERING") throw new HttpError(409, "The vault is not being recovered");
    this.checkMinLength(master);
    this.requireOwnKeyFile(newKeyFile);
    const pending = this.confirmed(first, second, "RECOVER");
    this.master = master.normalize("NFC");
    this.keyFile = newKeyFile;
    this.recovery = { code: pending.code, sequence: pending.sequence, created: new Date().toISOString() };
    this.pending = null;
    this.state = "UNLOCKED";
  }

  /** POST /api/recover/finish without a master: after a passkey passed a test in this flow. */
  recoverFinishWithoutMaster(first: string, second: string): void {
    if (this.state !== "RECOVERING") throw new HttpError(409, "The vault is not being recovered");
    if (!this.passkeyTested) throw passkeyProofRequired();
    const pending = this.confirmed(first, second, "RECOVER");
    this.master = null;
    this.keyFile = null;
    this.recovery = { code: pending.code, sequence: pending.sequence, created: new Date().toISOString() };
    this.pending = null;
    this.state = "UNLOCKED";
  }

  // ---- passkeys (docs/API.md "Passkeys") ----

  passkeys: MockPasskey[] = [];
  private challenges: { value: string; purpose: "ASSERT" | "ENROL" }[] = [];
  private passkeyOffer: { prfSalt: Buffer; label: string } | null = null;
  /** The challenge of the current offer: an answer to another one adds nothing. */
  private offerChallenge = "";
  private passkeyTested = false;

  private challenge(purpose: "ASSERT" | "ENROL"): string {
    const value = randomBytes(32).toString("base64url");
    this.challenges.push({ value, purpose });
    return value;
  }

  /** The checks of the server but the origin (the dev server and the tests have their own). */
  private checkAssertion(a: MockAssertion, purpose: "ASSERT" | "ENROL"): void {
    const failed = (what: string) => new HttpError(400, "The answer of the passkey is not accepted", "PASSKEY_CHECK_FAILED", { what });
    let client: { type?: unknown; challenge?: unknown; crossOrigin?: unknown };
    try {
      client = JSON.parse(a.clientDataJSON.toString("utf8")) as typeof client;
    } catch {
      throw failed("malformed");
    }
    const index = this.challenges.findIndex((c) => c.value === client.challenge);
    const [open] = index < 0 ? [] : this.challenges.splice(index, 1);
    if (open === undefined || open.purpose !== purpose) throw failed("challenge");
    if (client.type !== "webauthn.get") throw failed("type");
    if (client.crossOrigin === true) throw failed("crossOrigin");
    if (a.authenticatorData.length < 37) throw failed("malformed");
    if (a.authenticatorData.subarray(0, 32).toString("hex") !== sha256(Buffer.from("localhost"))) throw failed("rpId");
    if ((a.authenticatorData[32]! & 1) === 0) throw failed("userPresence");
    if ((a.authenticatorData[32]! & 4) === 0) throw failed("userVerification");
    if (a.prf.length !== 32) throw new HttpError(400, "This passkey provider does not support unlocking (it returned no PRF output)", "PASSKEY_NO_PRF");
  }

  /** The slot this assertion opens; 401 WRONG_PASSKEY. */
  openPasskey(a: MockAssertion): MockPasskey {
    if (this.state === "TOO_NEW") throw this.tooNewError();
    if (this.state === "UNINITIALIZED") throw new HttpError(409, "The vault does not exist yet", "NO_VAULT");
    this.checkAssertion(a, "ASSERT");
    const slot = this.passkeys.find((p) => p.credentialId.equals(a.credentialId) && p.prfHash === sha256(a.prf));
    if (slot === undefined) throw new HttpError(401, "This passkey did not open the vault on this device", "WRONG_PASSKEY");
    return slot;
  }

  /** POST /api/passkey/options */
  passkeyOptions() {
    if (this.state === "TOO_NEW") throw this.tooNewError();
    if (this.passkeys.length === 0) throw new HttpError(409, "This vault has no passkey", "NO_PASSKEY");
    return {
      challenge: this.challenge("ASSERT"),
      rpId: "localhost",
      credentials: this.passkeys.map((p) => ({
        slot: p.id,
        id: p.credentialId.toString("base64url"),
        prfSalt: p.prfSalt.toString("base64url"),
        transports: this.state === "LOCKED" ? [] : p.transports,
      })),
    };
  }

  /** POST /api/unlock/passkey */
  unlockWithPasskey(a: MockAssertion): void {
    this.openPasskey(a);
    this.state = "UNLOCKED";
  }

  /** POST /api/slots/passkey/options */
  offerPasskey(keyFile: string, master: string, label: string) {
    this.requireUnlocked();
    this.requireWritable();
    if (label.trim().length > 64 || /[\p{Cc}\p{Cf}]/u.test(label)) {
      throw new HttpError(400, "The name of a passkey has at most 64 characters and no invisible ones", "PASSKEY_NAME_INVALID", { max: 64 });
    }
    if (this.passkeys.length >= 16) throw new HttpError(409, "A vault has at most 16 passkeys", "SLOT_POLICY", { problem: "tooMany" });
    this.checkCredentials(master, keyFile);
    this.passkeyOffer = { prfSalt: randomBytes(32), label: label.trim() };
    this.offerChallenge = this.challenge("ENROL");
    return {
      challenge: this.offerChallenge,
      rpId: "localhost",
      userId: randomBytes(16).toString("base64url"),
      prfSalt: this.passkeyOffer.prfSalt.toString("base64url"),
      existing: this.passkeys.map((p) => p.credentialId.toString("base64url")),
    };
  }

  /** POST /api/slots/passkey */
  addPasskey(a: MockAssertion, transports: string[]): MockSlot {
    this.requireUnlocked();
    this.requireWritable();
    this.checkAssertion(a, "ENROL");
    const { challenge } = JSON.parse(a.clientDataJSON.toString("utf8")) as { challenge: string };
    if (this.passkeyOffer === null || challenge !== this.offerChallenge) throw new HttpError(409, "This passkey setup is no longer valid.", "PASSKEY_EXPIRED");
    if (this.passkeys.some((p) => p.credentialId.equals(a.credentialId))) {
      throw new HttpError(409, "This passkey opens the vault already. Nothing was changed.", "PASSKEY_EXISTS");
    }
    const passkey: MockPasskey = {
      id: randomBytes(16).toString("hex"),
      created: new Date().toISOString(),
      credentialId: Buffer.from(a.credentialId),
      prfHash: sha256(a.prf),
      transports,
      ...this.passkeyOffer,
    };
    this.passkeyOffer = null;
    this.passkeys.push(passkey);
    return passkeySlot(passkey);
  }

  /** POST /api/slots/passkey/cancel */
  cancelPasskey(body: unknown): void {
    this.requireUnlocked();
    if ((body as { challenge?: unknown }).challenge === this.offerChallenge) this.passkeyOffer = null;
  }

  /** POST /api/slots/passkey/test */
  testPasskey(a: MockAssertion): MockSlot {
    if (this.state !== "RECOVERING") this.requireUnlocked();
    const slot = this.openPasskey(a);
    this.passkeyTested = this.state === "RECOVERING";
    return passkeySlot(slot);
  }

  /** Tests: the vault has no master passphrase, whatever its state. */
  removeMasterForTest(): void {
    this.master = null;
    this.keyFile = null;
  }

  /** POST /api/vault/master/remove: `proof` is the slot of the passkey that confirmed it, null for the master. */
  removeMaster(proof: string | null): void {
    this.requireUnlocked();
    this.requireWritable();
    if (this.master === null) throw new HttpError(409, "This vault has no master passphrase.", "NO_MASTER");
    if (this.passkeys.length === 0) throw slotPolicyNoMaster();
    if (proof === null) throw passkeyProofRequired();
    this.master = null;
    this.keyFile = null;
  }

  requireUnlocked(): void {
    if (this.state === "TOO_NEW") throw this.tooNewError();
    if (this.state === "UNINITIALIZED") throw new HttpError(409, "vault does not exist yet");
    if (this.state === "RECOVERING") throw new HttpError(423, "The vault is being recovered", "RECOVERING");
    if (this.state !== "UNLOCKED") throw new HttpError(423, "vault is locked");
  }

  /** Turns this vault into one a newer version wrote; `requiredVersion`: the first version that reads it, if known. */
  makeTooNew(format: number, requiredVersion: string | null = null): void {
    this.state = "TOO_NEW";
    this.tooNewFormat = format;
    this.tooNewVersion = requiredVersion;
  }

  /**
   * Opens the vault read-only (tests and dev): every writing request answers 409 VAULT_READ_ONLY
   * with the message. null makes it writable again.
   */
  makeReadOnly(reason: ReadOnlyReason | null, message?: string): void {
    this.readOnly =
      reason === null
        ? null
        : message !== undefined
          ? { reason, message, data: {} } // a reason this version may not know how to word: shown as sent
          : { reason, ...READ_ONLY_MESSAGES[reason] };
  }

  requireWritable(): void {
    if (this.readOnly !== null) throw new HttpError(409, this.readOnly.message, "VAULT_READ_ONLY", { ...this.readOnly.data, readOnly: this.readOnly.reason });
  }

  private tooNewError(): HttpError {
    return new HttpError(409, tooNewMessage(this.tooNewFormat, this.tooNewVersion), "VAULT_TOO_NEW");
  }

  info() {
    return {
      tooNew:
        this.state === "TOO_NEW"
          ? {
              format: this.tooNewFormat,
              requiredVersion: this.tooNewVersion,
              message: tooNewMessage(this.tooNewFormat, this.tooNewVersion),
            }
          : null,
      state: this.state,
      kdf: { memoryMiB: 1024, iterations: 2, parallelism: 4 },
      idleLockSeconds: this.idleLockSeconds,
      minMasterLength: this.minMasterLength,
      keyFile: { required: this.keyFile !== null, preloaded: this.preloadedKeyFile !== null },
      format: this.state === "UNINITIALIZED" || this.state === "TOO_NEW" ? 0 : CURRENT_FORMAT,
      readOnly: this.state === "UNINITIALIZED" || this.state === "TOO_NEW" ? null : this.readOnly,
      slots: {
        master: this.master !== null && this.state !== "TOO_NEW",
        keyFile: this.keyFile !== null,
        passkeys: this.otherSlots.passkeys,
        recovery: this.recovery !== null && this.state !== "UNINITIALIZED" && this.state !== "TOO_NEW",
        devices: this.otherSlots.devices,
        unknown: 0,
      },
      rotation: this.state === "UNLOCKED" && this.rotation !== null ? { since: this.rotation.since, open: this.rotationOpen().length } : null,
      recoveryCode:
        this.state !== "UNLOCKED" || this.recovery === null
          ? null
          : { exists: true, sequence: this.recovery.sequence, created: this.recovery.created },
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

  /** POST /api/vault: master, key file and the two groups of the code offered before. */
  createVault(master: string, keyFile: string, first: string, second: string): void {
    if (this.state === "TOO_NEW") throw this.tooNewError();
    if (this.state !== "UNINITIALIZED") throw new HttpError(409, "vault already exists");
    const pending = this.confirmed(first, second, "CREATE");
    this.checkMinLength(master);
    this.recovery = { code: pending.code, sequence: 1, created: new Date().toISOString() };
    this.pending = null;
    this.keyFile = keyFile === "" ? null : validKeyFile(keyFile);
    this.master = master.normalize("NFC");
    this.state = "UNLOCKED";
  }

  /** Key file and master check shared by unlock, master change and import-with-master. */
  private checkCredentials(master: string, keyFileFromRequest: string | null): void {
    if (master === PASSKEY_CONFIRMED) return; // the passkey was checked when the request was read
    if (this.master === null) throw new HttpError(409, "This vault has no master passphrase.", "NO_MASTER");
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

  /** After a passkey and in the recover flow: the key file named must be the vault's own; none removes it. */
  private requireOwnKeyFile(newKeyFile: string | null): void {
    if (this.keyFile !== null && newKeyFile !== null && newKeyFile !== this.keyFile) {
      throw new HttpError(401, "Wrong key file", "WRONG_KEY_FILE");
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
    const withPasskey = reEntryMaster === PASSKEY_CONFIRMED;
    if (withPasskey) this.requireOwnKeyFile(newKeyFile);
    const sameMaster = (withPasskey ? this.master : reEntryMaster.normalize("NFC")) === newMaster.normalize("NFC");
    if (sameMaster && newKeyFile === this.keyFile) {
      throw new HttpError(400, "The new master passphrase is the same as the current one.", "SAME_MASTER");
    }
    this.checkCredentials(reEntryMaster, reEntryKeyFile);
    this.master = newMaster.normalize("NFC");
    this.keyFile = newKeyFile;
  }

  // ---- re-key and rotation (concept unlock-and-recovery 9; docs/API.md "Re-key and rotation") ----

  /** Device slots (GET /api/slots); tests set them. */
  deviceSlots: MockSlot[] = [];

  /** Passkey and device slots (tests: a re-key must have consent to remove them); setting it makes generic ones. */
  get otherSlots(): { passkeys: number; devices: number } {
    return { passkeys: this.passkeys.length, devices: this.deviceSlots.length };
  }

  set otherSlots(value: { passkeys: number; devices: number }) {
    this.passkeys = Array.from({ length: value.passkeys }, (_, i) => ({
      id: `b${String(i).padStart(31, "0")}`,
      label: `Passkey ${i + 1}`,
      created: "2026-12-01T09:00:00Z",
      credentialId: randomBytes(16),
      prfSalt: randomBytes(32),
      transports: [],
      prfHash: "",
    }));
    this.deviceSlots = Array.from({ length: value.devices }, (_, i) =>
      mockDevice(`d${String(i).padStart(31, "0")}`, { label: `iPhone ${i + 1}`, platform: "iOS", protection: "biometry", model: "iPhone" }),
    );
  }

  // ---- key slots (docs/API.md "Key slots") ----

  /** GET /api/slots: master, passkeys, recovery, devices. */
  slotList(): MockSlot[] {
    this.requireUnlocked();
    const fixed = (id: string, kind: string, kindCode: number, created: string | null): MockSlot => ({
      id, shortId: id.slice(0, 8), kind, kindCode, newer: false, label: "", created,
      platform: null, protection: null, protectionUnknown: false, model: null, modelUnknown: false,
      construction: null, constructionUnknown: false, removable: false,
    });
    return [
      ...(this.master !== null ? [fixed("a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1", "master", 1, null)] : []),
      ...this.passkeys.map(passkeySlot),
      ...(this.recovery !== null ? [fixed("c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3", "recovery", 3, this.recovery.created)] : []),
      ...this.deviceSlots,
    ];
  }

  /** POST /api/slots/remove: passkeys and device slots of this version, after the re-entry; `proof` as for removeMaster. */
  removeSlot(keyFile: string, master: string, id: string, proof: string | null): MockSlot {
    this.requireUnlocked();
    const slot = this.slotList().find((s) => s.id === id.toLowerCase());
    if (slot === undefined) {
      throw new HttpError(409, "The vault has no slot with this id (it may have been removed meanwhile). Nothing was changed.", "SLOT_NOT_FOUND");
    }
    if (!slot.removable) {
      throw new HttpError(409, "This slot is not removed here. Nothing was changed.", "SLOT_NOT_REMOVABLE", { kind: slot.newer ? "newer" : slot.kind });
    }
    this.requireWritable();
    if (slot.kind === "passkey" && this.master === null) {
      if (this.passkeys.length === 1) throw slotPolicyNoMaster();
      if (proof === slot.id) throw passkeyProofRequired();
    }
    this.checkCredentials(master, keyFile);
    this.passkeys = this.passkeys.filter((p) => p.id !== slot.id);
    this.deviceSlots = this.deviceSlots.filter((s) => s.id !== slot.id);
    return slot;
  }
  /** The open re-key: when, and the entries checked off since. */
  private rotation: { since: string; done: Set<string> } | null = null;

  private rekeyChecks(reEntryKeyFile: string, reEntryMaster: string, newMaster: string, consent: boolean): void {
    this.requireUnlocked();
    this.checkMinLength(newMaster);
    this.requireWritable();
    if ((reEntryMaster === PASSKEY_CONFIRMED ? this.master : reEntryMaster.normalize("NFC")) === newMaster.normalize("NFC")) {
      throw new HttpError(400, "A re-key needs a new master passphrase: the one you typed is the current one.", "SAME_MASTER");
    }
    const { passkeys, devices } = this.otherSlots;
    if ((passkeys > 0 || devices > 0) && !consent) {
      throw new HttpError(409, "A re-key removes the passkeys and devices that open this vault.", "REKEY_REMOVES_SLOTS", { passkeys, devices });
    }
    this.checkCredentials(reEntryMaster, reEntryKeyFile);
  }

  /** POST /api/vault/rekey/new */
  offerRekey(reEntryKeyFile: string, reEntryMaster: string, newMaster: string, consent: boolean, newKeyFile: string | null = null): RecoveryOfferState {
    this.rekeyChecks(reEntryKeyFile, reEntryMaster, newMaster, consent);
    if (reEntryMaster === PASSKEY_CONFIRMED) this.requireOwnKeyFile(newKeyFile);
    return this.offer("REKEY", (this.recovery?.sequence ?? 0) + 1);
  }

  /** POST /api/vault/rekey: every password stays the same; every entry goes on the rotation list. */
  rekey(reEntryKeyFile: string, reEntryMaster: string, newKeyFile: string | null, newMaster: string, consent: boolean, first: string, second: string) {
    this.rekeyChecks(reEntryKeyFile, reEntryMaster, newMaster, consent);
    const pending = this.confirmed(first, second, "REKEY");
    const removed = { ...this.otherSlots };
    this.master = newMaster.normalize("NFC");
    this.keyFile = newKeyFile;
    this.recovery = { code: pending.code, sequence: pending.sequence, created: new Date().toISOString() };
    this.pending = null;
    this.otherSlots = { passkeys: 0, devices: 0 };
    const since = new Date().toISOString();
    this.rotation = { since, done: new Set() };
    return { since, open: this.entries.size, removedPasskeys: removed.passkeys, removedDevices: removed.devices, recoverySequence: pending.sequence };
  }

  private rotationOpen(): StoredEntry[] {
    const rotation = this.rotation;
    if (rotation === null) return [];
    return [...this.entries.values()].filter((e) => e.created <= rotation.since && !rotation.done.has(e.id));
  }

  /** GET /api/rotation */
  rotationList() {
    this.requireUnlocked();
    if (this.rotation === null) throw new HttpError(409, "There is no rotation list.", "NO_ROTATION");
    const since = this.rotation.since;
    const items = this.rotationOpen()
      .sort((a, b) => a.site.localeCompare(b.site, "en", { sensitivity: "base" }))
      .map((e) => ({
        id: e.id,
        kind: e.kind,
        title: e.site,
        username: e.username,
        url: e.urls[0] ?? "",
        password: e.current !== null,
        generated: e.current?.kind === "GENERATED",
        rotated: (e.passwordSetAt ?? "") > since,
        trashed: e.trashed !== null,
        readOnly: e.readOnly === true,
      }));
    return { since, items };
  }

  /** POST /api/rotation/{id}/done */
  rotationDone(id: string): void {
    this.requireUnlocked();
    this.requireWritable();
    if (this.rotation === null) throw new HttpError(409, "There is no rotation list.", "NO_ROTATION");
    const e = this.get(id);
    if (e.readOnly === true) throw new HttpError(409, "The entry was written by a newer Hatchlock.", "ENTRY_READ_ONLY", { title: e.site });
    this.rotation.done.add(id);
  }

  /** POST /api/rotation/forget */
  forgetBeforeRekey(reEntryKeyFile: string, reEntryMaster: string) {
    this.requireUnlocked();
    this.requireWritable();
    if (this.rotation === null) throw new HttpError(409, "There is no rotation list.", "NO_ROTATION");
    const open = this.rotationOpen().filter((e) => e.readOnly !== true).length;
    if (open > 0) throw new HttpError(409, `${open} entries are still on the rotation list.`, "ROTATION_OPEN", { open });
    this.checkCredentials(reEntryMaster, reEntryKeyFile);
    let previousRemoved = 0;
    let stillOld = 0;
    for (const e of this.entries.values()) {
      if (e.created > this.rotation.since || e.readOnly === true) continue;
      previousRemoved += e.history.length;
      e.history = [];
      if (e.current !== null && !((e.passwordSetAt ?? "") > this.rotation.since)) stillOld++;
    }
    this.rotation = null;
    return { previousRemoved, stillOld, keysKept: stillOld > 0 ? 1 : 0 };
  }

  /** Checks a re-entry (an export): the key file of a vault with one, then the master. Writes nothing. */
  verifyReEntry(keyFile: string, master: string): void {
    this.requireUnlocked();
    this.checkCredentials(master, keyFile);
    this.repromptUntil = Date.now() + 120_000; // every successful re-entry opens the re-prompt entries (docs/API.md)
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
    this.passkeyOffer = null;
    if (this.state === "UNLOCKED" || this.state === "RECOVERING") this.state = "LOCKED"; // RECOVERING: abandoned
    this.repromptUntil = 0;
    this.pending = null;
  }

  private get(id: string): StoredEntry {
    const e = this.entries.get(id);
    if (!e) throw new HttpError(404, "entry not found");
    return e;
  }

  private view(e: StoredEntry): Entry {
    const base = {
      id: e.id,
      site: e.site,
      url: e.url,
      username: e.username,
      notes: e.notes,
      historyCount: e.history.length,
      created: e.created,
      updated: e.updated,
      entryKind: e.kind,
      details: this.listDetails(e),
    };
    const c = e.current;
    return c !== null && c.kind === "GENERATED"
      ? { ...base, kind: "GENERATED", token: c.token, policy: { ...c.policy }, entropyBits: entropyBits(c.policy.length, c.policy.classes) }
      : { ...base, kind: "STORED", token: null, policy: null, entropyBits: null };
  }

  private listDetails(e: StoredEntry): Entry["details"] {
    const { id: _id, title: _title, username: _username, notes: _notes, created: _created, updated: _updated, ...rest } = this.details(e);
    return rest;
  }

  private details(e: StoredEntry): EntryDetails {
    return {
      id: e.id,
      kind: e.kind,
      title: e.site,
      username: e.kind === "login" ? e.username : "",
      urls: [...e.urls],
      notes: e.notes,
      fields: e.fields.map((f) => ({
        id: f.id,
        kind: f.kind,
        label: f.label,
        role: f.role,
        value: f.kind === "text" || f.kind === "date" ? f.value : null,
        hint: f.kind !== "hidden" ? null : f.role === "card.number" && this.cardNumberHint ? (f.secret ?? "").replace(/\D/g, "").slice(-4) : "",
        known: true,
      })),
      tags: [...e.tags],
      favorite: e.favorite,
      expires: e.expires,
      reprompt: e.reprompt,
      hasPassword: e.current !== null,
      readOnly: e.readOnly === true,
      trashed: e.trashed,
      rev: e.rev,
      created: e.created,
      updated: e.updated,
      conflict: this.conflictOf(e),
    };
  }

  private conflictOf(e: StoredEntry): EntryDetails["conflict"] {
    if (e.conflict == null) return null;
    const main = this.entries.get(e.conflict.of);
    return {
      ...e.conflict,
      main: main === undefined ? "gone" : main.trashed === null ? "entry" : "trash",
      mainAttachments: main !== undefined && main.attachments.length > 0,
    };
  }

  private sorted(list: StoredEntry[]): Entry[] {
    return list.map((e) => this.view(e)).sort((a, b) => a.site.localeCompare(b.site) || a.username.localeCompare(b.username));
  }

  list(): Entry[] {
    this.requireUnlocked();
    return this.sorted([...this.entries.values()].filter((e) => e.trashed === null));
  }

  /** GET /api/trash */
  trash(): Entry[] {
    this.requireUnlocked();
    return this.sorted([...this.entries.values()].filter((e) => e.trashed !== null));
  }

  /** The card number hint setting (GET /api/settings). */
  cardNumberHint = true;
  /** The vault setting "browser access" of the browser bridge (PUT /api/settings/browser-access). */
  browserAccess = true;

  /** Until when (Date.now()) entries with re-prompt are open; 0: closed. Every lock closes it. */
  private repromptUntil = 0;

  /** POST /api/reprompt: a re-entry opens the entries with re-prompt for two minutes. */
  openReprompt(keyFile: string, master: string): string {
    this.requireUnlocked();
    this.checkCredentials(master, keyFile);
    this.repromptUntil = Date.now() + 120_000;
    return new Date(this.repromptUntil).toISOString();
  }

  private requireReprompt(e: StoredEntry, what: string): void {
    if (e.reprompt && Date.now() >= this.repromptUntil) {
      throw new HttpError(400, `This entry asks for the master passphrase before ${what}.`, "RE_ENTRY_REQUIRED");
    }
  }

  /** An entry that may be changed: not in the trash. */
  private writable(id: string): StoredEntry {
    this.requireUnlocked();
    this.requireWritable();
    const e = this.get(id);
    if (e.trashed !== null) throw new HttpError(409, "The entry is in the trash: restore it first.");
    if (e.readOnly === true) {
      throw new HttpError(409, `The entry "${e.site}" was written by a newer Hatchlock; it can be read but not changed here.`, "ENTRY_READ_ONLY", {
        title: e.site,
      });
    }
    return e;
  }

  private touch(e: StoredEntry): void {
    e.rev++;
    e.updated = new Date().toISOString();
  }

  /** GET /api/entries/{id} */
  getDetails(id: string): EntryDetails {
    this.requireUnlocked();
    return this.details(this.get(id));
  }

  /** POST /api/entries/kinds: JSON and one secret per hidden or TOTP field, in order. */
  createKind(body: unknown, secrets: string[]): EntryDetails {
    this.requireUnlocked();
    this.requireWritable();
    const b = (body ?? {}) as Record<string, unknown>;
    const kind = b.kind;
    if (kind === "login") throw new HttpError(400, "A login is created with its password (POST /api/entries)");
    if (typeof kind !== "string" || !(WRITABLE_KINDS as readonly string[]).includes(kind)) throw new HttpError(400, "The kind is note, card, identity or other");
    if (!Array.isArray(b.fields)) throw new HttpError(400, "fields must be an array");
    const requests = b.fields.map(fieldRequestOf);
    const needed = requests.filter((f) => f.kind === "hidden" || f.kind === "totp").length;
    if (needed !== secrets.length) throw new HttpError(400, "Malformed request");
    let next = 0;
    const fields = requests.map((f) => this.storedField(f, f.kind === "hidden" || f.kind === "totp" ? secrets[next++]! : ""));
    this.checkFields(fields);
    const now = new Date().toISOString();
    const urls = urlsOf(b.urls);
    const e: StoredEntry = {
      id: randomUUID(),
      site: string(b.title, "The title", LIMITS.title, true).trim(),
      url: urls[0] ?? "",
      username: "",
      notes: string(b.notes, "The notes", LIMITS.notes),
      created: now,
      updated: now,
      current: null,
      history: [],
      kind,
      urls,
      tags: tagsOf(b.tags),
      favorite: b.favorite === true,
      expires: expiresOf(b.expires),
      reprompt: b.reprompt === true,
      fields,
      attachments: [],
      trashed: null,
      rev: 1,
    };
    this.entries.set(e.id, e);
    return this.details(e);
  }

  /**
   * POST /api/entries/login: a login with everything at once. `password` is "" for a generated one (`policy`
   * given); `secrets` holds one value per hidden or TOTP field, in order. Nothing is stored on a refusal.
   */
  createLogin(body: unknown, password: string, secrets: string[]): Entry {
    this.requireUnlocked();
    this.requireWritable();
    const b = (body ?? {}) as Record<string, unknown>;
    const generated = b.policy !== null && b.policy !== undefined;
    if (generated && password !== "") throw new HttpError(400, "Malformed request");
    const requests = b.fields === undefined || b.fields === null ? [] : Array.isArray(b.fields) ? b.fields.map(fieldRequestOf) : null;
    if (requests === null) throw new HttpError(400, "fields must be an array");
    const needed = requests.filter((f) => f.kind === "hidden" || f.kind === "totp").length;
    if (needed !== secrets.length) throw new HttpError(400, "Malformed request");
    const site = string(b.title, "Site", LIMITS.title, true).trim();
    const username = string(b.username, "The username", 200).trim();
    const notes = string(b.notes, "The notes", LIMITS.notes);
    const urls = urlsOf(b.urls);
    const tags = tagsOf(b.tags);
    const expires = expiresOf(b.expires);
    let next = 0;
    const fields = requests.map((f) => this.storedField(f, f.kind === "hidden" || f.kind === "totp" ? secrets[next++]! : ""));
    this.checkFields(fields);
    let current: Secret;
    if (generated) {
      const policy = validatePolicy(b.policy);
      const token = newToken();
      this.knownTokens.add(token);
      current = { kind: "GENERATED", token, policy };
    } else {
      current = { kind: "STORED", password: storedPassword(password) };
    }
    const now = new Date().toISOString();
    const e: StoredEntry = {
      id: randomUUID(),
      site,
      url: urls[0] ?? "",
      username,
      notes,
      created: now,
      updated: now,
      current,
      history: [],
      passwordSetAt: now,
      kind: "login",
      urls,
      tags,
      favorite: b.favorite === true,
      expires,
      reprompt: b.reprompt === true,
      fields,
      attachments: [],
      trashed: null,
      rev: 1,
    };
    this.entries.set(e.id, e);
    return this.view(e);
  }

  private storedField(f: FieldRequest, secret: string, id: string = randomUUID()): StoredField {
    const value = f.kind === "hidden" ? hiddenValue(secret, f.role) : f.kind === "totp" ? normaliseTotp(secret) : null;
    return { id, kind: f.kind, label: f.label, role: f.role, value: f.value, secret: value };
  }

  private checkFields(fields: StoredField[]): void {
    if (fields.length > LIMITS.fields) throw new HttpError(400, `An entry has at most ${LIMITS.fields} fields`);
    const roles = new Set<string>();
    for (const f of fields) {
      if (f.role in ROLES) {
        if (roles.has(f.role)) throw new HttpError(400, `The role ${f.role} is there twice`);
        roles.add(f.role);
      }
    }
  }

  /** PUT /api/entries/{id}/content */
  editContent(id: string, body: unknown): EntryDetails {
    const e = this.writable(id);
    const b = (body ?? {}) as Record<string, unknown>;
    const kind = b.kind;
    if (typeof kind !== "string") throw new HttpError(400, "The kind is required");
    if (e.kind === "login" && kind !== "login") throw new HttpError(400, "A login stays a login");
    if (e.kind !== "login" && !(WRITABLE_KINDS as readonly string[]).includes(kind)) throw new HttpError(400, "The kind is note, card, identity or other");
    const reprompt = b.reprompt === undefined || b.reprompt === null ? e.reprompt : b.reprompt === true;
    if (e.reprompt && !reprompt) this.requireReprompt(e, "re-prompt is turned off");
    if (e.reprompt && kind !== e.kind) this.requireReprompt(e, "its kind changes");
    const urls = urlsOf(b.urls);
    const next = {
      site: string(b.title, "The title", LIMITS.title, true).trim(),
      username: kind === "login" ? string(b.username, "The username", 200).trim() : "",
      notes: string(b.notes, "The notes", LIMITS.notes),
      tags: tagsOf(b.tags),
      expires: expiresOf(b.expires),
    };
    Object.assign(e, next, { kind, urls, url: urls[0] ?? "", favorite: b.favorite === true, reprompt });
    this.touch(e);
    return this.details(e);
  }

  /**
   * GET /api/health: a rough estimate like the server's (length × character set; a few common passwords).
   * POST /api/health with a file: a path ending in .txt stands for a Pwned Passwords file that knows MOCK_LEAKED.
   */
  passwordHealth(breachFile?: string): { checked: number; issues: unknown[]; skipped: string[]; breachChecked: boolean; duplicates: unknown[] } {
    this.requireUnlocked();
    if (breachFile !== undefined && !breachFile.endsWith(".txt")) {
      const file = breachFile.split(/[\\/]/).pop() ?? breachFile;
      throw new HttpError(400, `${file} is not a Pwned Passwords file (SHA-1, ordered by hash)`, "BREACH_FILE_INVALID", { problem: "format", file });
    }
    const rated = [...this.entries.values()]
      .filter((e) => e.trashed === null && e.current !== null)
      .sort((a, b) => a.site.localeCompare(b.site))
      .map((e) => {
        const c = e.current!;
        const password = c.kind === "STORED" ? c.password : derive(this.seedSecret, c.token, c.policy);
        return { e, password, bits: c.kind === "GENERATED" ? Math.floor(entropyBits(c.policy.length, c.policy.classes)) : mockBits(password) };
      });
    const counts = new Map<string, number>();
    for (const r of rated) counts.set(r.password, (counts.get(r.password) ?? 0) + 1);
    const groups = new Map<string, number>();
    const issues = [];
    const breachedOf = (password: string) => (breachFile === undefined ? 0 : (MOCK_LEAKED[password] ?? 0));
    for (const r of [...rated].sort((a, b) => breachedOf(b.password) - breachedOf(a.password) || a.bits - b.bits)) {
      const count = counts.get(r.password)!;
      const weak = r.bits < 60;
      const breached = breachedOf(r.password);
      const setAt = r.e.passwordSetAt ?? null;
      const old = setAt !== null && Date.now() - Date.parse(setAt) > 365 * 86_400_000;
      if (!weak && count === 1 && breached === 0 && !old) continue;
      if (count > 1 && !groups.has(r.password)) groups.set(r.password, groups.size + 1);
      issues.push({ id: r.e.id, title: r.e.site, username: r.e.username, generated: r.e.current!.kind === "GENERATED", bits: r.bits, weak, reuseGroup: count > 1 ? groups.get(r.password)! : 0, reuseCount: count, breached, setAt, old });
    }
    return { checked: rated.length, issues, skipped: [], breachChecked: breachFile !== undefined, duplicates: this.duplicates() };
  }

  /**
   * "duplicates" of the password report, by the server's rule: logins outside the trash with a username, the same
   * site and username (ignoring case), or the same username and the host of one's URL equal to the other's site or
   * URL host; grouped transitively, ordered by site, the most recently changed first.
   */
  private duplicates(): { entries: unknown[]; samePassword: boolean }[] {
    const logins = [...this.entries.values()].filter((e) => e.trashed === null && e.kind === "login" && e.username.trim() !== "");
    const key = (a: string, b: string) => `${a.trim().toLowerCase()}\u0000${b.trim().toLowerCase()}`;
    const parent = logins.map((_, i) => i);
    const root = (i: number): number => (parent[i] === i ? i : (parent[i] = root(parent[i]!)));
    const union = (a: number, b: number) => {
      const [ra, rb] = [root(a), root(b)];
      if (ra !== rb) parent[Math.max(ra, rb)] = Math.min(ra, rb);
    };
    const accounts = new Map<string, number>();
    const urlHosts = new Map<string, number>();
    logins.forEach((e, i) => {
      const k = key(e.site, e.username);
      if (accounts.has(k)) union(accounts.get(k)!, i);
      else accounts.set(k, i);
      const host = hostOf(e.url);
      if (host === "") return;
      const h = key(host, e.username);
      if (urlHosts.has(h)) union(urlHosts.get(h)!, i);
      else urlHosts.set(h, i);
    });
    logins.forEach((e, i) => {
      const byUrl = urlHosts.get(key(hostOf(e.site), e.username));
      if (byUrl !== undefined) union(byUrl, i);
    });
    const groups = new Map<number, StoredEntry[]>();
    logins.forEach((e, i) => groups.set(root(i), [...(groups.get(root(i)) ?? []), e]));
    const passwordOf = (e: StoredEntry) => {
      const c = e.current;
      return c === null ? null : c.kind === "STORED" ? c.password : derive(this.seedSecret, c.token, c.policy);
    };
    const firstTitle = (g: StoredEntry[]) => g.map((e) => e.site).sort((a, b) => a.localeCompare(b, "en", { sensitivity: "base" }))[0]!;
    return [...groups.values()]
      .filter((g) => g.length > 1)
      .sort((a, b) => firstTitle(a).localeCompare(firstTitle(b), "en", { sensitivity: "base" }))
      .map((g) => {
        const first = passwordOf(g[0]!);
        return {
          entries: [...g]
            .sort((a, b) => b.updated.localeCompare(a.updated))
            .map((e) => ({ id: e.id, title: e.site, username: e.username, url: e.url, kind: e.current?.kind ?? "STORED", updated: e.updated })),
          samePassword: first !== null && g.every((e) => passwordOf(e) === first),
        };
      });
  }

  /** POST /api/tags/rename: the tag, ignoring case, on every entry (the trash too); read-only entries are skipped. */
  renameTag(body: unknown): { tag: string; changed: number; skipped: string[] } {
    this.requireUnlocked();
    const b = (body ?? {}) as Record<string, unknown>;
    const from = tagsOf([b.from])[0]!;
    const to = tagsOf([b.to])[0]!;
    this.requireWritable();
    let changed = 0;
    const skipped: string[] = [];
    for (const e of [...this.entries.values()].sort((x, y) => x.site.localeCompare(y.site))) {
      if (!e.tags.some((t) => t.toLowerCase() === from.toLowerCase())) continue;
      if (e.readOnly === true) {
        skipped.push(e.site);
        continue;
      }
      const tags: string[] = [];
      for (const t of e.tags) {
        const next = t.toLowerCase() === from.toLowerCase() ? to : t;
        if (!tags.some((x) => x.toLowerCase() === next.toLowerCase())) tags.push(next);
      }
      if (tags.join("\u0000") === e.tags.join("\u0000")) continue;
      e.tags = tags;
      this.touch(e);
      changed++;
    }
    return { tag: to, changed, skipped };
  }

  private field(e: StoredEntry, fieldId: string): StoredField {
    const f = e.fields.find((x) => x.id === fieldId);
    if (!f) throw new HttpError(404, "No such field");
    return f;
  }

  /** POST /api/entries/{id}/fields */
  addField(id: string, body: unknown, secret: string): EntryDetails {
    const e = this.writable(id);
    const fields = [...e.fields, this.storedField(fieldRequestOf(body), secret)];
    this.checkFields(fields);
    e.fields = fields;
    this.touch(e);
    return this.details(e);
  }

  /** PUT /api/entries/{id}/fields/{field}: an empty secret keeps the value of a hidden or TOTP field of the same kind. */
  updateField(id: string, fieldId: string, body: unknown, secret: string): EntryDetails {
    const e = this.writable(id);
    const old = this.field(e, fieldId);
    const request = fieldRequestOf(body);
    const wasSecret = old.kind === "hidden" || old.kind === "totp";
    const isSecret = request.kind === "hidden" || request.kind === "totp";
    if (wasSecret && !isSecret) this.requireReprompt(e, "a hidden value becomes visible");
    const keep = isSecret && secret === "" && old.kind === request.kind;
    const next: StoredField = keep ? { ...old, label: request.label, role: request.role } : this.storedField(request, secret, old.id);
    const fields = e.fields.map((f) => (f.id === fieldId ? next : f));
    this.checkFields(fields);
    e.fields = fields;
    this.touch(e);
    return this.details(e);
  }

  /** PUT /api/entries/{id}/fields */
  reorderFields(id: string, body: unknown): EntryDetails {
    const e = this.writable(id);
    const order = (body as Record<string, unknown> | null)?.order;
    if (!Array.isArray(order) || order.length !== e.fields.length || new Set(order).size !== order.length) {
      throw new HttpError(400, "The order names every field once");
    }
    e.fields = order.map((fid) => this.field(e, String(fid)));
    this.touch(e);
    return this.details(e);
  }

  /** DELETE /api/entries/{id}/fields/{field} */
  removeField(id: string, fieldId: string): EntryDetails {
    const e = this.writable(id);
    this.field(e, fieldId);
    e.fields = e.fields.filter((f) => f.id !== fieldId);
    this.touch(e);
    return this.details(e);
  }

  /** POST /api/entries/{id}/fields/{field}/value */
  fieldValue(id: string, fieldId: string): string {
    this.requireUnlocked();
    const e = this.get(id);
    const f = this.field(e, fieldId);
    if (f.secret === null) throw new HttpError(400, "This field has no hidden value");
    if (this.damaged.has(f.id)) throw new HttpError(409, "The value of this field cannot be opened: it is damaged.");
    this.requireReprompt(e, "its hidden values are shown or copied");
    return f.secret;
  }

  /** GET /api/entries/{id}/fields/{field}/code */
  fieldCode(id: string, fieldId: string, nowMs: number): { code: string; remaining: number } {
    this.requireUnlocked();
    const e = this.get(id);
    const f = this.field(e, fieldId);
    if (f.kind !== "totp" || f.secret === null) throw new HttpError(400, "This field is no one-time code");
    this.requireReprompt(e, "its one-time codes are shown");
    return totpCode(f.secret, nowMs);
  }

  /** GET /api/entries/{id}/attachments */
  attachments(id: string): { id: string; name: string; size: number; created: string }[] {
    this.requireUnlocked();
    return this.get(id).attachments.map((a) => ({ id: a.id, name: a.name, size: a.bytes.length, created: a.created }));
  }

  /** POST /api/entries/{id}/attachments */
  attach(id: string, name: string, bytes: Uint8Array) {
    const e = this.writable(id);
    if (e.attachments.length >= LIMITS.attachments) throw new HttpError(400, `An entry has at most ${LIMITS.attachments} attachments`);
    if (bytes.length > LIMITS.attachment) throw new HttpError(400, "An attachment is at most 1 MiB");
    const total = [...this.entries.values()].reduce((sum, x) => sum + x.attachments.reduce((n, a) => n + a.bytes.length, 0), 0);
    if (total + bytes.length > LIMITS.vaultAttachments) throw new HttpError(400, "The vault holds at most 32 MiB of attachments");
    const clean = attachmentName(name);
    if (e.attachments.some((a) => a.name === clean)) throw new HttpError(400, `The entry has an attachment named ${clean} already`);
    const attachment = { id: randomUUID(), name: clean, created: new Date().toISOString(), bytes: Buffer.from(bytes) };
    e.attachments.push(attachment);
    this.touch(e);
    return { id: attachment.id, name: attachment.name, size: attachment.bytes.length, created: attachment.created };
  }

  /** POST /api/entries/{id}/attachments/{attachment}/content */
  attachmentContent(id: string, attachmentId: string): { name: string; bytes: Buffer } {
    this.requireUnlocked();
    const e = this.get(id);
    const a = e.attachments.find((x) => x.id === attachmentId);
    if (!a) throw new HttpError(404, "No such attachment");
    this.requireReprompt(e, "an attachment of it is saved");
    return { name: a.name, bytes: Buffer.from(a.bytes) };
  }

  /** DELETE /api/entries/{id}/attachments/{attachment} */
  detach(id: string, attachmentId: string): void {
    const e = this.writable(id);
    if (!e.attachments.some((a) => a.id === attachmentId)) throw new HttpError(404, "No such attachment");
    e.attachments = e.attachments.filter((a) => a.id !== attachmentId);
    this.touch(e);
  }

  /** POST /api/entries/{id}/trash */
  moveToTrash(id: string): Entry {
    const e = this.writable(id);
    e.trashed = new Date().toISOString();
    e.rev++;
    return this.view(e);
  }

  /** POST /api/entries/{id}/restore */
  restore(id: string): Entry {
    this.requireUnlocked();
    this.requireWritable();
    const e = this.get(id);
    if (e.trashed === null) throw new HttpError(409, "The entry is not in the trash");
    e.trashed = null;
    e.rev++;
    return this.view(e);
  }

  // ---- conflict copies (concept folder-sync 8.4, 9.2)

  /** Copies already merged: a second merge of the same file writes nothing. */
  private readonly merged = new Set<string>();

  /**
   * POST /api/vault/merge: the copy holds one entry changed on the other computer, so the merge keeps both
   * versions (a conflict copy next to the first entry by title), and one entry the vault lacks.
   */
  mergeCopy(file: string): { changed: boolean; added: number; updated: number; removed: number; copies: string[]; heldSlots: number; settings: string[] } {
    this.requireUnlocked();
    this.requireWritable();
    if (this.merged.has(file)) return { changed: false, added: 0, updated: 0, removed: 0, copies: [], heldSlots: 0, settings: [] };
    this.merged.add(file);
    const live = [...this.entries.values()].filter((e) => e.trashed === null && e.conflict == null).sort((a, b) => a.site.localeCompare(b.site));
    const copies: string[] = [];
    const first = live[0];
    if (first !== undefined) copies.push(this.seedConflictCopy(first.site, "changed on the other computer"));
    return { changed: true, added: 0, updated: 0, removed: 0, copies, heldSlots: 0, settings: [] };
  }

  /** Tests and dev: a conflict copy of the entry with this title, with other notes; returns its id. */
  seedConflictCopy(title: string, notes: string, why = "edit"): string {
    const main = this.get(this.idOf(title));
    const id = randomUUID();
    const when = new Date(Date.parse(main.updated) - 60_000).toISOString();
    this.entries.set(id, {
      ...main,
      id,
      notes,
      fields: main.fields.map((f) => ({ ...f })),
      attachments: [],
      urls: [...main.urls],
      tags: [...main.tags],
      history: [...main.history],
      updated: when,
      conflict: { of: main.id, why },
    });
    return id;
  }

  /** The conflict copy and the entry it was split from (null if that is gone). */
  private conflictPair(id: string): [StoredEntry, StoredEntry | null] {
    this.requireUnlocked();
    this.requireWritable();
    const copy = this.get(id);
    if (copy.conflict == null) throw new HttpError(409, `The entry "${copy.site}" is not a conflict copy.`, "NOT_A_CONFLICT_COPY", { title: copy.site });
    if (copy.readOnly === true) throw new HttpError(409, `The entry "${copy.site}" was written by a newer Hatchlock.`, "ENTRY_READ_ONLY", { title: copy.site });
    return [copy, this.entries.get(copy.conflict.of) ?? null];
  }

  /** POST /api/entries/{id}/keep-version: the entry it was split from becomes this content; the copy is purged. */
  keepConflictVersion(id: string): EntryDetails {
    const [copy, main] = this.conflictPair(id);
    if (main === null) {
      copy.conflict = null;
      this.touch(copy);
      return this.details(copy);
    }
    const { id: _id, created: _created, rev: _rev, conflict: _conflict, attachments, ...content } = copy;
    Object.assign(main, content, { attachments: [...main.attachments, ...attachments] });
    this.touch(main);
    this.entries.delete(copy.id);
    return this.details(main);
  }

  /** POST /api/entries/{id}/delete-version: the copy is purged. */
  deleteConflictVersion(id: string): void {
    const [copy] = this.conflictPair(id);
    this.entries.delete(copy.id);
  }

  /** Tests and dev: an entry as if a newer Hatchlock wrote it (shown, refused with 409 when changed). */
  makeEntryReadOnly(title: string): void {
    this.get(this.idOf(title)).readOnly = true;
  }

  /** Tests and dev: the id of the entry with this title. */
  idOf(title: string): string {
    const e = [...this.entries.values()].find((x) => x.site === title);
    if (!e) throw new Error(`no entry ${title}`);
    return e.id;
  }

  /** Tests: removes every TOTP field (a vault without one-time codes yet). */
  removeTotpFields(): void {
    for (const e of this.entries.values()) e.fields = e.fields.filter((f) => f.kind !== "totp");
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
    if (master === PASSKEY_CONFIRMED) throw new HttpError(400, "This action needs the master passphrase", "MASTER_RE_ENTRY_ONLY");
    if (this.master !== null) this.checkCredentials(master, keyFile);
    this.knownTokens.add(token);
    return this.store(f, { kind: "GENERATED", token, policy: { length: 32, classes: "luds" } });
  }

  private store(f: Fields, secret: Secret): Entry {
    const now = new Date().toISOString();
    const stored: StoredEntry = {
      id: randomUUID(),
      ...f,
      created: now,
      updated: now,
      current: secret,
      history: [],
      passwordSetAt: now,
      kind: "login",
      urls: f.url === "" ? [] : [f.url],
      tags: [],
      favorite: false,
      expires: null,
      reprompt: false,
      fields: [],
      attachments: [],
      trashed: null,
      rev: 1,
    };
    this.entries.set(stored.id, stored);
    return this.view(stored);
  }

  update(id: string, body: unknown): Entry {
    this.requireUnlocked();
    this.requireWritable();
    const e = this.writable(id);
    const f = fields(body);
    Object.assign(e, f, { urls: f.url === "" ? e.urls.slice(1) : [f.url, ...e.urls.slice(1)] });
    this.touch(e);
    return this.view(e);
  }

  private replaceSecret(e: StoredEntry, next: Secret): void {
    if (e.current === null) throw new HttpError(409, "This entry has no password");
    e.history.unshift(e.current);
    e.history.length = Math.min(e.history.length, MAX_HISTORY);
    e.current = next;
    e.updated = new Date().toISOString();
    e.passwordSetAt = e.updated;
  }

  /** New generated password; a STORED entry becomes GENERATED, its password moves into the history. */
  rotate(id: string, body: unknown): Entry {
    this.requireUnlocked();
    this.requireWritable();
    const e = this.writable(id);
    const policy = validatePolicy((body as Record<string, unknown> | null)?.policy);
    const token = newToken();
    this.knownTokens.add(token);
    this.replaceSecret(e, { kind: "GENERATED", token, policy });
    return this.view(e);
  }

  changePassword(id: string, password: string): Entry {
    this.requireUnlocked();
    this.requireWritable();
    const e = this.writable(id);
    if (e.current?.kind !== "STORED") throw new HttpError(409, "this entry has a generated password – use rotate");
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
    if (e.current === null) throw new HttpError(409, "This entry has no password");
    this.requireReprompt(e, "its password is shown or copied");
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
    const skipped: string[] = [];
    const rows = [...this.entries.values()].map((e) => {
      const c = e.current;
      const password = c === null ? "" : c.kind === "STORED" ? c.password : derive(this.seedSecret, c.token, c.policy);
      const lines = c?.kind === "GENERATED" ? [`hatchlock-token: ${c.token}`] : [];
      for (const f of e.fields) {
        if (this.damaged.has(f.id)) skipped.push(`${e.site}: ${f.label}`);
        else lines.push(`${f.label}: ${f.secret ?? f.value ?? ""}`);
      }
      const type = e.kind === "note" ? "note" : "login";
      return ["", e.favorite ? "1" : "", type, e.site, e.notes, lines.join("\n"), e.reprompt ? "1" : "0", e.url, e.username, password, ""].map(quote).join(",");
    });
    this.lastExportSkipped = skipped;
    return [header, ...rows].map((line) => `${line}\r\n`).join("");
  }

  /**
   * The complete export as Bitwarden JSON, simplified: every entry with its kind (login → 1, note → 2, card → 3,
   * identity → 4, other → 2 with hatchlock-kind), password, fields as custom fields and the token.
   */
  /**
   * The warnings of a complete export (X-Export-Notices): a title longer than Bitwarden imports (the real
   * server counts the bytes of Bitwarden's encrypted name; the mock warns from 500 bytes of UTF-8 on).
   */
  exportJsonNotices(ids?: ReadonlySet<string>): { reason: string; data: Record<string, unknown>; message: string }[] {
    return [...this.entries.values()]
      .filter((e) => e.trashed === null && (ids === undefined || ids.has(e.id)) && new TextEncoder().encode(e.site).length > 500)
      .map((e) => ({
        reason: "EXPORT_TITLE_TOO_LONG",
        data: { title: e.site.slice(0, 60) },
        message: `${e.site.slice(0, 60)}: the title is longer than Bitwarden imports`,
      }));
  }

  /** The complete export; with `ids` only these entries (404 if one is not in the list). */
  exportJson(ids?: ReadonlySet<string>): string {
    this.requireUnlocked();
    const skipped: string[] = [];
    const types: Record<string, number> = { login: 1, note: 2, card: 3, identity: 4 };
    const listed = [...this.entries.values()].filter((e) => e.trashed === null);
    if (ids !== undefined && [...ids].some((id) => !listed.some((e) => e.id === id))) {
      throw new HttpError(404, "Entry not found", "ENTRY_NOT_FOUND");
    }
    const items = listed.filter((e) => ids === undefined || ids.has(e.id)).map((e) => {
      const c = e.current;
      const password = c === null ? null : c.kind === "STORED" ? c.password : derive(this.seedSecret, c.token, c.policy);
      const fields: { name: string; value: string; type: number }[] = [];
      for (const f of e.fields) {
        if (this.damaged.has(f.id)) skipped.push(`${e.site}: ${f.label}`);
        else fields.push({ name: f.label, value: f.secret ?? f.value ?? "", type: f.secret !== undefined && f.secret !== null ? 1 : 0 });
      }
      if (c?.kind === "GENERATED") fields.push({ name: "hatchlock-token", value: c.token, type: 0 });
      fields.push({ name: "hatchlock-kind", value: e.kind, type: 0 });
      return {
        id: e.id,
        type: types[e.kind] ?? 2,
        reprompt: e.reprompt ? 1 : 0,
        name: e.site,
        notes: e.notes === "" ? null : e.notes,
        favorite: e.favorite,
        fields,
        login: e.kind === "login" ? { uris: e.url ? [{ match: null, uri: e.url }] : [], username: e.username, password, totp: null } : undefined,
        secureNote: types[e.kind] === undefined || e.kind === "note" ? { type: 0 } : undefined,
      };
    });
    this.lastExportSkipped = skipped;
    return JSON.stringify({ encrypted: false, folders: [], items });
  }

  /** Values the last export left out because they are damaged, as "<title>: <label>" (X-Export-Skipped). */
  lastExportSkipped: string[] = [];

  /** Fields whose secret record is damaged (tests): shown as such, left out of an export. */
  private damaged = new Set<string>();

  damageField(title: string, label: string): void {
    const e = this.get(this.idOf(title));
    this.damaged.add(e.fields.find((f) => f.label === label)!.id);
  }

  /** Number of entries (for X-Export-Entries). */
  size(): number {
    return this.entries.size;
  }

  /** CSV preview (no passwords) or import (all rows at once, after validating the whole file). */
  csv(bytes: Uint8Array, mode: "preview" | "import", duplicates: DuplicateMode) {
    this.requireUnlocked();
    const parsed = isJson(bytes) ? parseBitwardenJson(bytes) : { ...parseCsv(bytes), kinds: [] as string[] };
    const seen = new Set([...this.entries.values()].filter((e) => e.kind === "login" && e.trashed === null).map((e) => duplicateKey(e.site, e.username)));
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
        ...("warningDetails" in parsed ? { warningDetails: parsed.warningDetails } : {}),
        // the real server names more of what a file holds that it does not take over
        notImported: notImportedOf(parsed),
        items: rows.map(({ row, duplicate }, i) => ({ site: row.site, username: row.username, url: row.url, duplicate, kind: parsed.kinds[i] ?? "login" })),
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

/** What the mock names of what a file does not take over: rows without a password. */
function notImportedOf(parsed: object): unknown[] {
  const count = "withoutPassword" in parsed && typeof parsed.withoutPassword === "number" ? parsed.withoutPassword : 0;
  return count > 0 ? [{ what: "Rows without a password", count, unit: "row", reason: "LOST_NO_PASSWORD", data: {} }] : [];
}

/** Whether an import file is JSON (its first character other than white space is "{"). */
function isJson(bytes: Uint8Array): boolean {
  return new TextDecoder().decode(bytes.subarray(0, 64)).trimStart().startsWith("{");
}

/**
 * The mock's Bitwarden JSON import: logins with a password become rows like a CSV import (the real server
 * imports every kind with its fields, docs/API.md); the preview names the kind of each item.
 */
function parseBitwardenJson(bytes: Uint8Array) {
  let doc: { encrypted?: boolean; passwordProtected?: boolean; items?: unknown };
  try {
    doc = JSON.parse(new TextDecoder().decode(bytes)) as typeof doc;
  } catch {
    throw new HttpError(400, "The file is not valid JSON");
  }
  if (doc.encrypted === true) {
    throw new HttpError(400, doc.passwordProtected === true ? "This export is password-protected: give its password"
      : "This Bitwarden export is encrypted with the key of your Bitwarden account (\"account restricted\"): only Bitwarden can open it.");
  }
  if (!Array.isArray(doc.items)) throw new HttpError(400, "This JSON file is not a Bitwarden export (it has no \"items\")");
  type Item = { type?: number; name?: string; notes?: string | null; login?: { username?: string; password?: string | null; uris?: { uri?: string }[] }; fields?: { name?: string; value?: string }[] };
  const kinds: Record<number, string> = { 1: "login", 2: "note", 3: "card", 4: "identity", 5: "other" };
  const rows: { site: string; url: string; username: string; notes: string; password: string }[] = [];
  const itemKinds: string[] = [];
  let skipped = 0;
  const own = (item: Item) => item.fields?.find((f) => f.name === "hatchlock-kind")?.value;
  for (const item of doc.items as Item[]) {
    const password = item.login?.password ?? "";
    if (item.type !== 1 || password === "") {
      skipped++;
      continue;
    }
    rows.push({ site: item.name ?? "", url: item.login?.uris?.[0]?.uri ?? "", username: item.login?.username ?? "", notes: item.notes ?? "", password });
    itemKinds.push(own(item) ?? kinds[item.type] ?? "other");
  }
  const hatchlock = (doc.items as Item[]).some((item) => own(item) !== undefined);
  return {
    format: hatchlock ? "Hatchlock (complete export)" : "Bitwarden JSON",
    rows,
    skipped,
    warnings: skipped > 0 ? [`${skipped} item(s) other than logins are imported by the real server only (mock)`] : [],
    kinds: itemKinds,
  };
}

/** Deterministic fake password (HMAC stream + rejection sampling + class check). */
/** The mock's strength estimate: a few common passwords, otherwise length × character set. */
/** What the mock's Pwned Passwords file knows: password → times seen. */
const MOCK_LEAKED: Record<string, number> = { "0815": 48_211, "Summer2019!": 3_712, "Leaked-But-Long-Passphrase-7": 2 };

/** Like the server's Hosts.siteOf: lower-case host of a URL without "www.", or "". */
function hostOf(url: string): string {
  let s = url.trim();
  const scheme = s.indexOf("://");
  if (scheme >= 0) s = s.slice(scheme + 3);
  s = s.split(/[/?#]/)[0]!;
  s = s.slice(s.lastIndexOf("@") + 1);
  if (!s.startsWith("[")) s = s.split(":")[0]!;
  s = s.toLowerCase();
  return s.startsWith("www.") ? s.slice(4) : s;
}

function mockBits(password: string): number {
  if (["123456", "password", "qwerty", "letmein"].includes(password.toLowerCase())) return 2;
  const set = (/[a-z]/.test(password) ? 26 : 0) + (/[A-Z]/.test(password) ? 26 : 0) + (/[0-9]/.test(password) ? 10 : 0) + (/[^a-zA-Z0-9]/.test(password) ? 33 : 0);
  return Math.floor(password.length * Math.log2(Math.max(set, 2)));
}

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

function passkeySlot(p: MockPasskey): MockSlot {
  return {
    id: p.id, shortId: p.id.slice(0, 8), kind: "passkey", kindCode: 2, newer: false, label: p.label, created: p.created,
    platform: null, protection: null, protectionUnknown: false, model: null, modelUnknown: false,
    construction: null, constructionUnknown: false, removable: true,
  };
}

const passkeyProofRequired = (): HttpError =>
  new HttpError(409, "Without a master passphrase, confirm with a passkey that stays. Nothing was changed.", "PASSKEY_PROOF_REQUIRED");

const slotPolicyNoMaster = (): HttpError =>
  new HttpError(409, "The vault needs a master passphrase or a passkey besides its recovery code", "SLOT_POLICY", { problem: "noMaster" });
