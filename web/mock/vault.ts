import { createHmac, randomBytes, randomUUID } from "node:crypto";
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
  movedNotes: boolean;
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
  /** notes the update to format 7 moved into a hidden field (read with POST /api/entries/{id}/notes) */
  movedNotes?: string;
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
export const CURRENT_FORMAT = 7;

export type ReadOnlyReason =
  | "NOT_INTERACTIVE"
  | "BACKUP_COPY"
  | "NOT_WRITABLE"
  | "UPDATE_FAILED"
  | "NEWER_SLOT"
  | "RECOVERY_CODE_NOT_SAVED";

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
  RECOVERY_CODE_NOT_SAVED:
    "The recovery code of this vault could not be saved (No space left on device), so it is open read-only for now. Lock it and unlock it again to create its recovery code.",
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
      throw new HttpError(400, `${upper === "U" ? "U is not used in recovery codes" : "A recovery code has only the digits 0-9 and the letters A-Z without I, L, O and U"}; check group ${group}.`, "RECOVERY_CODE_TYPO", { group });
    }
    digits += value;
  }
  if (digits.length !== 55) {
    throw new HttpError(400, `A recovery code has 55 characters (11 groups of 5); this one has ${digits.length}.`, "RECOVERY_CODE_TYPO");
  }
  return digits;
}

/** A recovery code offered and not committed yet. */
export interface RecoveryOfferState {
  code: string;
  groups: [number, number];
  sequence: number;
  purpose: "CREATE" | "MANDATORY" | "REGENERATE" | "RECOVER";
}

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
  state: "UNINITIALIZED" | "LOCKED" | "UNLOCKED" | "TOO_NEW" | "RECOVERING" = "UNINITIALIZED";
  /** The vault's recovery code (canonical text), its number and date; null: none (an updated vault, see makeRecoveryCodeMissing). */
  private recovery: { code: string; sequence: number; created: string } | null = null;
  /** Since when the mandatory recovery code is due (a vault without one). */
  private recoveryRequiredSince: string | null = null;
  /** The code offered last, until committed or the vault is locked. */
  private pending: RecoveryOfferState | null = null;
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
  formatUpdate: { fromFormat: number; backup: string; movedNotes?: string[] } | null = null;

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
    // an entry whose long notes the update to format 7 moved into a hidden field
    const router = [...this.entries.values()].find((e) => e.site === "router admin")!;
    router.movedNotes = "Factory reset: hold the button for 30 s.\nSerial number on the back.";
    add("mail.example.org", "", "jane@example.org", "", { length: 64, classes: "luds" }, 1);
    add("Wi-Fi", "javascript:alert(1)", "", "URL is not http(s), so it is not shown as a link.", {
      length: 24,
      classes: "lu",
    });
    const library = this.createStored({ site: "City library", url: "https://library.example", username: "1234-5678", notes: "PIN only digits." }, "4711");
    this.changePassword(library.id, "0815");
    const netflix = this.createStored({ site: "netflix.com", url: "https://www.netflix.com/login", username: "jane@example.org", notes: "" }, "Summer2019!");
    this.entries.get(netflix.id)!.passwordSetAt = new Date(Date.now() - 2 * 365 * 86_400_000).toISOString();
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

  /** Like a vault updated from format 5 (or created before recovery codes): {M}, the code is due. */
  makeRecoveryCodeMissing(since = "2026-12-01T09:00:00Z"): void {
    this.recovery = null;
    this.recoveryRequiredSince = since;
  }

  /** The mandatory recovery code applies: unlocked, writable and without a code (concept 5.4). */
  recoveryCodeDue(): boolean {
    return this.state === "UNLOCKED" && this.readOnly === null && this.format === CURRENT_FORMAT && this.recovery === null;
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
      throw new HttpError(400, `${which} the recovery code. Check what you wrote down.`, "RECOVERY_CODE_CONFIRMATION");
    }
    return pending;
  }

  /** POST /api/slots/recovery/new: before the vault exists, the mandatory code (no re-entry), or a new one (re-entry). */
  offerRecoveryCode(reEntry: { keyFile: string; master: string } | null): RecoveryOfferState {
    if (this.state === "TOO_NEW") throw this.tooNewError();
    if (this.state === "UNINITIALIZED") return this.offer("CREATE", 1);
    this.requireUnlockedOrDue();
    this.requireWritable();
    const due = this.recoveryCodeDue();
    if (reEntry !== null) this.checkCredentials(reEntry.master, reEntry.keyFile);
    else if (!due) throw new HttpError(400, "A new recovery code replaces the current one: confirm it with your master passphrase.", "RE_ENTRY_REQUIRED");
    else if (Date.now() - this.unlockedAt > 5 * 60_000) {
      throw new HttpError(400, "The vault was unlocked a while ago: confirm with your master passphrase to create its recovery code.", "RE_ENTRY_REQUIRED");
    }
    return this.offer(due ? "MANDATORY" : "REGENERATE", (this.recovery?.sequence ?? 0) + 1);
  }

  /** POST /api/slots/recovery */
  commitRecoveryCode(first: string, second: string): void {
    this.requireUnlockedOrDue();
    this.requireWritable();
    const pending = this.confirmed(first, second, "MANDATORY", "REGENERATE");
    if (this.failNextRecoveryCommit) {
      this.failNextRecoveryCommit = false;
      this.pending = null;
      if (pending.purpose === "MANDATORY") {
        this.readOnly = { reason: "RECOVERY_CODE_NOT_SAVED", message: READ_ONLY_MESSAGES.RECOVERY_CODE_NOT_SAVED, mayUpdate: false };
        throw new HttpError(500, "The recovery code could not be saved (No space left on device). The code shown was not stored and opens nothing: do not keep it. The vault is open read-only for now; unlock it again to create its recovery code.", "RECOVERY_CODE_NOT_SAVED");
      }
      throw new HttpError(500, "The new recovery code could not be saved (No space left on device). The code shown was not stored and opens nothing; your previous recovery code stays valid.", "RECOVERY_CODE_NOT_SAVED");
    }
    this.recovery = { code: pending.code, sequence: pending.sequence, created: new Date().toISOString() };
    this.recoveryRequiredSince = null;
    this.pending = null;
  }

  /** When the vault was last unlocked (the mandatory code needs a re-entry 5 minutes later); tests set it. */
  unlockedAt = Date.now();

  /** Tests: the next commit of a recovery code fails like a full disk. */
  failNextRecoveryCommit = false;

  /** POST /api/recover/start: the locked vault, the code as typed; enters RECOVERING with a new code. */
  recoverStart(typed: string): RecoveryOfferState {
    if (this.state === "TOO_NEW") throw this.tooNewError();
    if (this.state === "UNINITIALIZED") throw new HttpError(409, "The vault does not exist yet");
    if (this.state !== "LOCKED") throw new HttpError(409, "Lock the vault before you recover it");
    if (this.readOnly !== null) throw new HttpError(409, this.readOnly.message, "VAULT_READ_ONLY");
    if (this.recovery === null) {
      throw new HttpError(409, "This vault has no recovery code yet, so it cannot be recovered with one. Open it with the master passphrase; Hatchlock then asks you to create the recovery code.", "NO_RECOVERY_CODE");
    }
    const digits = recoveryDigits(typed);
    if (digits !== this.recovery.code.slice(6).replaceAll("-", "")) {
      throw new HttpError(401, "This recovery code does not open this vault. If you have several sheets, use the newest one.", "WRONG_RECOVERY_CODE");
    }
    this.state = "RECOVERING";
    return this.offer("RECOVER", this.recovery.sequence + 1);
  }

  /** POST /api/recover/finish: new master (and key file), the new code; one step, then unlocked. */
  recoverFinish(newKeyFile: string | null, master: string, first: string, second: string): void {
    if (this.state !== "RECOVERING") throw new HttpError(409, "The vault is not being recovered");
    this.checkMinLength(master);
    const pending = this.confirmed(first, second, "RECOVER");
    this.master = master.normalize("NFC");
    this.keyFile = newKeyFile;
    this.recovery = { code: pending.code, sequence: pending.sequence, created: new Date().toISOString() };
    this.recoveryRequiredSince = null;
    this.pending = null;
    this.state = "UNLOCKED";
  }

  private requireUnlockedOrDue(): void {
    if (this.state === "TOO_NEW") throw this.tooNewError();
    if (this.state === "UNINITIALIZED") throw new HttpError(409, "vault does not exist yet");
    if (this.state === "RECOVERING") throw new HttpError(423, "The vault is being recovered", "RECOVERING");
    if (this.state !== "UNLOCKED") throw new HttpError(423, "vault is locked");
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
  setFormatUpdate(update: { fromFormat: number; backup: string; movedNotes?: string[] } | null): void {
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
      state: this.recoveryCodeDue() ? "RECOVERY_CODE_REQUIRED" : this.state,
      kdf: { memoryMiB: 1024, iterations: 2, parallelism: 4 },
      idleLockSeconds: this.idleLockSeconds,
      minMasterLength: this.minMasterLength,
      keyFile: { required: this.keyFile !== null, preloaded: this.preloadedKeyFile !== null },
      format: this.state === "UNINITIALIZED" || this.state === "TOO_NEW" ? 0 : this.format,
      readOnly: this.state === "UNINITIALIZED" || this.state === "TOO_NEW" ? null : this.readOnly,
      slots: {
        master: this.master !== null && this.state !== "TOO_NEW",
        keyFile: this.keyFile !== null,
        passkeys: 0,
        recovery: this.recovery !== null && this.state !== "UNINITIALIZED" && this.state !== "TOO_NEW",
        devices: 0,
        unknown: 0,
      },
      formatUpdate: this.state === "UNLOCKED" ? this.formatUpdate : null,
      recoveryCode:
        this.state !== "UNLOCKED"
          ? null
          : this.recoveryCodeDue()
            ? { exists: false, sequence: null, created: null, requiredSince: this.recoveryRequiredSince ?? "1970-01-01T00:00:00Z" }
            : this.recovery === null
              ? null
              : { exists: true, sequence: this.recovery.sequence, created: this.recovery.created, requiredSince: null },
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
    this.unlockedAt = Date.now();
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
    this.repromptUntil = Date.now() + 120_000; // every successful re-entry opens the re-prompt entries (docs/API.md)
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
    if (this.state === "UNLOCKED" || this.state === "RECOVERING") this.state = "LOCKED"; // RECOVERING: abandoned
    this.repromptUntil = 0;
    this.formatUpdate = null;
    this.pending = null;
    if (this.readOnly?.reason === "RECOVERY_CODE_NOT_SAVED") this.readOnly = null;
  }

  requireUnlocked(): void {
    this.requireUnlockedOrDue();
    if (this.recoveryCodeDue()) {
      throw new HttpError(423, "Create the recovery code of this vault first; it opens once you have.", "RECOVERY_CODE_REQUIRED");
    }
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
      movedNotes: e.movedNotes !== undefined,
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
    if (e.readOnly === true) throw new HttpError(409, `The entry "${e.site}" was written by a newer Hatchlock; it can be read but not changed here.`);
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
  passwordHealth(breachFile?: string): { checked: number; issues: unknown[]; skipped: string[]; breachChecked: boolean } {
    this.requireUnlocked();
    if (breachFile !== undefined && !breachFile.endsWith(".txt")) {
      throw new HttpError(400, `${breachFile.split(/[\\/]/).pop()} is not a Pwned Passwords file (SHA-1, ordered by hash)`);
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
    return { checked: rated.length, issues, skipped: [], breachChecked: breachFile !== undefined };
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
    this.checkCredentials(master, keyFile);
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

  /** The notes the update to format 7 moved into a hidden field; 404 if the entry has none. */
  movedNotes(id: string): string {
    this.requireUnlocked();
    const e = this.get(id);
    const notes = e.movedNotes;
    if (notes === undefined) throw new HttpError(404, "the entry has no moved notes");
    this.requireReprompt(e, "its notes are shown");
    return notes;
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
  exportJson(): string {
    this.requireUnlocked();
    const skipped: string[] = [];
    const types: Record<string, number> = { login: 1, note: 2, card: 3, identity: 4 };
    const items = [...this.entries.values()].filter((e) => e.trashed === null).map((e) => {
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
