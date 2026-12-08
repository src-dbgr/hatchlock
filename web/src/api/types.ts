/**
 * RECOVERY_CODE_REQUIRED: unlocked, but the vault has no recovery code yet (updated from format 5):
 * it opens once the code is created; every other endpoint answers 423 RECOVERY_CODE_REQUIRED.
 * RECOVERING: the recovery code opened the restricted recover flow ("Forgot your master
 * passphrase?"); every endpoint but POST /api/recover/finish answers 423 RECOVERING.
 */
export type VaultState = "UNINITIALIZED" | "LOCKED" | "UNLOCKED" | "TOO_NEW" | "RECOVERY_CODE_REQUIRED" | "RECOVERING";

/** A vault written by a newer Hatchlock (state TOO_NEW): nothing in it can be read or changed here. */
export interface TooNewInfo {
  /** Its vault format (schema version). */
  format: number;
  /** The first version that reads it, e.g. "2.0"; null if this version does not know. */
  requiredVersion: string | null;
  /** What to tell the user (also printed by hatch). */
  message: string;
  /** Copies a newer version saved before it updated the vault; they open with this version. */
  backups: string[];
}

export interface KdfParams {
  memoryMiB: number;
  iterations: number;
  parallelism: number;
}

export interface KeyFileState {
  /** The vault is protected with a key file. */
  required: boolean;
  /** The app was started with --keyfile; the server supplies it when a request has none. */
  preloaded: boolean;
}

/** Why a vault is open read-only (GET /api/state "readOnly"). */
export type ReadOnlyReason =
  | "NOT_INTERACTIVE"
  | "BACKUP_COPY"
  | "NOT_WRITABLE"
  | "UPDATE_FAILED"
  | "NEWER_SLOT"
  | "RECOVERY_CODE_NOT_SAVED";

/**
 * A read-only vault: it can be read, its passwords shown, copied and exported, but every writing
 * request answers 409 VAULT_READ_ONLY. Can be set in LOCKED and UNLOCKED.
 */
export interface ReadOnlyInfo {
  reason: ReadOnlyReason;
  /** What to tell the user, with the exact cause. */
  message: string;
  /** Only for UPDATE_FAILED: the update can be retried with the backup in another folder (POST /api/vault/update). */
  mayUpdate: boolean;
}

/** Which ways in the vault has (before the unlock as read from the file). */
export interface SlotSummary {
  master: boolean;
  keyFile: boolean;
  passkeys: number;
  recovery: boolean;
  devices: number;
  unknown: number;
}

/** The unlock that updated the vault to the current format, told until the vault is locked. */
export interface FormatUpdate {
  fromFormat: number;
  /** Path of the copy of the previous version. */
  backup: string;
  /** Titles of the entries whose notes the update to format 7 moved into a hidden field "Notes". */
  movedNotes?: string[];
}

export interface StateInfo {
  state: VaultState;
  kdf: KdfParams;
  idleLockSeconds: number;
  minMasterLength: number;
  keyFile: KeyFileState;
  /** The vault that is currently open; `state` and `keyFile` refer to it. */
  vault: { name: string };
  /** Version of the running app (e.g. "1.1.0"); null for a development build without one. */
  version: string | null;
  /** Set only in the state TOO_NEW. */
  tooNew: TooNewInfo | null;
  /** The vault's format (2..6); 0 before it exists or when TOO_NEW. */
  format: number;
  /** Null, or why nothing can be written to the vault. */
  readOnly: ReadOnlyInfo | null;
  slots: SlotSummary;
  /** Set after the unlock that updated the vault to the current format, until it is locked. */
  formatUpdate: FormatUpdate | null;
  /** While unlocked (or RECOVERY_CODE_REQUIRED): the vault's recovery code, never the code itself; null otherwise. */
  recoveryCode: RecoveryCodeInfo | null;
}

export interface RecoveryCodeInfo {
  exists: boolean;
  /** Its number (1 for the first code, one more for every new one); null if it has none. */
  sequence: number | null;
  /** When it was created (ISO-8601); null if unknown or none. */
  created: string | null;
  /** Since when the mandatory code is due (ISO-8601); null if the vault has one. */
  requiredSince: string | null;
}

/**
 * A new recovery code to show (POST /api/slots/recovery/new, POST /api/recover/start), not saved
 * yet: the user writes it down and types the two groups to confirm. Drop every reference once done.
 */
export interface RecoveryOffer {
  /** The canonical text, spmr1:XXXXX-…-XXXXX. */
  code: string;
  /** The two groups (1 to 11) to type back, ascending. */
  groups: [number, number];
  sequence: number;
}

/**
 * A re-entry (docs/API.md "Re-entry"): the master passphrase, and the key file text for a vault
 * with a key file that was not given at start (null otherwise). The caller zeroes `keyFile`.
 */
export interface ReEntry {
  master: string;
  keyFile: Uint8Array | null;
}

/**
 * The key file of a new master slot (PUT /api/vault/master): none, this key file (trimmed text
 * bytes, zeroed by the caller), or the one the app was started with (--keyfile).
 */
export type KeyFileChoice = { kind: "none" } | { kind: "file"; bytes: Uint8Array } | { kind: "preloaded" };

export interface VaultList {
  current: string;
  /** Existing vaults sorted by name; includes the current one even if not created yet. */
  vaults: { name: string }[];
  directory: string;
  /**
   * Other .db files of the folder whose names are no vault names, e.g. "vault (conflicted copy
   * 2026-12-24).db": possibly copies a sync service made. Shown as a hint, never touched;
   * `vault` is the vault whose name the file starts with, if any.
   */
  conflictCopies: { file: string; vault: string | null }[];
}

/** Non-empty subset of "luds" (lower, upper, digits, symbols). */
export type CharClass = "l" | "u" | "d" | "s";

export interface Policy {
  length: number;
  classes: string;
}

/** GENERATED: generated from the vault's own key + token (not from the master). STORED: an imported or manually entered password, kept encrypted. */
export type EntryKind = "GENERATED" | "STORED";

export interface Entry {
  id: string;
  site: string;
  url: string;
  username: string;
  notes: string;
  kind: EntryKind;
  /** null for STORED */
  token: string | null;
  /** null for STORED */
  policy: Policy | null;
  /** null for STORED */
  entropyBits: number | null;
  /** Previous passwords (0..5), stored or generated. */
  historyCount: number;
  created: string;
  updated: string;
  /** The update to format 7 moved the notes into a hidden field: read them with api.movedNotes when the entry is opened. */
  movedNotes: boolean;
  /** login, note, card, identity, other (or a kind of a later version). */
  entryKind: string;
  /** Kind, websites, fields, tags and flags; null for a vault without kinds (its entries are logins). */
  details: ListDetails | null;
}

/** The kinds of entry of vault format 7; another value is a kind of a later version (read-only here). */
export type KindName = "login" | "note" | "card" | "identity" | "other";

/** text, hidden, totp (one-time code) or date; another value is a field kind of a later version. */
export type FieldKind = "text" | "hidden" | "totp" | "date";

/** A field as the server shows it: never a hidden value or a TOTP key. */
export interface EntryField {
  id: string;
  kind: string;
  label: string;
  /** "" or a role such as "card.number" (docs/vault-format-7.md 9.6). */
  role: string;
  /** Text and date fields only; null otherwise. */
  value: string | null;
  /** Hidden fields: the last four digits of a card number (setting on), else ""; null for other kinds. */
  hint: string | null;
  /** false: a field of a later version, shown but neither opened nor changed. */
  known: boolean;
}

/** An entry with its kind and fields (GET /api/entries/{id}); never a password, hidden value or TOTP key. */
/** The result of renaming a tag: the new name as written, the entries changed, the titles of those skipped. */
/** An entry with a weak or reused password (GET /api/health); never the password itself. */
export interface HealthIssue {
  id: string;
  title: string;
  username: string;
  generated: boolean;
  /** Exact for a generated password, estimated otherwise. */
  bits: number;
  weak: boolean;
  /** 0: no other entry has this password; otherwise the same number for every entry that shares it. */
  reuseGroup: number;
  reuseCount: number;
  /** How often the password appears in the Pwned Passwords file; 0 if not, or not checked. */
  breached: number;
  /** When the password was set (ISO instant); null if not known. */
  setAt: string | null;
  /** Set more than a year ago. */
  old: boolean;
}

export interface PasswordHealth {
  checked: number;
  issues: HealthIssue[];
  skipped: string[];
  /** Whether the passwords were also looked up in a Pwned Passwords file. */
  breachChecked: boolean;
}

export interface TagRename {
  tag: string;
  changed: number;
  skipped: string[];
}

export interface EntryDetails {
  id: string;
  kind: string;
  title: string;
  /** Logins only. */
  username: string;
  /** The first is the main website. */
  urls: string[];
  notes: string;
  fields: EntryField[];
  tags: string[];
  favorite: boolean;
  /** YYYY-MM-DD, YYYY-MM (the end of that month) or null. */
  expires: string | null;
  /** Asks for the master passphrase before its secrets are shown, copied or exported. */
  reprompt: boolean;
  hasPassword: boolean;
  /** Written by a newer Hatchlock: shown, not changed. */
  readOnly: boolean;
  /** When it was moved to the trash, or null. */
  trashed: string | null;
  rev: number;
  created: string;
  updated: string;
}

/** The details of an entry of the list: what the entry does not carry already (title = site, username, notes, dates). */
export type ListDetails = Omit<EntryDetails, "id" | "title" | "username" | "notes" | "created" | "updated">;

/** A field in a request: `value` for text and date only; hidden and TOTP values travel in a secret frame. */
export interface FieldSpec {
  kind: FieldKind;
  label: string;
  role: string;
  value: string | null;
}

/** PUT /api/entries/{id}/content; `reprompt` null keeps the flag. */
export interface EntryContent {
  kind: string;
  title: string;
  username: string;
  urls: string[];
  notes: string;
  tags: string[];
  favorite: boolean;
  expires: string | null;
  reprompt: boolean | null;
}

/** POST /api/entries/kinds: the content and the fields, with the value of each hidden or TOTP field. */
export interface NewKindEntry {
  kind: Exclude<KindName, "login">;
  title: string;
  urls: string[];
  notes: string;
  tags: string[];
  favorite: boolean;
  expires: string | null;
  reprompt: boolean;
  fields: NewField[];
}

/**
 * POST /api/entries/login: a login with everything at once. `policy` for a generated password, null for a
 * saved one (sent next to this, never in it); `title` is the site.
 */
export interface NewLogin {
  title: string;
  username: string;
  urls: string[];
  notes: string;
  tags: string[];
  favorite: boolean;
  expires: string | null;
  reprompt: boolean;
  policy: Policy | null;
  fields: NewField[];
}

/** A field of a new entry; `secret` is the value of a hidden or TOTP field. */
export interface NewField {
  spec: FieldSpec;
  secret: string | null;
}

/** An attachment (never its content). */
export interface Attachment {
  id: string;
  name: string;
  size: number;
  created: string;
}

/** GET /api/entries/{id}/fields/{field}/code */
export interface OneTimeCode {
  code: string;
  /** Seconds left in its period. */
  remaining: number;
}

export interface EntryFields {
  site: string;
  url: string;
  username: string;
  notes: string;
}

export interface NewEntry extends EntryFields {
  policy: Policy;
}

export interface ImportEntry extends EntryFields {
  token: string;
}

export interface PolicyStrength {
  entropyBits: number;
  groverBits: number;
  recommended: boolean;
}

/** POST /api/passphrase: a suggested master passphrase and its exact strength. */
export interface PassphraseSuggestion {
  /** Drop every reference once it is in the input fields. */
  passphrase: string;
  words: number;
  bits: number;
}

export type DuplicateMode = "skip" | "add";

export interface CsvPreviewItem {
  site: string;
  username: string;
  url: string;
  duplicate: boolean;
  /** "login", "note", "card", "identity" or "other" (a CSV file has logins only). */
  kind?: string;
}

/** POST /api/import/csv?mode=preview – never contains passwords. */
export interface CsvPreview {
  format: string;
  count: number;
  duplicates: number;
  skipped: number;
  warnings: string[];
  items: CsvPreviewItem[];
}

/** POST /api/import/csv?mode=import and POST /api/import/age?mode=import */
export interface CsvImportResult {
  imported: number;
  duplicatesSkipped: number;
  skipped: number;
  warnings: string[];
  /** Of the imported entries, those restored as generated entries from the token in a Hatchlock export. */
  generated: number;
}

/** An export as the server sent it: the file bytes (zeroed by the caller after the download) and the entry count. */
export interface ExportFile {
  bytes: Uint8Array<ArrayBuffer>;
  entries: number;
  /** Values left out because they could not be opened (damaged), as "<title>: <label>"; empty if none. */
  skipped: string[];
  /** The complete export: what Bitwarden would refuse, or a file larger than Hatchlock imports (X-Export-Warnings). */
  warnings: string[];
}
