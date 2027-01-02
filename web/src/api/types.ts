import type { MessageData, ServerNotice } from "./serverMessages";

/**
 * RECOVERING: the recovery code opened the restricted recover flow ("Forgot your master
 * passphrase?"); every endpoint but POST /api/recover/finish answers 423 RECOVERING.
 */
export type VaultState = "UNINITIALIZED" | "LOCKED" | "UNLOCKED" | "TOO_NEW" | "RECOVERING";

/** A vault written by a newer Hatchlock (state TOO_NEW): nothing in it can be read or changed here. */
export interface TooNewInfo {
  /** Its vault format (schema version). */
  format: number;
  /** The first version that reads it, e.g. "2.0"; null if this version does not know. */
  requiredVersion: string | null;
  /** What to tell the user (also printed by hatch). */
  message: string;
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
export type ReadOnlyReason = "BACKUP_COPY" | "NOT_WRITABLE" | "NEWER_SLOT";

/**
 * A read-only vault: it can be read, its passwords shown, copied and exported, but every writing
 * request answers 409 VAULT_READ_ONLY. Can be set in LOCKED and UNLOCKED.
 */
export interface ReadOnlyInfo {
  reason: ReadOnlyReason;
  /** What to tell the user, with the exact cause, in English (the app shows its own text, api/serverMessages.ts). */
  message: string;
  /** The values the message names (VAULT_READ_ONLY in docs/API.md). */
  data?: MessageData;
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
  /** The vault's format; 0 before it exists or when TOO_NEW. */
  format: number;
  /** Null, or why nothing can be written to the vault. */
  readOnly: ReadOnlyInfo | null;
  slots: SlotSummary;
  /** While unlocked: the vault's recovery code, never the code itself; null otherwise. */
  recoveryCode: RecoveryCodeInfo | null;
  /** While unlocked after a re-key: the open rotation list (since when, how many entries open); else null. */
  rotation?: RotationState | null;
  /** The browser bridge (docs/API.md "Browsers"); absent in states of servers without it. */
  bridge?: BridgeInfo;
  /** The path of the Pwned Passwords file of the last check, remembered on this computer; null if none. */
  breachFile?: string | null;
  /** The folder sync; null while locked or if this computer does not sync the vault. */
  sync?: SyncInfo | null;
  /** Another number than before: the sync changed the vault in the background, so lists are loaded again. */
  merges?: number;
  /** Another number than before: GET /api/sync/slots and /api/sync/new-devices may answer something else. */
  slotNews?: number;
  /** While locked: a new master passphrase of another computer may open the vault too (a hint, not sealed). */
  waitingMaster?: { keyFile: boolean } | null;
  /** After an unlock with it: it is this vault's now, or every re-entry still asks for the former one. */
  masterAtUnlock?: "TAKEN_OVER" | "WAITS" | null;
}

/** GET /api/sync: how this computer syncs the open vault; `folder` is null if it does not. */
/** A computer that syncs the vault; the label comes from it. */
export interface SyncDevice {
  id: string;
  label: string | null;
  added: string;
  self: boolean;
  /** When it made the latest state that this vault holds of it, by its clock; null if that is not on record. */
  heard: string | null;
  /** How its file in the folder was at the last sync (docs/API.md); null if none looked yet. */
  file: string | null;
}

/** What one sync took in; `from`: the computers whose files were merged, not who changed it. */
export interface SyncBrought {
  at: string;
  from: { id: string; label: string | null }[];
  added: number;
  updated: number;
  removed: number;
  copies: number;
  settings: string[];
}

/** A file that pauses the sync until the user decides. Anyone who can write the folder can make one. */
export interface PausingFile {
  id: string;
  file: string;
  device: string | null;
}

export interface SyncDetails {
  folder: string | null;
  exchange: string | null;
  label: string | null;
  devices: SyncDevice[];
  /** The vault file itself seems to be copied to other computers: a reason to warn. */
  vaultCopiedBy: string | null;
  /** Files of no known computer seem to be made with another key. */
  otherKey: boolean;
  /** Files with an unknown key that pause the sync; `device`: the computer whose name the file has. */
  pausing: PausingFile[];
  /** Since the unlock, the latest first. */
  brought: SyncBrought[];
}

/** POST and GET /api/sync/join; the last three only for JOINED. */
export interface JoinResult {
  result: "NONE" | "RUNNING" | "JOINED";
  device: string | null;
  publishedAt: string | null;
  removed: boolean | null;
}

/** A state in the folder that the passphrase opens (409 SYNC_JOIN_CHOICE); all of it is what its file says. */
export interface JoinChoice {
  epoch: string;
  file: string;
  device: string | null;
  publishedAt: string | null;
  needsKeyFile: boolean;
  recoveryCode: RecoveryCodeInfo | null;
  slots: SlotInfo[];
  removed: boolean;
  /** By epoch, what each other state is to this one, e.g. FORMER: this one replaced it. */
  others: Record<string, string>;
}

/** What SYNC_JOIN_CHOICE says. */
export interface JoinChoices {
  choices: JoinChoice[];
  unopened: { epoch: string; files: string[]; former: boolean }[];
  unread: string[];
  tooMany: boolean;
}

export interface JoinRequest {
  name: string;
  /** The vault's folder inside the sync folder. */
  folder: string;
  /** One file in it, or "". */
  file: string;
  /** What the user chose, or "". */
  epoch: string;
  label: string;
}

/** What another computer's re-key is (docs/API.md, POST /api/sync/rekey/preview); names and times are what its file says. */
export interface FoundRekey {
  /** Names it for take and keep. */
  id: string;
  file: string;
  /** The computer that made the file, which need not be the one that re-keyed. */
  device: string | null;
  publishedAt: string | null;
  rekeyedAt: string | null;
  /** This computer re-keyed the vault too: one of the two has to be given up. */
  concurrent: boolean;
  givenUp: boolean;
  /** The passphrase may be a former one all the same: only the user can tell. */
  formerUnknown: boolean;
  fromRemoved: boolean;
  thisComputerRemoved: boolean;
  needsKeyFile: boolean;
  recoveryCode: RecoveryCodeInfo | null;
  slots: SlotInfo[];
  added: number;
  copies: number;
  deletedHere: number;
  unopened: JoinChoices["unopened"];
  unread: string[];
  tooMany: boolean;
  earlier: string[];
}

/** What a take-over did: ids of entries. */
export interface TakenRekey {
  added: string[];
  copies: string[];
  deletedHere: string[];
  notAdded: string[];
  /** Unlock methods that open the vault no more. */
  droppedSlots: SlotInfo[];
  /** False: no rotation list holds the added entries. */
  rotationList: boolean;
  earlier: string[];
}

/** /api/sync/rekey…; `taken` is null for TAKEN if the vault was locked right after. */
export interface RekeyAnswer {
  result: "RUNNING" | "FOUND" | "TAKEN" | "KEPT";
  job: string;
  found: FoundRekey | null;
  taken: TakenRekey | null;
}

/** An unlock method that another computer added or removed (GET /api/sync/slots); all of it is what its file says. */
export interface HeldSlot {
  /** Names this change and what it would replace here. */
  token: string;
  slot: SlotInfo;
  added: boolean;
  from: { device: string; label: string | null; at: string | null }[];
  needsKeyFile: boolean;
  dropsKeyFile: boolean;
  /** The master passphrase or recovery code was changed here too: the own one may stay. */
  conflict: boolean;
  possible: boolean;
}

/** Another computer that syncs the vault and that the user has not seen yet (GET /api/sync/new-devices). */
export interface NewDevice {
  id: string;
  /** As that computer wrote it; null once it is removed. */
  label: string | null;
  added: string | null;
  /** When it was removed from the sync, after its changes had arrived; null if it still syncs. */
  removed: string | null;
}

export interface SyncInfo {
  state: "SYNCING" | "SYNCED" | "PAUSED";
  /** Why it is paused (docs/API.md); null otherwise. */
  problem: string | null;
  /** ISO-8601: when everything was last taken in and published in this unlock; null if not yet. */
  complete: string | null;
  /** An edit has not reached the folder yet, or may not have. */
  waiting: boolean;
}

/** A browser that asks to pair, with the code to type into the extension (shown only here). */
export interface PendingPairing {
  browser: string;
  /** Cleaned by the server; always shown as text. */
  label: string;
  /** The extension as the browser named it: chromium:<id> or gecko:<id>. */
  caller: string;
  code: string;
  /** ISO-8601. */
  expires: string;
}

/** A secret the browser received, shown until the user marks it as seen. */
export interface BrowserNotice {
  id: string;
  time: string;
  browser: string;
  label: string;
  entry: string;
  host: string;
  /** "password", "totp", "copiedCode", "copiedPassword", "copiedUsername"; for logins the browser saved: "saved", "updated", "unchanged", "generated", "regenerated". */
  what: string;
}

/**
 * A request of a browser that waits for the user: a secret beyond a budget ("secret", Allow once), 200 more
 * lookups ("lookups"), an entry with re-prompt ("reprompt", needs the master passphrase), a login to save or
 * generate beyond the write budget ("write", Allow once; `what` is "save" or "generate"), or the first save of a
 * pairing that may not save logins yet ("writeScope", Allow turns on "may save logins").
 */
export interface BrowserConfirmation {
  id: string;
  kind: "secret" | "lookups" | "reprompt" | "write" | "writeScope" | "identityScope";
  browser: string;
  label: string;
  entry: string | null;
  host: string | null;
  what: string | null;
  /** A daily cap of the pairing is reached (60 secrets, or 30 saved logins), not only the budget of this unlock. */
  daily: boolean;
  /** "write": "create" (a new login) or "update" (replaces the password of `entry`); null for other kinds. */
  action?: "create" | "update" | null;
  /** "write": why it needs a click: "unlock", "daily", "entryDaily" (the login's replacement of the day was used), "historyFull" (the oldest previous password would be dropped). */
  reason?: "unlock" | "daily" | "entryDaily" | "historyFull" | "card" | null;
}

/**
 * "Search in Hatchlock" (docs/API.md "Choosing a login in the app"): a browser's page has no login, and the user
 * asked there to choose one here. Only the choice reaches the browser, never the search or the list.
 */
export interface BrowserPick {
  id: string;
  browser: string;
  label: string;
  /** The page as scheme, host and port (the port only if it is not the scheme's default): https://example.com. */
  origin: string;
  /** ASCII (A-labels), as the browser reported it. */
  host: string;
  /** https: the website is added to the chosen login by default; http: not. */
  secure: boolean;
  /** A saved site the page may be a sister of (a weak lookalike), or null. */
  lookalike: string | null;
  /** ISO-8601: the picker closes without a choice then. */
  expires: string;
}

/** What GET /api/state tells about the bridge; pairing, notices, confirmations and browserAccess only while unlocked. */
export interface BridgeInfo {
  available: boolean;
  /** Why the bridge does not run; null if it does. */
  unavailable: string | null;
  /** Open browser sessions in this unlock: the tab asks for the state every 5 seconds while there are any. */
  sessions: number;
  pairing: PendingPairing | null;
  notices: BrowserNotice[];
  confirmations: BrowserConfirmation[];
  /** The open vault's setting; null while locked. */
  browserAccess: boolean | null;
  /** The open picker, or null (absent in servers without it). */
  pick?: BrowserPick | null;
  /** A browser asked to see the password check of one login (absent in servers without it). */
  healthFocus?: BrowserHealthFocus | null;
}

/**
 * "Open in Hatchlock" beside a login's findings in the browser extension's popup: the password check opens at
 * that entry. Only the entry's id; the browser learns nothing of what the check shows.
 */
export interface BrowserHealthFocus {
  id: string;
  /** The entry's id. */
  entry: string;
  /** ISO-8601: dropped then if no tab showed it. */
  expires: string;
}

/** A paired browser profile (one per profile, for all vaults on this computer). */
export interface BrowserPairing {
  id: string;
  label: string;
  browser: string;
  caller: string;
  /** Dates (YYYY-MM-DD), last use to the day. */
  created: string;
  lastUsed: string;
  /** "May save logins": the browser may save logins and generate passwords into unlocked vaults (off by default). */
  write: boolean;
  /** "May fill identities": the browser may fill identities into web forms (off by default). */
  identities: boolean;
}

/** One release in Browser activity (memory only, the last 100). */
export interface BrowserActivity {
  time: string;
  browser: string;
  label: string;
  entry: string;
  host: string;
  what: string;
}

/** GET /api/browsers. */
export interface BrowsersInfo {
  available: boolean;
  /** Why the connection does not run, in English; the app shows `unavailableDetail` (the same with its code). */
  unavailable: string | null;
  unavailableDetail?: ServerNotice | null;
  pairings: BrowserPairing[];
  browserAccess: boolean;
  activity: BrowserActivity[];
}

/** The registration of the browser connection (native messaging host) for one browser of the user. */
export interface BrowserHostStatus {
  browser: string;
  /** The browser has run as this user (its profile folder exists). */
  found: boolean;
  /** DEVELOPMENT: registered with the development ids of the extension (hatch browser setup --dev). */
  state: "NOT_FOUND" | "NOT_SET_UP" | "SET_UP" | "DEVELOPMENT" | "OTHER";
  manifest: string;
  /** The relay a registration names; null if none or unreadable. */
  relay: string | null;
}

/** "Set up browsers" (docs/API.md "Browsers"): GET /api/browsers/hosts and the answers of setup and remove. */
export interface BrowserHostsReport {
  /** The installation the app runs from; null if it was not started from a package. */
  installation: string | null;
  /** Why setup is not possible, in English; null if it is. The app shows `refusalDetail` (the same with its code). */
  refusal: string | null;
  refusalDetail?: ServerNotice | null;
  placeholderIds: boolean;
  browsers: BrowserHostStatus[];
  /** What the last setup or remove did, one line per browser, in English; `changeDetails` the same with codes. */
  changes: string[];
  changeDetails?: ServerNotice[];
  /** What the check at the app's start removed, and why, in English; null if nothing. */
  notice: string | null;
  /** The same with codes, one notice per browser it removed. */
  noticeDetails?: ServerNotice[];
}

export interface RecoveryCodeInfo {
  exists: boolean;
  /** Its number (1 for the first code, one more for every new one); null if it has none. */
  sequence: number | null;
  /** When it was created (ISO-8601); null if unknown or none. */
  created: string | null;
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
  /** The re-key offer only: the leak check of the new master passphrase. */
  leakCheck?: LeakCheck;
}

/**
 * The leak check of a new master or export passphrase against the remembered Pwned Passwords file (docs/API.md,
 * "Leak check of a new passphrase"): none without a file, checked, or skipped because the file cannot be used
 * (`problem` as in BREACH_FILE_INVALID). A passphrase found in the file is refused with PASSPHRASE_BREACHED.
 */
export type LeakCheck = { kind: "none" } | { kind: "checked" } | { kind: "skipped"; problem: string; file: string };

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
/** GET /api/state "rotation": the open rotation list of the last re-key. */
export interface RotationState {
  /** ISO-8601: when the re-key was made. */
  since: string;
  open: number;
}

/**
 * One key slot of the vault (GET /api/slots), never a secret. Device fields are null (flags false) for other kinds; a
 * value the native app wrote that this version does not know is null with its flag set. Label and model are text
 * another app wrote: shown through `printable`.
 */
export interface SlotInfo {
  id: string;
  shortId: string;
  kind: "master" | "passkey" | "recovery" | "device" | "unknown";
  kindCode: number;
  newer: boolean;
  label: string;
  created: string | null;
  platform: "macOS" | "iOS" | null;
  protection: "biometry" | "passcode" | null;
  /** The protection is missing, not a string or not one this version knows: shown as unknown, never as biometric. */
  protectionUnknown: boolean;
  model: string | null;
  /** `model` is present but not a string. */
  modelUnknown: boolean;
  construction: string | null;
  constructionUnknown: boolean;
  removable: boolean;
}

/** A re-key that takes longer than a request may: ask for it by its id. */
export interface RekeyRunning {
  result: "RUNNING";
  job: string;
}

/** What a re-key did (POST /api/vault/rekey). */
export interface RekeyOutcome {
  result?: never;
  since: string;
  open: number;
  removedPasskeys: number;
  removedDevices: number;
  recoverySequence: number;
}

/** One open entry of the rotation list (GET /api/rotation); never a secret. */
export interface RotationItem {
  id: string;
  kind: string;
  title: string;
  username: string;
  url: string;
  /** a login with a password: rotate it in the vault, then at the site */
  password: boolean;
  generated: boolean;
  /** its password was set after the re-key: still to change at the site */
  rotated: boolean;
  trashed: boolean;
  readOnly: boolean;
}

export interface RotationList {
  since: string;
  items: RotationItem[];
}

/** What the forget step did (POST /api/rotation/forget). */
export interface ForgetOutcome {
  previousRemoved: number;
  stillOld: number;
  keysKept: number;
}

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
  /**
   * The id of the secret with the hidden or TOTP value, null for a field without one: another id means that the value
   * was changed. Only in EntryDetails that the server answered; the list leaves it out.
   */
  secretId?: string | null;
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
  /** Found by the user's last check against a Pwned Passwords file in this unlock, password unchanged since (a report without the file). */
  breachedEarlier?: boolean;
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
  /** After a check with a file: the path remembered now (null: none). */
  breachFile?: string | null;
  /** What became of the file just used: known at the next start too, only until the app stops, or not at all. */
  breachFileRemembered?: "saved" | "untilStop" | "no" | null;
  /** Logins that are possibly for the same account, ordered by site. */
  duplicates: DuplicateGroup[];
}

/** An entry of a group of possible duplicates: what tells it apart from the others, never a password. */
export interface DuplicateEntry {
  id: string;
  title: string;
  username: string;
  url: string;
  kind: "GENERATED" | "STORED";
  /** ISO-8601 time of the last change. */
  updated: string;
}

/** Two or more logins with the same site (by name or URL host) and username; the most recently changed first. */
export interface DuplicateGroup {
  entries: DuplicateEntry[];
  /** Every entry has a password and it is the same. */
  samePassword: boolean;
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
  /** A conflict copy: a version that a merge kept next to the entry it was split from (absent or null otherwise). */
  conflict?: ConflictMark | null;
}

/**
 * What makes an entry a conflict copy (concept folder-sync 5.4): the id of the entry it was split from, and why:
 * `edit` changed in two places, `purge` changed while deleted elsewhere, `rekey` changed before a re-key.
 */
export interface ConflictMark {
  of: string;
  why: string;
  /** Where that entry is now: in the vault, in the trash, or deleted for good. */
  main: "entry" | "trash" | "gone";
  /** Whether that entry has attachments: those both versions had are with it only. */
  mainAttachments: boolean;
}

/** POST /api/vault/merge: what the merge of a conflict copy did. */
export interface MergeResult {
  /** false: the vault held everything in the copy already; nothing was written. */
  changed: boolean;
  added: number;
  updated: number;
  removed: number;
  /** Ids of the conflict copies made. */
  copies: string[];
  /** Unlock methods of the copy that differ; never taken over. */
  heldSlots: number;
  /** Settings the copy's value replaced: "cardNumberHint", "browserAccess". */
  settings: string[];
  /** The hash of the file that was merged: only this file may go to the trash folder. */
  sha256: string;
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

/**
 * One kind of data of an import file that the import does not take over, with the number of rows (CSV) or
 * items (JSON) holding it, e.g. { what: "Custom fields (column fields)", count: 5, unit: "row" }. Never a value.
 */
export interface NotImported {
  /** In English; the app shows the text of `reason` (a LOST_… code) with `data`. */
  what: string;
  count: number;
  unit: "row" | "item";
  reason?: string;
  data?: MessageData;
}

/** POST /api/import/csv?mode=preview – never contains passwords. */
export interface CsvPreview {
  format: string;
  count: number;
  duplicates: number;
  skipped: number;
  /** In English; the app shows `warningDetails` (the same warnings with their codes). */
  warnings: string[];
  warningDetails?: ServerNotice[];
  /** What the file holds that is not taken over, per kind of data; empty if nothing. */
  notImported: NotImported[];
  items: CsvPreviewItem[];
}

/** POST /api/import/csv?mode=import and POST /api/import/age?mode=import */
export interface CsvImportResult {
  imported: number;
  duplicatesSkipped: number;
  skipped: number;
  warnings: string[];
  warningDetails?: ServerNotice[];
  /** Of the imported entries, those restored as generated entries from the token in a Hatchlock export. */
  generated: number;
}

/** An export as the server sent it: the file bytes (zeroed by the caller after the download) and the entry count. */
export interface ExportFile {
  bytes: Uint8Array<ArrayBuffer>;
  /** The leak check of the export passphrase (none for a plain export). */
  leakCheck: LeakCheck;
  entries: number;
  /** Values left out because they could not be opened (damaged), as "<title>: <label>"; empty if none. */
  skipped: string[];
  /**
   * The complete export: what Bitwarden would refuse, or a file larger than Hatchlock imports, in the current
   * language (X-Export-Notices, else X-Export-Warnings).
   */
  warnings: string[];
}
