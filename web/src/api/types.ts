export type VaultState = "UNINITIALIZED" | "LOCKED" | "UNLOCKED" | "TOO_NEW";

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
}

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
}
