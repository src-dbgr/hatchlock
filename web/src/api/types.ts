export type VaultState = "UNINITIALIZED" | "LOCKED" | "UNLOCKED";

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
}

/** Non-empty subset of "luds" (lower, upper, digits, symbols). */
export type CharClass = "l" | "u" | "d" | "s";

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
