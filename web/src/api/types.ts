export type VaultState = "UNINITIALIZED" | "LOCKED" | "UNLOCKED";

export interface KdfParams {
  memoryMiB: number;
  iterations: number;
  parallelism: number;
}

export interface StateInfo {
  state: VaultState;
  kdf: KdfParams;
  idleLockSeconds: number;
  minMasterLength: number;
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
