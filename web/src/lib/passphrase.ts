import { countCodePoints, countWords } from "./text";

export const RECOMMENDED_WORDS = 6;

/** Derived numbers for the strength hints; never the passphrase itself. */
export interface PassphraseStats {
  length: number;
  words: number;
  matches: boolean;
  confirmTouched: boolean;
}

export const EMPTY_STATS: PassphraseStats = { length: 0, words: 0, matches: false, confirmTouched: false };

export function passphraseStats(first: string, second: string): PassphraseStats {
  return {
    length: countCodePoints(first),
    words: countWords(first),
    matches: first === second && first !== "",
    confirmTouched: second !== "",
  };
}

export interface PassphraseProblem {
  /** "mismatch": the repeat field should be cleared and focused. "weak": rated too weak by the strength estimate (lib/strength.ts). */
  kind: "tooShort" | "mismatch" | "weak";
  message: string;
}

/** Validation of a new master (or export) passphrase before sending; null if fine. */
export function newPassphraseProblem(first: string, second: string, min: number, what = "master passphrase"): PassphraseProblem | null {
  if (countCodePoints(first) < min) return { kind: "tooShort", message: `The ${what} needs at least ${min} characters.` };
  if (first !== second) return { kind: "mismatch", message: "The two passphrases do not match." };
  return null;
}
