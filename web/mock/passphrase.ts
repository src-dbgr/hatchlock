import { randomInt } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { HttpError } from "./vault.ts";

// POST /api/passphrase like the server (PassphraseGenerator): words from the same EFF Large
// Wordlist, picked uniformly with node:crypto, joined with "-".
// A path, not a URL object: under jsdom (component tests) the global URL is jsdom's, which fs rejects.
const WORDLIST = resolve(dirname(fileURLToPath(import.meta.url)), "../../src/main/resources/app/hatchlock/crypto/eff_large_wordlist.txt");

export const MIN_WORDS = 5;
export const DEFAULT_WORDS = 6;
export const MAX_WORDS = 10;

let words: string[] | null = null;

function wordlist(): string[] {
  words ??= readFileSync(WORDLIST, "utf8").split("\n").filter((w) => w !== "");
  if (words.length !== 7776) throw new Error("eff_large_wordlist.txt must have 7776 words");
  return words;
}

/** `words` from the query (null: default); 400 unless 5 to 10, like the server. */
export function suggestPassphrase(query: string | null): { passphrase: string; words: number; bits: number } {
  const count = query === null ? DEFAULT_WORDS : /^\d{1,2}$/.test(query) ? Number(query) : -1;
  if (count < MIN_WORDS || count > MAX_WORDS) throw new HttpError(400, `The number of words must be ${MIN_WORDS} to ${MAX_WORDS}.`);
  const list = wordlist();
  const chosen = Array.from({ length: count }, () => list[randomInt(list.length)]!);
  return { passphrase: chosen.join("-"), words: count, bits: Math.round(count * Math.log2(list.length) * 10) / 10 };
}
