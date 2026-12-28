/**
 * Strength estimate of a new master passphrase with zxcvbn-ts, entirely in the browser: the
 * passphrase never leaves the page for it (DESIGN.md §6.2; the server checks the minimum length and,
 * with a Pwned Passwords file, whether it leaked). zxcvbn and its dictionaries (common passwords,
 * English and German words and names; about 2.6 MB, 1.3 MB gzip) are part of the one script of the
 * app (vite.config.ts): nothing is fetched later. The dynamic import only delays running them until
 * a screen needs them, so the first render does not wait for it.
 *
 * If they cannot be set up, nothing is estimated (null): the app says so and accepts the
 * passphrase if it meets the rules of the server (minimum length and, with a file, the leak check).
 *
 * Only zxcvbn's guess estimate is used. Its own 0–4 score is not: its bands are made for
 * logins on websites (score 4 from 10^10 guesses), not for an offline attack on a stolen vault
 * file. The verdict comes from {@link STRENGTH_BANDS} instead. Only the verdict is shown, no
 * time to crack: that would depend on assumptions about the attacker's hardware.
 *
 * zxcvbn's warning and suggestions are its keys (e.g. "commonNames"): zxcvbn gets the keys themselves as its
 * "translations", and {@link hintText} shows each in the UI language from our catalog (`auth.zxcvbn.*`). Of
 * zxcvbn's German pack (@zxcvbn-ts/language-de) only the dictionary is used, whatever the UI language (a
 * German word is as easy to guess under an English UI); its translations are not: the catalog keeps the
 * German hints in the German catalog and switches with the language.
 */

import { en } from "../i18n/en";
import { t, type MessageKey } from "../i18n";

/** Derived numbers and keys only, never the passphrase itself. */
export interface StrengthEstimate {
  /** log10 of zxcvbn's estimated number of guesses. */
  guessesLog10: number;
  /** zxcvbn's warning key (e.g. "commonNames"), shown with {@link hintText}. */
  warning: string | null;
  /** zxcvbn's suggestion keys, shown with {@link hintText}. */
  suggestions: string[];
}

/** The keys of zxcvbn's feedback (its English pack has a sentence for each). */
export const ZXCVBN_WARNINGS = [
  "straightRow",
  "keyPattern",
  "simpleRepeat",
  "extendedRepeat",
  "sequences",
  "recentYears",
  "dates",
  "topTen",
  "topHundred",
  "common",
  "similarToCommon",
  "wordByItself",
  "namesByThemselves",
  "commonNames",
  "userInputs",
  "pwned",
] as const;
export const ZXCVBN_SUGGESTIONS = [
  "l33t",
  "reverseWords",
  "allUppercase",
  "capitalization",
  "dates",
  "recentYears",
  "associatedYears",
  "sequences",
  "repeated",
  "longerKeyboardPattern",
  "anotherWord",
  "useWords",
  "noNeed",
  "pwned",
] as const;
const ZXCVBN_TIMES = [
  "ltSecond",
  "second",
  "seconds",
  "minute",
  "minutes",
  "hour",
  "hours",
  "day",
  "days",
  "month",
  "months",
  "year",
  "years",
  "centuries",
] as const;

/** zxcvbn's "translations" that make it answer with its keys. */
function keysAsTranslations() {
  const same = <K extends string>(keys: readonly K[]) => Object.fromEntries(keys.map((k): [K, string] => [k, k])) as Record<K, string>;
  return { warnings: same(ZXCVBN_WARNINGS), suggestions: same(ZXCVBN_SUGGESTIONS), timeEstimation: same(ZXCVBN_TIMES) };
}

/** A warning or suggestion of zxcvbn in the current language; a key this version does not know as it is. */
export function hintText(kind: "warning" | "suggestion", key: string): string {
  const id = `auth.zxcvbn.${kind}.${key}`;
  return Object.hasOwn(en, id) ? t(id as MessageKey & `auth.zxcvbn.${string}`) : key;
}

export type Verdict = "tooWeak" | "fair" | "strong" | "veryStrong";

/** The verdict's label in the current language (read on use, so it follows a language switch). */
export const VERDICT_LABELS: Readonly<Record<Verdict, string>> = {
  get tooWeak() {
    return t("auth.strength.tooWeak");
  },
  get fair() {
    return t("auth.strength.fair");
  },
  get strong() {
    return t("auth.strength.strong");
  },
  get veryStrong() {
    return t("auth.strength.veryStrong");
  },
};

/**
 * Lower bounds of the verdicts, as log10 of the estimated guesses. The attack they are about:
 * someone has a copy of the vault file (or of an export) and tries guesses offline, where every
 * guess costs a full key derivation (Argon2id for the vault, scrypt for an export; DESIGN.md
 * §6.2). The bands are set relative to the app's suggestion, 6 random words (77.5 bits,
 * ≈ 10^23 guesses), which stays far above every boundary:
 *
 * - below 10^8: **Too weak**, refused. The floor the web app has always had (zxcvbn scores 0–2).
 * - 10^8 to 10^12: **Fair**, accepted with a warning and a pointer to the suggestion.
 * - 10^12 to 10^16: **Strong**.
 * - from 10^16: **Very strong**, like every suggestion (5 words, 64.6 bits, ≈ 10^19, too).
 *
 * A suggestion is rated by its exact strength (2^bits guesses), not by zxcvbn.
 */
export const STRENGTH_BANDS = {
  fair: 8,
  strong: 12,
  veryStrong: 16,
} as const;

/** The web app refuses a passphrase estimated below 10^this guesses (verdict "Too weak"). */
export const MIN_ACCEPTED_GUESSES_LOG10 = STRENGTH_BANDS.fair;

/** The verdict for log10 of the number of guesses. */
export function verdictFor(guessesLog10: number): Verdict {
  if (guessesLog10 >= STRENGTH_BANDS.veryStrong) return "veryStrong";
  if (guessesLog10 >= STRENGTH_BANDS.strong) return "strong";
  if (guessesLog10 >= STRENGTH_BANDS.fair) return "fair";
  return "tooWeak";
}

/** log10 of the number of guesses for an exact strength in bits (2^bits). */
export function bitsToGuessesLog10(bits: number): number {
  return bits * Math.log10(2);
}

type Estimator = (passphrase: string) => StrengthEstimate;

let loading: Promise<Estimator | null> | null = null;

/** Sets up zxcvbn once; resolves to null if that fails (then nothing is estimated, for as long as the page is open). */
export function loadEstimator(): Promise<Estimator | null> {
  loading ??= (async () => {
    try {
      const [{ ZxcvbnFactory }, common, english, german] = await Promise.all([
        import("@zxcvbn-ts/core"),
        import("@zxcvbn-ts/language-common"),
        import("@zxcvbn-ts/language-en"),
        import("@zxcvbn-ts/language-de"),
      ]);
      const zxcvbn = new ZxcvbnFactory({
        translations: keysAsTranslations(),
        graphs: common.adjacencyGraphs,
        // the dictionary names differ by language ("commonWords-en", "commonWords-de"), so none replaces another
        dictionary: { ...common.dictionary, ...english.dictionary, ...german.dictionary },
      });
      return (passphrase: string): StrengthEstimate => {
        const result = zxcvbn.check(passphrase);
        return {
          guessesLog10: result.guessesLog10,
          warning: result.feedback.warning || null,
          suggestions: result.feedback.suggestions,
        };
      };
    } catch {
      return null;
    }
  })();
  return loading;
}

/** The estimate for a passphrase, or null if zxcvbn is not available. */
export async function estimateStrength(passphrase: string): Promise<StrengthEstimate | null> {
  const estimator = await loadEstimator();
  return estimator === null ? null : estimator(passphrase);
}

/** Why the web app refuses a passphrase with this estimate; null if it is accepted. */
export function strengthProblem(estimate: StrengthEstimate | null): string | null {
  if (estimate === null || estimate.guessesLog10 >= MIN_ACCEPTED_GUESSES_LOG10) return null;
  return t("auth.strength.problem");
}
