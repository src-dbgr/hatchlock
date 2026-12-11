/**
 * Strength estimate of a new master passphrase with zxcvbn-ts, entirely in the browser: the
 * passphrase never leaves the page for it (the server only checks the minimum length, see
 * DESIGN.md §6.2). zxcvbn and its dictionaries (about 1.7 MB, 0.85 MB gzip) are loaded on
 * first use with a dynamic import, so they are not part of the main bundle.
 *
 * If they cannot be loaded, nothing is estimated (null): the app says so and accepts the
 * passphrase if it meets the minimum length, the only rule the server enforces anyway.
 *
 * Only zxcvbn's guess estimate is used. Its own 0–4 score is not: its bands are made for
 * logins on websites (score 4 from 10^10 guesses), not for an offline attack on a stolen vault
 * file. The verdict comes from {@link STRENGTH_BANDS} instead. Only the verdict is shown, no
 * time to crack: that would depend on assumptions about the attacker's hardware.
 *
 * zxcvbn's own warning and suggestion texts come from its English language pack and stay English
 * in every UI language.
 */

import { t } from "../i18n";

/** Derived numbers and texts only, never the passphrase itself. */
export interface StrengthEstimate {
  /** log10 of zxcvbn's estimated number of guesses. */
  guessesLog10: number;
  warning: string | null;
  suggestions: string[];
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

/** Loads zxcvbn once; resolves to null if it cannot be loaded (then nothing is estimated). */
export function loadEstimator(): Promise<Estimator | null> {
  loading ??= (async () => {
    try {
      const [{ ZxcvbnFactory }, common, en] = await Promise.all([
        import("@zxcvbn-ts/core"),
        import("@zxcvbn-ts/language-common"),
        import("@zxcvbn-ts/language-en"),
      ]);
      const zxcvbn = new ZxcvbnFactory({
        translations: en.translations,
        graphs: common.adjacencyGraphs,
        dictionary: { ...common.dictionary, ...en.dictionary },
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
      loading = null; // try again next time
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
