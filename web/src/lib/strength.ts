/**
 * Strength estimate of a new master passphrase with zxcvbn-ts, entirely in the browser: the
 * passphrase never leaves the page for it (the server only checks the minimum length, see
 * DESIGN.md §6). zxcvbn and its dictionaries (about 1.5 MB) are loaded on first use with a
 * dynamic import, so they are not part of the main bundle.
 */

export type StrengthScore = 0 | 1 | 2 | 3 | 4;

/** Derived numbers and texts only, never the passphrase itself. */
export interface StrengthEstimate {
  score: StrengthScore;
  /** log10 of zxcvbn's estimated number of guesses. */
  guessesLog10: number;
  warning: string | null;
  suggestions: string[];
}

export const SCORE_LABELS: Record<StrengthScore, string> = {
  0: "Very weak",
  1: "Weak",
  2: "Fair",
  3: "Strong",
  4: "Very strong",
};

/** Lowest score the web app accepts for a new master passphrase (0 and 1 are refused). */
export const MIN_ACCEPTED_SCORE: StrengthScore = 2;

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
          score: result.score as StrengthScore,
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
  if (estimate === null || estimate.score >= MIN_ACCEPTED_SCORE) return null;
  return (
    `This passphrase is ${SCORE_LABELS[estimate.score].toLowerCase()}: it is easy to guess for someone who has a copy of ` +
    "the vault file. Add more random words, or use “Suggest a passphrase”."
  );
}
