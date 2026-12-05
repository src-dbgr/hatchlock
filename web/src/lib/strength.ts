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
 * file. The verdict comes from {@link STRENGTH_BANDS} instead.
 */

/** Derived numbers and texts only, never the passphrase itself. */
export interface StrengthEstimate {
  /** log10 of zxcvbn's estimated number of guesses. */
  guessesLog10: number;
  warning: string | null;
  suggestions: string[];
}

export type Verdict = "tooWeak" | "fair" | "strong" | "veryStrong";

export const VERDICT_LABELS: Record<Verdict, string> = {
  tooWeak: "Too weak",
  fair: "Fair",
  strong: "Strong",
  veryStrong: "Very strong",
};

/**
 * The attack the verdict and the time to crack are about: someone has a copy of the vault
 * file and tries guesses offline, as fast as their hardware allows (DESIGN.md §9.8).
 *
 * - Every guess costs one Argon2id run with 1 GiB of memory, ≈ 1.5 s on a current laptop
 *   (DESIGN.md §2.1). Rounded down to 1 s per guess on one fast computer, in the attacker's favour.
 * - A large, well-funded attacker: 10 000 such computers, so 10 000 guesses per second.
 * - On average half of all possibilities must be tried before the right one comes up.
 */
export const ATTACK = {
  secondsPerGuess: 1,
  machines: 10_000,
} as const;

/**
 * Lower bounds of the verdicts, as log10 of the estimated guesses. With {@link ATTACK}:
 *
 * - below 10^8: **Too weak**, refused. Under 2 years on one computer, under 2 hours with
 *   10 000. This is the floor the web app has always had (zxcvbn scores 0–2).
 * - 10^8 to 10^12: **Fair**, accepted with a warning. Years for one computer, but between hours
 *   and about a year and a half for 10 000: affordable for a determined attacker.
 * - 10^12 to 10^16: **Strong**. Thousands of years on one computer; with 10 000, between
 *   about a year and a half and thousands of years.
 * - from 10^16: **Very strong**. Thousands of years even for 10 000 computers. A suggested
 *   passphrase of 6 random words (77.5 bits, ≈ 10^23) is far above it.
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

/** Average seconds to find the passphrase with {@link ATTACK} on this many computers. */
export function crackSeconds(guessesLog10: number, machines: number): number {
  return (10 ** guessesLog10 / 2) * (ATTACK.secondsPerGuess / machines);
}

const MINUTE = 60;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;
const YEAR = 365.2425 * DAY;
const MONTH = YEAR / 12;
/** ≈ 1.38 × 10^10 years. */
const AGE_OF_UNIVERSE = 1.38e10 * YEAR;

const UNITS: [seconds: number, name: string][] = [
  [MINUTE, "minute"],
  [HOUR, "hour"],
  [DAY, "day"],
  [MONTH, "month"],
  [YEAR, "year"],
];

/** Integers up to 99, then two significant digits: no false precision. */
function roughly(value: number): number {
  const rounded = Math.round(value);
  if (rounded < 100) return rounded;
  const step = 10 ** (Math.floor(Math.log10(rounded)) - 1);
  return Math.round(value / step) * step;
}

/** A duration in words for non-experts, e.g. "about 3 hours" or "millions of years"; never 10^N. */
export function formatDuration(seconds: number): string {
  if (!(seconds >= MINUTE)) return "less than a minute"; // also NaN
  if (seconds >= AGE_OF_UNIVERSE) return "longer than the age of the universe";
  const years = seconds / YEAR;
  if (years >= 1e9) return "billions of years";
  if (years >= 1e6) return "millions of years";
  if (years >= 1e3) return "thousands of years";
  for (let i = 0; i < UNITS.length; i++) {
    const [size, name] = UNITS[i]!;
    const next = UNITS[i + 1];
    const value = Math.max(1, roughly(seconds / size));
    if (next !== undefined && value * size >= next[0]) continue; // e.g. not "about 12 months"
    if (value >= 1000) return "thousands of years";
    return `about ${value.toLocaleString("en-US")} ${name}${value === 1 ? "" : "s"}`;
  }
  return "thousands of years"; // not reached
}

const MACHINES_TEXT = `${ATTACK.machines.toLocaleString("en-US").replace(",", "\u00a0")}\u00a0computers`;

/**
 * The time to crack in one plain sentence, e.g. "If someone stole your vault file, guessing
 * this passphrase would take about 3 years on one computer, or about 3 hours with 10 000
 * computers." `fileNoun` is what the passphrase protects ("vault file", "export file").
 */
export function crackTimeSentence(guessesLog10: number, fileNoun = "vault file"): string {
  const single = crackSeconds(guessesLog10, 1);
  const one = formatDuration(single);
  const many = formatDuration(crackSeconds(guessesLog10, ATTACK.machines));
  const start = `If someone stole your ${fileNoun}, guessing this passphrase would take ${one}`;
  if (one !== many) return `${start} on one computer, or ${many} with ${MACHINES_TEXT}.`;
  return single < MINUTE ? `${start} on one computer.` : `${start}, even with ${MACHINES_TEXT}.`;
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
  return (
    "This passphrase is too weak: someone with a copy of the file it protects could guess it. " +
    "Add more random words, or use “Suggest a passphrase”."
  );
}
