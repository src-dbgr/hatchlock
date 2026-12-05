import { describe, expect, it } from "vitest";
import {
  ATTACK,
  bitsToGuessesLog10,
  crackSeconds,
  crackTimeSentence,
  estimateStrength,
  formatDuration,
  MIN_ACCEPTED_GUESSES_LOG10,
  STRENGTH_BANDS,
  strengthProblem,
  VERDICT_LABELS,
  verdictFor,
} from "./strength";

const MINUTE = 60;
const HOUR = 3600;
const DAY = 86_400;
const YEAR = 365.2425 * DAY;
const estimate = (guessesLog10: number) => ({ guessesLog10, warning: null, suggestions: [] });

describe("passphrase strength (zxcvbn, in the browser)", () => {
  it("estimates common passwords low and random words high", async () => {
    expect((await estimateStrength("aaaaaaaaaaaa"))!.guessesLog10).toBeLessThan(3);
    const weak = await estimateStrength("password1234");
    expect(weak!.guessesLog10).toBeLessThan(5);
    expect(weak!.warning).toMatch(/commonly used password/);
    const words = await estimateStrength("cradle-unpaved-sulfur-thimble-reborn-glider");
    expect(words!.guessesLog10).toBeGreaterThan(20);
    expect(words!.warning).toBeNull();
  });

  it("rates by its own offline bands, not by zxcvbn's score", async () => {
    const verdict = async (passphrase: string) => verdictFor((await estimateStrength(passphrase))!.guessesLog10);
    expect(await verdict("aaaaaaaaaaaa")).toBe("tooWeak");
    expect(await verdict("password1234")).toBe("tooWeak");
    expect(await verdict("password2024!")).toBe("tooWeak"); // zxcvbn score 2
    expect(await verdict("summer2024!!")).toBe("fair"); // zxcvbn score 3
    expect(await verdict("kitten-mirror")).toBe("fair");
    expect(await verdict("Xk9#mQ2vL7pR4z")).toBe("strong"); // random 14 characters: zxcvbn score 4
    expect(await verdict("correct horse battery")).toBe("strong");
    expect(await verdict("a much better passphrase")).toBe("veryStrong");
    expect(await verdict("cradle-unpaved-sulfur-thimble-reborn-glider")).toBe("veryStrong");
  });
});

describe("verdict bands", () => {
  it("has its boundaries at 10^8, 10^12 and 10^16 guesses", () => {
    expect(STRENGTH_BANDS).toEqual({ fair: 8, strong: 12, veryStrong: 16 });
    expect(MIN_ACCEPTED_GUESSES_LOG10).toBe(8);
    expect(verdictFor(0)).toBe("tooWeak");
    expect(verdictFor(7.999)).toBe("tooWeak");
    expect(verdictFor(8)).toBe("fair");
    expect(verdictFor(11.999)).toBe("fair");
    expect(verdictFor(12)).toBe("strong");
    expect(verdictFor(15.999)).toBe("strong");
    expect(verdictFor(16)).toBe("veryStrong");
    expect(verdictFor(40)).toBe("veryStrong");
    expect(Object.values(VERDICT_LABELS)).toEqual(["Too weak", "Fair", "Strong", "Very strong"]);
  });

  it("rates a suggestion by its exact strength", () => {
    expect(bitsToGuessesLog10(77.5)).toBeCloseTo(23.33, 2); // 6 EFF words
    expect(verdictFor(bitsToGuessesLog10(77.5))).toBe("veryStrong");
    expect(verdictFor(bitsToGuessesLog10(64.6))).toBe("veryStrong"); // 5 words
  });

  it("refuses only Too weak, with a pointer to the suggestion", () => {
    expect(strengthProblem(estimate(7.9))).toMatch(/^This passphrase is too weak: .*“Suggest a passphrase”/);
    expect(strengthProblem(estimate(0))).not.toBeNull();
    for (const log10 of [8, 11, 12, 16, 23]) expect(strengthProblem(estimate(log10))).toBeNull();
    expect(strengthProblem(null)).toBeNull(); // zxcvbn unavailable: only the length rule applies
  });
});

describe("time to crack", () => {
  it("assumes 1 s per guess, 10 000 computers and half of all guesses on average", () => {
    expect(ATTACK).toEqual({ secondsPerGuess: 1, machines: 10_000 });
    expect(crackSeconds(8, 1)).toBe(5e7);
    expect(crackSeconds(8, 10_000)).toBe(5e3);
  });

  it("formats durations in words, without scientific notation", () => {
    expect(formatDuration(0)).toBe("less than a minute");
    expect(formatDuration(59)).toBe("less than a minute");
    expect(formatDuration(60)).toBe("about 1 minute");
    expect(formatDuration(45 * MINUTE)).toBe("about 45 minutes");
    expect(formatDuration(59.7 * MINUTE)).toBe("about 1 hour"); // not "about 60 minutes"
    expect(formatDuration(5e3)).toBe("about 1 hour");
    expect(formatDuration(3 * HOUR)).toBe("about 3 hours");
    expect(formatDuration(2 * DAY)).toBe("about 2 days");
    expect(formatDuration(29.8 * DAY)).toBe("about 30 days");
    expect(formatDuration(30.5 * DAY)).toBe("about 1 month");
    expect(formatDuration(5e6)).toBe("about 2 months");
    expect(formatDuration(11.8 * (YEAR / 12))).toBe("about 1 year");
    expect(formatDuration(5e7)).toBe("about 2 years");
    expect(formatDuration(3 * YEAR)).toBe("about 3 years");
    expect(formatDuration(317 * YEAR)).toBe("about 320 years");
    expect(formatDuration(999.7 * YEAR)).toBe("thousands of years");
    expect(formatDuration(5e11)).toBe("thousands of years");
    expect(formatDuration(5e15)).toBe("millions of years");
    expect(formatDuration(1e17)).toBe("billions of years");
    expect(formatDuration(5e19)).toBe("longer than the age of the universe");
    expect(formatDuration(Infinity)).toBe("longer than the age of the universe");
    for (let log10 = 0; log10 <= 40; log10 += 0.5) expect(formatDuration(10 ** log10)).not.toMatch(/e\+|\^|\d{4}/);
  });

  it("says it in one sentence for one computer and for 10 000", () => {
    expect(crackTimeSentence(8)).toBe(
      "If someone stole your vault file, guessing this passphrase would take about 2 years on one computer, " +
        "or about 1 hour with 10\u00a0000\u00a0computers.",
    );
    expect(crackTimeSentence(12, "export file")).toBe(
      "If someone stole your export file, guessing this passphrase would take thousands of years on one computer, " +
        "or about 2 years with 10\u00a0000\u00a0computers.",
    );
    expect(crackTimeSentence(1)).toBe(
      "If someone stole your vault file, guessing this passphrase would take less than a minute on one computer.",
    );
    expect(crackTimeSentence(23.3)).toBe(
      "If someone stole your vault file, guessing this passphrase would take longer than the age of the universe, " +
        "even with 10\u00a0000\u00a0computers.",
    );
  });
});
