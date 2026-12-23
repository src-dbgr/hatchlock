import { describe, expect, it } from "vitest";
import {
  bitsToGuessesLog10,
  estimateStrength,
  hintText,
  MIN_ACCEPTED_GUESSES_LOG10,
  STRENGTH_BANDS,
  strengthProblem,
  VERDICT_LABELS,
  verdictFor,
} from "./strength";

const estimate = (guessesLog10: number) => ({ guessesLog10, warning: null, suggestions: [] });

describe("passphrase strength (zxcvbn, in the browser)", () => {
  it("estimates common passwords low and random words high", async () => {
    expect((await estimateStrength("aaaaaaaaaaaa"))!.guessesLog10).toBeLessThan(3);
    const weak = await estimateStrength("password1234");
    expect(weak!.guessesLog10).toBeLessThan(5);
    expect(weak!.warning).toBe("similarToCommon"); // zxcvbn's key, shown in the UI language
    expect(hintText("warning", weak!.warning!)).toBe("This is similar to a commonly used password.");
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

describe("German words (the dictionary of @zxcvbn-ts/language-de)", () => {
  it("rates a German word lower than the common and English dictionaries alone would", async () => {
    const [{ ZxcvbnFactory }, common, english] = await Promise.all([
      import("@zxcvbn-ts/core"),
      import("@zxcvbn-ts/language-common"),
      import("@zxcvbn-ts/language-en"),
    ]);
    const withoutGerman = new ZxcvbnFactory({
      graphs: common.adjacencyGraphs,
      dictionary: { ...common.dictionary, ...english.dictionary },
    });
    for (const word of ["Bundesverfassungsgericht", "Schmetterling", "Streichholzschachtel"]) {
      const before = withoutGerman.check(word).guessesLog10;
      const now = (await estimateStrength(word))!.guessesLog10;
      expect(now, word).toBeLessThan(before - 3);
    }
    // 24 letters were "Very strong" with English words only; one German word is too weak
    expect(verdictFor(withoutGerman.check("Bundesverfassungsgericht").guessesLog10)).toBe("veryStrong");
    expect(verdictFor((await estimateStrength("Bundesverfassungsgericht"))!.guessesLog10)).toBe("tooWeak");
    // random German words stay strong: the dictionary rates words, not the language
    expect(verdictFor((await estimateStrength("Kerze-Ufer-Schwefel-Fingerhut-Gleiter"))!.guessesLog10)).toBe("veryStrong");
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
