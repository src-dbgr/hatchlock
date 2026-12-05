import { describe, expect, it } from "vitest";
import { estimateStrength, MIN_ACCEPTED_SCORE, SCORE_LABELS, strengthProblem } from "./strength";

describe("passphrase strength (zxcvbn, in the browser)", () => {
  it("scores common passwords low and random words high", async () => {
    expect((await estimateStrength("aaaaaaaaaaaa"))?.score).toBe(0);
    const weak = await estimateStrength("password1234");
    expect(weak?.score).toBe(1);
    expect(weak?.warning).toMatch(/commonly used password/);
    expect((await estimateStrength("password2024!"))?.score).toBe(2);
    const strong = await estimateStrength("cradle-unpaved-sulfur-thimble-reborn-glider");
    expect(strong?.score).toBe(4);
    expect(strong?.guessesLog10).toBeGreaterThan(20);
    expect(strong?.warning).toBeNull();
  });

  it("refuses scores 0 and 1, accepts 2 to 4", () => {
    const estimate = (score: 0 | 1 | 2 | 3 | 4) => ({ score, guessesLog10: 0, warning: null, suggestions: [] });
    expect(MIN_ACCEPTED_SCORE).toBe(2);
    expect(strengthProblem(estimate(0))).toMatch(/^This passphrase is very weak/);
    expect(strengthProblem(estimate(1))).toMatch(/^This passphrase is weak: .*“Suggest a passphrase”/);
    for (const score of [2, 3, 4] as const) expect(strengthProblem(estimate(score))).toBeNull();
    expect(strengthProblem(null)).toBeNull(); // zxcvbn unavailable: only the length rule applies
    expect(Object.values(SCORE_LABELS)).toEqual(["Very weak", "Weak", "Fair", "Strong", "Very strong"]);
  });
});
