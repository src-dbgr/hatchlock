import { describe, expect, it } from "vitest";
import { suggestPassphrase } from "../../mock/passphrase.ts";

describe("mock POST /api/passphrase", () => {
  it("answers like the server", () => {
    expect(suggestPassphrase("")).toMatchObject({ words: 6, bits: 77.5 });
    expect(suggestPassphrase("words=10")).toMatchObject({ words: 10, bits: 129.2 });
    expect(suggestPassphrase("words=5").passphrase).toMatch(/^[a-z]+(-[a-z]+){4,9}$/);
  });

  it("rejects every other query, a repeated words parameter and a leading zero", () => {
    for (const query of ["words=4", "words=11", "words=06", "words=", "words=6&words=7", "count=6", "words=six"]) {
      expect(() => suggestPassphrase(query), query).toThrow();
    }
  });
});
