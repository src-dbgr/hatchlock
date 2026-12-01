import { describe, expect, it } from "vitest";
import { EMPTY_STATS, newPassphraseProblem, passphraseStats } from "./passphrase";

describe("passphrase hints", () => {
  it("derives counts and the match state", () => {
    expect(passphraseStats("", "")).toEqual(EMPTY_STATS);
    expect(passphraseStats("correct horse 🔑", "correct horse 🔑")).toEqual({ length: 15, words: 3, matches: true, confirmTouched: true });
    expect(passphraseStats("abc", "ab")).toMatchObject({ matches: false, confirmTouched: true });
  });

  it("validates a new passphrase", () => {
    expect(newPassphraseProblem("short", "short", 12)).toMatchObject({ kind: "tooShort" });
    expect(newPassphraseProblem("long enough pass", "long enough pas", 12)).toMatchObject({ kind: "mismatch" });
    expect(newPassphraseProblem("long enough pass", "long enough pass", 12)).toBeNull();
  });
});
