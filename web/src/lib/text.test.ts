import { describe, expect, it } from "vitest";
import { countCodePoints, countWords } from "./text";

describe("countCodePoints", () => {
  it("counts ASCII like length", () => expect(countCodePoints("hello world!")).toBe(12));
  it("counts a surrogate pair once", () => expect(countCodePoints("🔑🔑")).toBe(2));
  it("counts combining marks separately (like the server)", () => expect(countCodePoints("é")).toBe(2));
  it("handles the empty string", () => expect(countCodePoints("")).toBe(0));
});

describe("countWords", () => {
  it("splits on any whitespace", () => expect(countWords("  correct horse\tbattery\nstaple ")).toBe(4));
  it("splits on hyphens too", () => expect(countWords("cradle-unpaved-sulfur thimble")).toBe(4));
  it("is zero for blank input", () => expect(countWords("   ")).toBe(0));
  it("does not count lone hyphens as words", () => expect(countWords("- -- -")).toBe(0));
});
