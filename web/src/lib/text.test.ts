import { describe, expect, it } from "vitest";
import { countCodePoints, countWords, printable } from "./text";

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

describe("printable", () => {
  it("replaces control and invisible formatting characters as the command line does", () => {
    expect(printable("evil\u001b]52;c;x\u0007", 100)).toBe("evil?]52;c;x?");
    expect(printable("moc.evil‮exe", 100)).toBe("moc.evil?exe");
    expect(printable("a​b﻿c d⁦e\u{E0041}f\u0085g", 100)).toBe("a?b?c?d?e?f?g");
    expect(printable("Work Mac", 100)).toBe("Work Mac");
  });

  it("cuts long text by code points, never inside a surrogate pair", () => {
    expect(printable("a".repeat(70), 64)).toBe(`${"a".repeat(64)}…`);
    expect(printable(`${"a".repeat(63)}😀b`, 64)).toBe(`${"a".repeat(63)}😀…`);
  });
});
