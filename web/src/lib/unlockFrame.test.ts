import { describe, expect, it } from "vitest";
import {
  buildUnlockFrame,
  keyFileBytesFromText,
  parseUnlockFrame,
  takeTrimmedKeyFile,
  trimKeyFileBytes,
} from "./unlockFrame";

const enc = (s: string) => new TextEncoder().encode(s);
const dec = (b: Uint8Array) => new TextDecoder().decode(b);

describe("unlock frame", () => {
  it("prefixes the key file length as 2 bytes big endian", () => {
    const key = new Uint8Array(300).fill(0x41);
    const frame = buildUnlockFrame("pw", key);
    expect(frame[0]).toBe(1);
    expect(frame[1]).toBe(44); // 300 = 0x012c
    expect(frame.length).toBe(2 + 300 + 2);
  });

  it("encodes an empty key file as length 0", () => {
    expect([...buildUnlockFrame("ab", null)]).toEqual([0, 0, 0x61, 0x62]);
    expect([...buildUnlockFrame("ab", new Uint8Array(0))]).toEqual([0, 0, 0x61, 0x62]);
  });

  it("encodes the passphrase as UTF-8 and round-trips", () => {
    const pass = "Grüße 🔑 straße";
    const frame = buildUnlockFrame(pass, enc("spmk1:xyz"));
    const parsed = parseUnlockFrame(frame);
    expect(dec(parsed.keyFile)).toBe("spmk1:xyz");
    expect(dec(parsed.passphrase)).toBe(pass);
    expect(parsed.passphrase.length).toBe(enc(pass).length);
  });

  it("parses a frame without a key file", () => {
    const parsed = parseUnlockFrame(buildUnlockFrame("only pass", null));
    expect(parsed.keyFile.length).toBe(0);
    expect(dec(parsed.passphrase)).toBe("only pass");
  });

  it("rejects truncated frames and oversized key files", () => {
    expect(() => parseUnlockFrame(new Uint8Array([0]))).toThrow();
    expect(() => parseUnlockFrame(new Uint8Array([0, 5, 1, 2]))).toThrow();
    expect(() => buildUnlockFrame("x", new Uint8Array(0x10000))).toThrow(RangeError);
  });
});

describe("key file bytes", () => {
  it("trims surrounding whitespace only", () => {
    expect(dec(trimKeyFileBytes(enc(" \t spmk1:a b\r\n\n")))).toBe("spmk1:a b");
    expect(trimKeyFileBytes(enc(" \n ")).length).toBe(0);
    expect(dec(trimKeyFileBytes(enc("spmk1:x")))).toBe("spmk1:x");
  });

  it("copies the trimmed bytes and zeroes the source", () => {
    const source = enc("  spmk1:abc\n");
    const copy = takeTrimmedKeyFile(source);
    expect(dec(copy)).toBe("spmk1:abc");
    expect(copy.buffer.byteLength).toBe(copy.length); // exact size: zeroing it wipes everything
    expect(source.every((b) => b === 0)).toBe(true);
  });

  it("converts the generated key text (with trailing line break)", () => {
    expect(dec(keyFileBytesFromText("spmk1:abc\n"))).toBe("spmk1:abc");
  });
});
