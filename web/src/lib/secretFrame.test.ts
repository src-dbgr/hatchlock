import { describe, expect, it } from "vitest";
import { buildSecretFrame, parseSecretFrame } from "./secretFrame";

const enc = (s: string) => new TextEncoder().encode(s);
const dec = (b: Uint8Array) => new TextDecoder().decode(b);

describe("secret frame", () => {
  it("prefixes each field with a 4-byte big-endian length", () => {
    expect([...buildSecretFrame(["ab", "c"])]).toEqual([0, 0, 0, 2, 0x61, 0x62, 0, 0, 0, 1, 0x63]);
  });

  it("encodes lengths above 16 bits in all four bytes", () => {
    const big = new Uint8Array(0x012345).fill(0x41);
    const frame = buildSecretFrame([big]);
    expect([...frame.subarray(0, 4)]).toEqual([0x00, 0x01, 0x23, 0x45]);
    expect(frame.length).toBe(4 + 0x012345);
  });

  it("encodes null and empty fields as length 0", () => {
    expect([...buildSecretFrame([null, "", new Uint8Array(0), "x"])]).toEqual([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0x78]);
  });

  it("counts UTF-8 bytes, not characters, and round-trips", () => {
    const pass = "Grüße 🔑";
    const frame = buildSecretFrame([enc('{"site":"s"}'), pass]);
    const [json, secret] = parseSecretFrame(frame, 2);
    expect(dec(json!)).toBe('{"site":"s"}');
    expect(dec(secret!)).toBe(pass);
    expect(secret!.length).toBe(enc(pass).length);
    expect(frame[4 + 12 + 3]).toBe(enc(pass).length); // low byte of the second length prefix
  });

  it("does not zero byte fields owned by the caller", () => {
    const key = enc("spmk1:abc");
    buildSecretFrame([key, "pw"]);
    expect(dec(key)).toBe("spmk1:abc");
  });

  it("builds the master change frame: key file, current, new", () => {
    const [key, current, next] = parseSecretFrame(buildSecretFrame([null, "old pass", "new pass"]), 3);
    expect(key!.length).toBe(0);
    expect(dec(current!)).toBe("old pass");
    expect(dec(next!)).toBe("new pass");
  });

  it("rejects truncated frames and extra bytes", () => {
    expect(() => parseSecretFrame(new Uint8Array([0, 0, 0]), 1)).toThrow(RangeError);
    expect(() => parseSecretFrame(new Uint8Array([0, 0, 0, 5, 1, 2]), 1)).toThrow(RangeError);
    expect(() => parseSecretFrame(new Uint8Array([0, 0, 0, 1, 1, 9]), 1)).toThrow(RangeError);
    expect(() => parseSecretFrame(buildSecretFrame(["a"]), 2)).toThrow(RangeError);
  });

  it("parses a frame that is a view into a larger buffer", () => {
    const outer = new Uint8Array(20);
    const frame = buildSecretFrame(["hi"]);
    outer.set(frame, 7);
    const [field] = parseSecretFrame(outer.subarray(7, 7 + frame.length), 1);
    expect(dec(field!)).toBe("hi");
  });
});
