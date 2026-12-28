import { describe, expect, it } from "vitest";
import { base64url, fromBase64url, newNonce, pageProof, proofMessage, PROOF_LABEL, verifyPageProof } from "./instanceProof";

const TOKEN = "L".repeat(43);
const NONCE = "n".repeat(43);
const ORIGIN = "http://localhost:50123";

describe("page proof", () => {
  it("matches the known answer that the server (PageProofTest) and Python's hmac give", async () => {
    const known = "Uu-71ki6BrMFy4F17iZg-LqcPWuFhHqMS8ilVgUEIYI";
    expect(await pageProof(TOKEN, NONCE, ORIGIN)).toBe(known);
    expect(await verifyPageProof(TOKEN, NONCE, ORIGIN, known)).toBe(true);
  });

  it("is bound to the token, the nonce and the origin", async () => {
    const proof = await pageProof(TOKEN, NONCE, ORIGIN);
    expect(await verifyPageProof("M".repeat(43), NONCE, ORIGIN, proof)).toBe(false);
    expect(await verifyPageProof(TOKEN, "m".repeat(43), ORIGIN, proof)).toBe(false);
    expect(await verifyPageProof(TOKEN, NONCE, "http://localhost:50124", proof)).toBe(false);
  });

  it("anything malformed is no proof", async () => {
    for (const proof of [null, undefined, 42, "", "A", "A".repeat(43), "Uu-71ki6BrMFy4F17iZg-LqcPWuFhHqMS8ilVgUEIY", "Uu+71ki6BrMFy4F17iZg-LqcPWuFhHqMS8ilVgUEIYI", "Uu-71ki6BrMFy4F17iZg-LqcPWuFhHqMS8ilVgUEIYI="]) {
      expect(await verifyPageProof(TOKEN, NONCE, ORIGIN, proof)).toBe(false);
    }
  });

  it("starts with a label that no nonce can start with", () => {
    expect(PROOF_LABEL).toContain(" ");
    const message = proofMessage(NONCE, ORIGIN);
    expect(new TextDecoder().decode(message)).toBe(`${PROOF_LABEL}\0${NONCE}\0${ORIGIN}`);
  });

  it("makes fresh 43-character nonces", () => {
    const a = newNonce();
    expect(a).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(newNonce()).not.toBe(a);
  });

  it("round-trips base64url", () => {
    const bytes = Uint8Array.from({ length: 32 }, (_, i) => i * 7 + 250);
    expect(fromBase64url(base64url(bytes))).toEqual(bytes);
    expect(fromBase64url("a")).toBeNull();
    expect(fromBase64url("a/b")).toBeNull();
  });
});
