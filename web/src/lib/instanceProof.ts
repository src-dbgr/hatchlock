/**
 * The page proof (docs/API.md, `GET /api/proof`; docs/concepts/unlock-and-recovery.md, section 6.5).
 * Once Hatchlock has stopped, another program may take its address; a tab that is still open would
 * then send its next request, with the token and perhaps the master passphrase, to that program. So
 * before the tab sends its token or a secret it asks the server to prove that it knows the token,
 * without sending it: the tab sends a fresh random nonce, the server answers
 *
 *   base64url(HMAC-SHA-256(key = token, message = "hatchlock page proof" || 0x00 || nonce || 0x00 || origin))
 *
 * and the tab checks the answer with the token it holds. A program that does not know the token
 * cannot answer. The server side is `SessionToken.pageProof` (Java), with the same known answer.
 */

export const PROOF_PATH = "/api/proof";
export const PROOF_NONCE_HEADER = "X-Hatchlock-Proof-Nonce";
/** Starts every message; its space never occurs in a nonce, which keeps it apart from the instance challenges. */
export const PROOF_LABEL = "hatchlock page proof";

const ASCII = new TextEncoder();

export function base64url(bytes: Uint8Array): string {
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** The bytes of a base64url text without padding, or null if it is not one. */
export function fromBase64url(text: string): Uint8Array<ArrayBuffer> | null {
  if (!/^[A-Za-z0-9_-]*$/.test(text) || text.length % 4 === 1) return null;
  try {
    const binary = atob(text.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (text.length % 4)) % 4));
    return Uint8Array.from(binary, (c) => c.charCodeAt(0));
  } catch {
    return null;
  }
}

/** 32 random bytes in base64url (43 characters), as the server expects. */
export function newNonce(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return base64url(bytes);
}

export function proofMessage(nonce: string, origin: string): Uint8Array<ArrayBuffer> {
  const parts = [ASCII.encode(PROOF_LABEL), Uint8Array.of(0), ASCII.encode(nonce), Uint8Array.of(0), ASCII.encode(origin)];
  const message = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    message.set(p, at);
    at += p.length;
  }
  return message;
}

async function hmacKey(token: string, usage: "sign" | "verify"): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw", ASCII.encode(token), { name: "HMAC", hash: "SHA-256" }, false, [usage]);
}

/** The proof a server that knows `token` gives (the mock server and the tests use it). */
export async function pageProof(token: string, nonce: string, origin: string): Promise<string> {
  const mac = await crypto.subtle.sign("HMAC", await hmacKey(token, "sign"), proofMessage(nonce, origin));
  return base64url(new Uint8Array(mac));
}

/**
 * Whether `proof` is the answer of a server that knows `token` (WebCrypto's verify compares in
 * constant time). Anything malformed, or no WebCrypto at all, is no proof.
 */
export async function verifyPageProof(token: string, nonce: string, origin: string, proof: unknown): Promise<boolean> {
  if (typeof proof !== "string") return false;
  const mac = fromBase64url(proof);
  if (mac === null || mac.length !== 32) return false;
  try {
    return await crypto.subtle.verify("HMAC", await hmacKey(token, "verify"), mac, proofMessage(nonce, origin));
  } catch {
    return false;
  }
}
