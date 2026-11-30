// Unlock body (docs/API.md): 2-byte big-endian key file length n, n bytes key file text, rest UTF-8 passphrase.
// Pure functions without DOM access; also used by the dev mock to parse frames.

export const MAX_KEY_FILE_BYTES = 0xffff;

const isWhitespace = (b: number): boolean => b === 0x20 || b === 0x09 || b === 0x0a || b === 0x0d || b === 0x0b || b === 0x0c;

/** Removes surrounding ASCII whitespace. Returns a view into the same buffer (zeroing the input zeroes it too). */
export function trimKeyFileBytes(bytes: Uint8Array): Uint8Array {
  let start = 0;
  let end = bytes.length;
  while (start < end && isWhitespace(bytes[start]!)) start++;
  while (end > start && isWhitespace(bytes[end - 1]!)) end--;
  return bytes.subarray(start, end);
}

/**
 * Builds the frame. The caller owns `keyFile` and should zero it after use; the
 * returned frame must be zeroed after sending (the API client does this).
 */
export function buildUnlockFrame(passphrase: string, keyFile: Uint8Array | null): Uint8Array<ArrayBuffer> {
  const key = keyFile ?? new Uint8Array(0);
  if (key.length > MAX_KEY_FILE_BYTES) throw new RangeError("Key file is too large");
  const pass = new TextEncoder().encode(passphrase);
  try {
    const frame = new Uint8Array(2 + key.length + pass.length);
    frame[0] = (key.length >>> 8) & 0xff;
    frame[1] = key.length & 0xff;
    frame.set(key, 2);
    frame.set(pass, 2 + key.length);
    return frame;
  } finally {
    pass.fill(0);
  }
}

export interface ParsedFrame {
  keyFile: Uint8Array;
  passphrase: Uint8Array;
}

/** Inverse of buildUnlockFrame. Returns views into `frame`. Throws on a truncated frame. */
export function parseUnlockFrame(frame: Uint8Array): ParsedFrame {
  if (frame.length < 2) throw new RangeError("Frame too short");
  const n = (frame[0]! << 8) | frame[1]!;
  if (frame.length < 2 + n) throw new RangeError("Key file length exceeds frame");
  return { keyFile: frame.subarray(2, 2 + n), passphrase: frame.subarray(2 + n) };
}

/**
 * Copies the trimmed key file bytes into a new exact-size array and zeroes `source`.
 * Zeroing the result then wipes every copy the frontend made.
 */
export function takeTrimmedKeyFile(source: Uint8Array): Uint8Array<ArrayBuffer> {
  const trimmed = trimKeyFileBytes(source);
  const copy = new Uint8Array(trimmed.length);
  copy.set(trimmed);
  source.fill(0);
  return copy;
}

/** Key file bytes from the text returned by POST /api/keyfile/new. */
export function keyFileBytesFromText(text: string): Uint8Array<ArrayBuffer> {
  return takeTrimmedKeyFile(new TextEncoder().encode(text));
}
