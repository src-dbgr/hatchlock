// Secret frames (docs/API.md "Secret frames"): each field is a 4-byte big-endian
// unsigned length n followed by n bytes. Text is UTF-8; length 0 = empty or absent.
// Pure functions without DOM access; also used by the dev mock to parse frames.

export const MAX_FIELD_BYTES = 0xffffffff;

/** A field is raw bytes (copied, the caller keeps ownership) or text (encoded and wiped here). */
export type FrameField = Uint8Array | string | null;

/**
 * Builds a frame from the fields in order. Text fields are UTF-8 encoded; the
 * temporary encodings are zeroed. The returned frame must be zeroed after sending
 * (the API client does this).
 */
export function buildSecretFrame(fields: readonly FrameField[]): Uint8Array<ArrayBuffer> {
  const encoder = new TextEncoder();
  const parts: { bytes: Uint8Array; owned: boolean }[] = fields.map((f) =>
    f === null ? { bytes: new Uint8Array(0), owned: true } : typeof f === "string" ? { bytes: encoder.encode(f), owned: true } : { bytes: f, owned: false },
  );
  try {
    let total = 0;
    for (const p of parts) {
      if (p.bytes.length > MAX_FIELD_BYTES) throw new RangeError("Frame field is too large");
      total += 4 + p.bytes.length;
    }
    const frame = new Uint8Array(total);
    const view = new DataView(frame.buffer);
    let offset = 0;
    for (const p of parts) {
      view.setUint32(offset, p.bytes.length, false);
      frame.set(p.bytes, offset + 4);
      offset += 4 + p.bytes.length;
    }
    return frame;
  } finally {
    for (const p of parts) if (p.owned) p.bytes.fill(0);
  }
}

/** Inverse of buildSecretFrame. Returns views into `frame`. Throws on a truncated or overlong frame. */
export function parseSecretFrame(frame: Uint8Array, expectedFields: number): Uint8Array[] {
  const view = new DataView(frame.buffer, frame.byteOffset, frame.byteLength);
  const fields: Uint8Array[] = [];
  let offset = 0;
  for (let i = 0; i < expectedFields; i++) {
    if (offset + 4 > frame.length) throw new RangeError("Frame too short");
    const n = view.getUint32(offset, false);
    offset += 4;
    if (offset + n > frame.length) throw new RangeError("Field length exceeds frame");
    fields.push(frame.subarray(offset, offset + n));
    offset += n;
  }
  if (offset !== frame.length) throw new RangeError("Unexpected bytes after the last field");
  return fields;
}
