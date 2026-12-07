import { createHmac } from "node:crypto";
import { HttpError } from "./errors.ts";

// Rules of vault format 7 as the mock checks them (docs/API.md "Entry kinds and fields",
// docs/concepts/entry-model-2.md 3 and 4.1). Dev and tests only; the server is the reference.

export const WRITABLE_KINDS = ["note", "card", "identity", "other"] as const;
export const FIELD_KINDS = ["text", "hidden", "totp", "date"] as const;
export type FieldKind = (typeof FIELD_KINDS)[number];

/** Known roles and their field kind (docs/vault-format-7.md 9.6). */
export const ROLES: Record<string, FieldKind> = {
  "note.body": "hidden",
  "card.holder": "text",
  "card.number": "hidden",
  "card.expiry": "date",
  "card.cvv": "hidden",
  "card.pin": "hidden",
  "card.brand": "text",
  "id.name": "text",
  "id.email": "text",
  "id.phone": "text",
  "id.address": "text",
  "id.company": "text",
  "id.birthdate": "date",
  "id.document": "hidden",
};

export const LIMITS = {
  title: 200,
  url: 2000,
  urls: 20,
  notes: 4000,
  tags: 20,
  tag: 50,
  fields: 50,
  label: 100,
  text: 1000,
  hidden: 4096,
  attachment: 1024 * 1024,
  attachments: 10,
  vaultAttachments: 32 * 1024 * 1024,
} as const;

const DATE = /^(\d{4})-(\d{2})(?:-(\d{2}))?$/;

/** YYYY-MM-DD or YYYY-MM, a real day (or month), year 0001 to 9999. */
export function validDate(value: string): boolean {
  const m = DATE.exec(value);
  if (!m) return false;
  const year = Number(m[1]);
  const month = Number(m[2]);
  if (year < 1 || month < 1 || month > 12) return false;
  if (m[3] === undefined) return true;
  const day = Number(m[3]);
  const last = new Date(Date.UTC(year, month, 0)).getUTCDate();
  return day >= 1 && day <= last;
}

export function string(value: unknown, what: string, max: number, required = false): string {
  if (value === undefined || value === null) value = "";
  if (typeof value !== "string") throw new HttpError(400, `${what} must be a string`);
  if (required && value.trim() === "") throw new HttpError(400, `${what} is required`);
  if (value.length > max) throw new HttpError(400, `${what} is longer than ${max} characters`);
  return value;
}

export function urlsOf(value: unknown): string[] {
  if (value === undefined || value === null) return [];
  if (!Array.isArray(value)) throw new HttpError(400, "urls must be an array");
  if (value.length > LIMITS.urls) throw new HttpError(400, `An entry has at most ${LIMITS.urls} websites`);
  return value.map((u, i) => {
    const url = string(u, `Website ${i + 1}`, LIMITS.url).trim();
    if (url === "") throw new HttpError(400, `Website ${i + 1} is empty`);
    return url;
  });
}

export function tagsOf(value: unknown): string[] {
  if (value === undefined || value === null) return [];
  if (!Array.isArray(value)) throw new HttpError(400, "tags must be an array");
  if (value.length > LIMITS.tags) throw new HttpError(400, `An entry has at most ${LIMITS.tags} tags`);
  const seen = new Set<string>();
  return value.map((t) => {
    const tag = string(t, "A tag", 1000).trim().normalize("NFC");
    if (tag === "" || tag.length > LIMITS.tag) throw new HttpError(400, `A tag has 1 to ${LIMITS.tag} characters`);
    if (tag.includes(",") || /[\p{Cc}\p{Cf}]/u.test(tag)) throw new HttpError(400, "A tag must not contain a comma or control characters");
    const key = tag.toLowerCase();
    if (seen.has(key)) throw new HttpError(400, `The tag “${tag}” is there twice`);
    seen.add(key);
    return tag;
  });
}

export function expiresOf(value: unknown): string | null {
  if (value === undefined || value === null || value === "") return null;
  if (typeof value !== "string" || !validDate(value)) throw new HttpError(400, "The expiry date is YYYY-MM-DD or YYYY-MM");
  return value;
}

export interface FieldRequest {
  kind: FieldKind;
  label: string;
  role: string;
  value: string | null;
}

export function fieldRequestOf(value: unknown): FieldRequest {
  if (typeof value !== "object" || value === null || Array.isArray(value)) throw new HttpError(400, "A field is an object");
  const f = value as Record<string, unknown>;
  const kind = f.kind;
  if (typeof kind !== "string" || !(FIELD_KINDS as readonly string[]).includes(kind)) {
    throw new HttpError(400, `A field is text, hidden, totp or date, not "${String(kind)}"`);
  }
  const label = string(f.label, "The label", LIMITS.label);
  const role = string(f.role, "The role", 40);
  if (role !== "" && !/^[a-z]{1,15}\.[a-z]{1,24}$/.test(role)) throw new HttpError(400, `Invalid role "${role}"`);
  if (role in ROLES && ROLES[role] !== kind) throw new HttpError(400, `The role ${role} is a ${ROLES[role]} field`);
  let fieldValue: string | null = null;
  if (kind === "text") fieldValue = string(f.value, "The value", LIMITS.text);
  else if (kind === "date") {
    fieldValue = string(f.value, "The date", 10);
    if (!validDate(fieldValue)) throw new HttpError(400, `${label || "The date"} is YYYY-MM-DD or YYYY-MM`);
  } else if (f.value !== undefined && f.value !== null) throw new HttpError(400, `The value of a ${kind} field is a secret`);
  return { kind: kind as FieldKind, label, role, value: fieldValue };
}

/** A hidden value: 1 to 4096 characters; the body of a secret note (role note.body) 1 to 16 000 bytes of UTF-8. */
export function hiddenValue(value: string, role = ""): string {
  if (role === "note.body") {
    const bytes = Buffer.byteLength(value, "utf8");
    if (bytes < 1 || bytes > 16_000) throw new HttpError(400, "A secret note may have at most 16000 bytes");
    return value;
  }
  if (value.length === 0) throw new HttpError(400, "A hidden value is 1 to 4096 characters");
  if (value.length > LIMITS.hidden) throw new HttpError(400, "A hidden value is 1 to 4096 characters");
  return value;
}

const BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export function base32Decode(text: string): Buffer {
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const c of text) {
    value = (value << 5) | BASE32.indexOf(c);
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

function checkKey(key: string): string {
  if (!/^[A-Z2-7]+$/.test(key)) throw new HttpError(400, "The key of a one-time code is base32 (A–Z and 2–7)");
  if (key.length < 16 || key.length > 128) throw new HttpError(400, "The key of a one-time code has 16 to 128 characters");
  return key;
}

/**
 * Normalises a TOTP value like the server: an otpauth://totp/ URI or a bare base32 key; hotp and
 * vendor schemes are refused with a clear message. Returns the otpauth:// URI that is stored.
 */
export function normaliseTotp(input: string): string {
  const text = input.trim();
  if (text === "") throw new HttpError(400, "Paste an otpauth:// address or the key of the one-time code");
  const lower = text.toLowerCase();
  if (lower.startsWith("otpauth://hotp/")) {
    throw new HttpError(400, "Counter-based codes (HOTP) are not supported: only time-based codes (TOTP).");
  }
  if (lower.startsWith("steam://") || lower.includes("encoder=")) {
    throw new HttpError(400, "Vendor-specific codes (such as Steam Guard) are not supported.");
  }
  if (lower.startsWith("otpauth://")) {
    if (!lower.startsWith("otpauth://totp/")) throw new HttpError(400, "Only otpauth://totp/ addresses are supported");
    if (text.includes("#")) throw new HttpError(400, "An otpauth:// address must not contain #");
    const query = text.indexOf("?");
    const label = query < 0 ? text.slice(15) : text.slice(15, query);
    const params = new URLSearchParams(query < 0 ? "" : text.slice(query + 1));
    const seen = new Set<string>();
    for (const key of params.keys()) {
      if (seen.has(key)) throw new HttpError(400, `The parameter ${key} is there twice`);
      seen.add(key);
    }
    const secret = checkKey((params.get("secret") ?? "").toUpperCase().replace(/=+$/, ""));
    const algorithm = (params.get("algorithm") ?? "SHA1").toUpperCase();
    if (!["SHA1", "SHA256", "SHA512"].includes(algorithm)) throw new HttpError(400, "The algorithm is SHA1, SHA256 or SHA512");
    const digits = Number(params.get("digits") ?? "6");
    if (!Number.isInteger(digits) || digits < 6 || digits > 8) throw new HttpError(400, "A code has 6 to 8 digits");
    const period = Number(params.get("period") ?? "30");
    if (!Number.isInteger(period) || period < 15 || period > 300) throw new HttpError(400, "The period is 15 to 300 seconds");
    const issuer = params.get("issuer");
    const out = new URLSearchParams({ secret });
    if (issuer !== null) out.set("issuer", issuer);
    out.set("algorithm", algorithm);
    out.set("digits", String(digits));
    out.set("period", String(period));
    return `otpauth://totp/${label}?${out.toString()}`;
  }
  const key = checkKey(text.replace(/[\s-]/g, "").toUpperCase().replace(/=+$/, ""));
  return `otpauth://totp/?secret=${key}&algorithm=SHA1&digits=6&period=30`;
}

/** RFC 6238 over a stored (normalised) URI: the code and the seconds left in its period. */
export function totpCode(uri: string, nowMs: number): { code: string; remaining: number } {
  const params = new URLSearchParams(uri.slice(uri.indexOf("?") + 1));
  const key = base32Decode(params.get("secret") ?? "");
  const algorithm = (params.get("algorithm") ?? "SHA1").toLowerCase().replace("sha", "sha");
  const digits = Number(params.get("digits") ?? "6");
  const period = Number(params.get("period") ?? "30");
  const seconds = Math.floor(nowMs / 1000);
  const counter = Math.floor(seconds / period);
  const message = Buffer.alloc(8);
  message.writeBigUInt64BE(BigInt(counter));
  const mac = createHmac(algorithm, key).update(message).digest();
  const offset = mac[mac.length - 1]! & 0x0f;
  const binary = (mac.readUInt32BE(offset) & 0x7fffffff) % 10 ** digits;
  return { code: String(binary).padStart(digits, "0"), remaining: period - (seconds % period) };
}

/** Attachment names (docs/API.md "Attachments"): the server's rules. */
export function attachmentName(name: string): string {
  const trimmed = name.trim();
  if (trimmed === "") throw new HttpError(400, "The file name is empty");
  if (trimmed.length > 255) throw new HttpError(400, "The file name is longer than 255 characters");
  if (trimmed === "." || trimmed === "..") throw new HttpError(400, "This file name is not allowed");
  if (/[\p{Cc}\p{Cf}]/u.test(trimmed) || /[/\\:"*?<>|]/.test(trimmed)) {
    throw new HttpError(400, 'A file name must not contain control characters or any of / \\ : " * ? < > |');
  }
  return trimmed;
}
