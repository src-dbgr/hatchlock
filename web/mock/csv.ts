import { HttpError } from "./errors.ts";

// CSV import of the dev mock: RFC 4180 records plus header-based format detection
// for Bitwarden, 1Password, Apple Passwords/Safari, Proton Pass, Chrome/Edge/Brave, Firefox and a generic layout.
// Error and warning texts carry line numbers, never field values.

export interface CsvRow {
  /** Line of the record start (1-based, header = line 1). */
  line: number;
  site: string;
  url: string;
  username: string;
  password: string;
  notes: string;
}

/** A warning as the server sends it in `warningDetails` (docs/API.md, "Message codes"). */
export interface MockNotice {
  reason: string;
  data: Record<string, unknown>;
  message: string;
}

export interface ParsedCsv {
  format: string;
  rows: CsvRow[];
  skipped: number;
  warnings: string[];
  /** The warnings with their codes; a reason only the mock has (MOCK_ONLY) stays English in the app. */
  warningDetails?: MockNotice[];
  /** Rows without a password (LOST_NO_PASSWORD of notImported). */
  withoutPassword?: number;
}

interface CsvRecord {
  line: number;
  fields: string[];
}

/** Splits CSV text into records; quoted fields may contain commas, quotes ("") and line breaks. */
export function parseRecords(text: string): CsvRecord[] {
  const records: CsvRecord[] = [];
  let fields: string[] = [];
  let field = "";
  let quoted = false;
  let line = 1;
  let recordLine = 1;
  let atFieldStart = true;
  const src = text.startsWith("﻿") ? text.slice(1) : text;
  const endRecord = () => {
    fields.push(field);
    if (!(fields.length === 1 && fields[0] === "")) records.push({ line: recordLine, fields });
    fields = [];
    field = "";
    atFieldStart = true;
  };
  for (let i = 0; i < src.length; i++) {
    const ch = src[i]!;
    if (quoted) {
      if (ch === '"') {
        if (src[i + 1] === '"') {
          field += '"';
          i++;
        } else quoted = false;
      } else {
        if (ch === "\n") line++;
        field += ch;
      }
      continue;
    }
    if (ch === '"' && atFieldStart) {
      quoted = true;
      atFieldStart = false;
    } else if (ch === ",") {
      fields.push(field);
      field = "";
      atFieldStart = true;
    } else if (ch === "\r" || ch === "\n") {
      if (ch === "\r" && src[i + 1] === "\n") i++;
      endRecord();
      line++;
      recordLine = line;
    } else {
      field += ch;
      atFieldStart = false;
    }
  }
  if (quoted) throw new HttpError(400, `line ${recordLine}: unterminated quoted field`);
  if (field !== "" || fields.length > 0) endRecord();
  return records;
}

type Getter = (fields: string[]) => string;

interface Layout {
  format: string;
  site: Getter;
  url: Getter;
  username: Getter;
  password: Getter;
  notes: Getter;
  /** Rows that are not logins (e.g. Bitwarden cards): reason, or null to keep. */
  reject?: (fields: string[]) => string | null;
}

function detect(header: string[]): Layout {
  const h = header.map((x) => x.trim().toLowerCase());
  const col = (...names: string[]): Getter => {
    const i = h.findIndex((x) => names.includes(x));
    return i < 0 ? () => "" : (f) => f[i] ?? "";
  };
  const has = (...names: string[]) => names.every((n) => h.includes(n));

  if (has("login_password", "login_uri")) {
    const type = col("type");
    return {
      format: "Bitwarden",
      site: col("name"),
      url: col("login_uri"),
      username: col("login_username"),
      password: col("login_password"),
      notes: col("notes"),
      reject: (f) => {
        const t = type(f).trim().toLowerCase();
        return t === "" || t === "login" ? null : `not a login (type ${t})`;
      },
    };
  }
  if (has("type", "name", "url", "username", "password", "note", "totp")) {
    const type = col("type");
    const username = col("username");
    const email = col("email");
    return {
      format: "Proton Pass",
      site: col("name"),
      url: (f) => col("url")(f).split(",")[0] ?? "",
      username: (f) => username(f) || email(f),
      password: col("password"),
      notes: col("note"),
      reject: (f) => (type(f).trim().toLowerCase() === "login" ? null : `not a login (type ${type(f).trim()})`),
    };
  }
  if (has("title", "url", "username", "password") && (h.length === 4 || (h.length === 6 && has("notes", "otpauth")))) {
    return { format: "Apple Passwords/Safari", site: col("title"), url: col("url"), username: col("username"), password: col("password"), notes: col("notes") };
  }
  if (has("url", "username", "password") && (h.includes("httprealm") || h.includes("formactionorigin"))) {
    return { format: "Firefox", site: () => "", url: col("url"), username: col("username"), password: col("password"), notes: () => "" };
  }
  if (h[0] === "name" && h[1] === "url" && h[2] === "username" && h[3] === "password") {
    return { format: "Chrome", site: col("name"), url: col("url"), username: col("username"), password: col("password"), notes: col("note", "notes") };
  }
  if (has("title", "password")) {
    return { format: "1Password", site: col("title"), url: col("url", "website"), username: col("username"), password: col("password"), notes: col("notes", "notesplain") };
  }
  if (h.includes("password") && ["name", "site", "title", "url", "website"].some((n) => h.includes(n))) {
    return {
      format: "Generic",
      site: col("site", "name", "title"),
      url: col("url", "website", "login_uri"),
      username: col("username", "user", "login", "email"),
      password: col("password"),
      notes: col("notes", "note", "comment"),
    };
  }
  throw new HttpError(400, "line 1: unknown CSV format – the header row needs a password column and a name, site or url column");
}

function hostOf(url: string): string {
  try {
    return new URL(url.trim()).hostname.replace(/^www\./, "");
  } catch {
    return "";
  }
}

const len = (s: string): number => [...s].length;

export function parseCsv(bytes: Uint8Array): ParsedCsv {
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    throw new HttpError(400, "the file is not UTF-8 text");
  }
  const records = parseRecords(text);
  const header = records.shift();
  if (!header) throw new HttpError(400, "line 1: the file is empty");
  const layout = detect(header.fields);
  const rows: CsvRow[] = [];
  const warnings: string[] = [];
  const warningDetails: MockNotice[] = [];
  let skipped = 0;
  let withoutPassword = 0;
  const skip = (line: number, why: string) => {
    skipped++;
    const message = why === "no password" ? `Line ${line}: skipped, no password` : `line ${line}: ${why} – skipped`;
    warnings.push(message);
    warningDetails.push({ reason: why === "no password" ? "ROW_NO_PASSWORD" : "MOCK_ONLY", data: { line }, message });
  };
  for (const r of records) {
    const reason = layout.reject?.(r.fields) ?? null;
    if (reason !== null) {
      skip(r.line, reason);
      continue;
    }
    const url = layout.url(r.fields).trim();
    const site = layout.site(r.fields).trim() || hostOf(url);
    const username = layout.username(r.fields);
    const password = layout.password(r.fields);
    const notes = layout.notes(r.fields);
    if (password === "") {
      withoutPassword++;
      skip(r.line, "no password");
    }
    else if (site === "") skip(r.line, "no name or URL");
    else if (len(site) > 200 || len(url) > 2000 || len(username) > 200 || len(password) > 4096) skip(r.line, "a field is too long");
    else {
      if (len(notes) > 4000) {
        const message = `Line ${r.line}: notes truncated to 4000 characters`;
        warnings.push(message);
        warningDetails.push({ reason: "ROW_TRUNCATED", data: { line: r.line, what: "notes", max: 4000 }, message });
      }
      rows.push({ line: r.line, site, url, username, password, notes: [...notes].slice(0, 4000).join("") });
    }
  }
  return { format: layout.format, rows, skipped, warnings, warningDetails, withoutPassword };
}
