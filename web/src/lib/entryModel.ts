import type { Entry, EntryContent, EntryDetails, EntryField, FieldKind, KindName, ListDetails } from "../api/types";
import { formatDateTime, formatNumber, t, type MessageKey } from "../i18n";

// Entries of vault format 7 (docs/concepts/entry-model-2.md 3): kinds, built-in fields, dates,
// search. Pure functions; the list keeps the server's order otherwise.

/** A message without placeholders. */
const plain = t as (key: MessageKey) => string;

/** A choice with a label in the current language (a getter: it follows a change of the language). */
function labelled<I extends string>(id: I, key: MessageKey): { readonly id: I; readonly label: string } {
  return {
    id,
    get label() {
      return plain(key);
    },
  };
}

export const KINDS: readonly { readonly id: KindName; readonly label: string }[] = [
  labelled("login", "fields.kind.login"),
  labelled("note", "fields.kind.note"),
  labelled("card", "fields.kind.card"),
  labelled("identity", "fields.kind.identity"),
  labelled("other", "fields.kind.other"),
];

/** The kinds that are created without a password (POST /api/entries/kinds); a login is created with one. */
export type FreeKind = Exclude<KindName, "login">;

export function kindLabel(kind: string): string {
  return KINDS.find((k) => k.id === kind)?.label ?? t("fields.kind.newer");
}

export const isKnownKind = (kind: string): kind is KindName => KINDS.some((k) => k.id === kind);

/** Hidden and TOTP values are secrets: never in a response, only on an explicit request. */
export const isSecretKind = (kind: string): boolean => kind === "hidden" || kind === "totp";

export const FIELD_KINDS: readonly { readonly id: FieldKind; readonly label: string }[] = [
  labelled("text", "fields.fieldKind.text"),
  labelled("hidden", "fields.fieldKind.hidden"),
  labelled("totp", "fields.fieldKind.totp"),
  labelled("date", "fields.fieldKind.date"),
];

export interface BuiltInField {
  readonly role: string;
  readonly kind: FieldKind;
  /** In the current language (a getter); a new entry stores its built-in fields with this label. */
  readonly label: string;
  readonly multiline?: boolean;
}

function builtIn(role: string, kind: FieldKind, key: MessageKey, multiline?: boolean): BuiltInField {
  return {
    role,
    kind,
    get label() {
      return plain(key);
    },
    ...(multiline ? { multiline } : {}),
  };
}

/** The built-in fields a kind offers (concept 3.8); ordinary fields with a role. */
export const BUILT_IN: Record<FreeKind, readonly BuiltInField[]> = {
  note: [],
  other: [],
  card: [
    builtIn("card.holder", "text", "fields.builtIn.cardHolder"),
    builtIn("card.number", "hidden", "fields.builtIn.cardNumber"),
    builtIn("card.expiry", "date", "fields.builtIn.cardExpiry"),
    builtIn("card.cvv", "hidden", "fields.builtIn.cardCvv"),
    builtIn("card.pin", "hidden", "fields.builtIn.cardPin"),
    builtIn("card.brand", "text", "fields.builtIn.cardBrand"),
  ],
  identity: [
    builtIn("id.name", "text", "fields.builtIn.idName"),
    builtIn("id.email", "text", "fields.builtIn.idEmail"),
    builtIn("id.phone", "text", "fields.builtIn.idPhone"),
    builtIn("id.address", "text", "fields.builtIn.idAddress", true),
    builtIn("id.company", "text", "fields.builtIn.idCompany"),
    builtIn("id.birthdate", "date", "fields.builtIn.idBirthdate"),
    builtIn("id.document", "hidden", "fields.builtIn.idDocument"),
  ],
};

/** The role of the body of a secret note: a hidden field of up to 16 000 bytes of UTF-8 (concept 3.8, 4). */
export const NOTE_BODY = "note.body";
export const NOTE_BODY_BYTES = 16_000;
/** Notes (and a note unmarked as secret) have at most 4 000 UTF-16 code units. */
export const utf8Length = (text: string): number => new TextEncoder().encode(text).length;

/** The body field of a secret note, if the entry is one. */
export const noteBody = (d: EntryDetails): EntryField | null => d.fields.find((f) => f.role === NOTE_BODY && f.kind === "hidden") ?? null;

/** What a read-only entry (written by a newer Hatchlock) says on its disabled buttons, in the current language. */
export const entryReadOnlyHint = (): string => t("fields.readOnlyHint");


export const LIMITS = { title: 200, url: 2000, urls: 20, notes: 4000, tags: 20, tag: 50, fields: 50, label: 100, text: 1000, hidden: 4096 } as const;

/**
 * The details of an entry. A vault without kinds sends none: its entries are logins, made up here
 * from the login fields.
 */
export function detailsOf(entry: Entry): EntryDetails {
  if (entry.details) return { ...entry.details, id: entry.id, title: entry.site, username: entry.username, notes: entry.notes, created: entry.created, updated: entry.updated };
  return {
    id: entry.id,
    kind: "login",
    title: entry.site,
    username: entry.username,
    urls: entry.url === "" ? [] : [entry.url],
    notes: entry.notes,
    fields: [],
    tags: [],
    favorite: false,
    expires: null,
    reprompt: false,
    hasPassword: true,
    readOnly: false,
    trashed: null,
    rev: 0,
    created: entry.created,
    updated: entry.updated,
  };
}

/** The details as the list carries them (GET /api/entries): without what the entry has already. */
export function listDetails(d: EntryDetails): ListDetails {
  const { id: _id, title: _title, username: _username, notes: _notes, created: _created, updated: _updated, ...rest } = d;
  return rest;
}

/** A new entry of the list from the details the server answered (an entry without a password). */
export function entryFromDetails(d: EntryDetails): Entry {
  return {
    id: d.id,
    site: d.title,
    url: d.urls[0] ?? "",
    username: d.username,
    notes: d.notes,
    kind: "STORED",
    token: null,
    policy: null,
    entropyBits: null,
    historyCount: 0,
    created: d.created,
    updated: d.updated,
    entryKind: d.kind,
    details: listDetails(d),
  };
}

/** The entry of the list with changed details (content or fields); password and history stay. */
export function withDetails(entry: Entry, d: EntryDetails): Entry {
  return { ...entry, site: d.title, url: d.urls[0] ?? "", username: d.username, notes: d.notes, updated: d.updated, entryKind: d.kind, details: listDetails(d) };
}

/** What an edit of a field began with, as the server compares it (`was`); the hint follows from the rest. */
export const fieldState = ({ kind, label, role, value, secretId }: EntryField) => ({ kind, label, role, value, secretId: secretId ?? null });

/** Whether two versions of a field are the same, its hidden or TOTP value included. */
export const sameField = (a: EntryField, b: EntryField): boolean => a.id === b.id && JSON.stringify(fieldState(a)) === JSON.stringify(fieldState(b));

/** "4242" for a card whose number has a hint (the setting is on), else null. */
export function cardHint(details: EntryDetails): string | null {
  const number = details.fields.find((f) => f.role === "card.number" && f.kind === "hidden");
  return number?.hint ? number.hint : null;
}

const DATE = /^(\d{4})-(\d{2})(?:-(\d{2}))?$/;

/** YYYY-MM-DD or YYYY-MM, a real day (or month), year 0001 to 9999 (concept 3.7). */
export function validDate(value: string): boolean {
  const m = DATE.exec(value);
  if (!m) return false;
  const year = Number(m[1]);
  const month = Number(m[2]);
  if (year < 1 || month < 1 || month > 12) return false;
  if (m[3] === undefined) return true;
  const day = Number(m[3]);
  return day >= 1 && day <= new Date(Date.UTC(year, month, 0)).getUTCDate();
}

/**
 * A typed date as the format stores it: YYYY-MM-DD and YYYY-MM as they are, and the way cards
 * print it, MM/YY or MM/YYYY, as YYYY-MM. Null if it is none of these or no real date.
 */
export function parseDateInput(text: string): string | null {
  const typed = text.trim();
  const card = /^(\d{1,2})\s*\/\s*(\d{2}|\d{4})$/.exec(typed);
  const value = card ? `${card[2]!.length === 2 ? `20${card[2]}` : card[2]}-${card[1]!.padStart(2, "0")}` : typed;
  return validDate(value) ? value : null;
}


/** A date value as the user reads it ("March 2029", "1 Apr 1990"); the text itself if it is no date. */
export function formatDateValue(value: string): string {
  const m = DATE.exec(value);
  if (!m || !validDate(value)) return value;
  const date = new Date(Date.UTC(Number(m[1]), Number(m[2]) - 1, m[3] === undefined ? 1 : Number(m[3])));
  date.setUTCFullYear(Number(m[1])); // years below 100
  return formatDateTime(date, m[3] === undefined ? { month: "long", year: "numeric", timeZone: "UTC" } : { dateStyle: "medium", timeZone: "UTC" });
}

/** Days within which an expiry counts as "soon". */
export const EXPIRES_SOON_DAYS = 30;

/**
 * The last day an expiry date covers, as a local calendar date (no time zone in the format): a
 * month means its last day.
 */
function lastDay(expires: string): Date | null {
  const m = DATE.exec(expires);
  if (!m || !validDate(expires)) return null;
  const year = Number(m[1]);
  const month = Number(m[2]);
  const date = m[3] === undefined ? new Date(year, month, 0) : new Date(year, month - 1, Number(m[3]));
  date.setFullYear(year, date.getMonth(), date.getDate());
  return date;
}

export type ExpiryState = "expired" | "soon" | null;

/** Expired after its last day; "soon" within EXPIRES_SOON_DAYS before. */
export function expiryState(expires: string | null, now: Date = new Date()): ExpiryState {
  if (expires === null) return null;
  const last = lastDay(expires);
  if (last === null) return null;
  const today = new Date(now.getFullYear(), now.getMonth(), now.getDate());
  const days = Math.round((last.getTime() - today.getTime()) / 86_400_000);
  if (days < 0) return "expired";
  return days <= EXPIRES_SOON_DAYS ? "soon" : null;
}

/** Orders by expiry, earliest first. */
export function compareExpiry(a: string | null, b: string | null): number {
  return (lastDay(a ?? "")?.getTime() ?? Infinity) - (lastDay(b ?? "")?.getTime() ?? Infinity);
}

const oneDecimal = { minimumFractionDigits: 1, maximumFractionDigits: 1 } as const;

/** "512 bytes", "17.5 KiB", "1.0 MiB" (in the current language: "17,5 KiB") */
export function formatSize(bytes: number): string {
  if (bytes < 1024) return t("fields.size.bytes", { count: bytes, n: String(bytes) });
  if (bytes < 1024 * 1024) return `${formatNumber(bytes / 1024, oneDecimal)} KiB`;
  return `${formatNumber(bytes / (1024 * 1024), oneDecimal)} MiB`;
}

/**
 * What the search looks at: title, username, websites, tags, notes and the values of text fields.
 * Never a hidden value (the list has none) and never a date or a hint.
 */
export function searchText(entry: Entry): string {
  const d = detailsOf(entry);
  const texts = d.fields.filter((f) => f.kind === "text" && f.value).map((f) => f.value);
  return [d.title, d.username, ...d.urls, ...d.tags, d.notes, ...texts].join("\n").toLocaleLowerCase();
}

/**
 * Tags as typed, separated by commas (a tag has none): trimmed, NFC, each once (case-insensitive),
 * empty ones left out. `problem` names the first rule broken (concept 3.6).
 */
export function parseTags(text: string): { tags: string[]; problem: string | null } {
  const tags: string[] = [];
  const seen = new Set<string>();
  for (const raw of text.split(",")) {
    const tag = raw.trim().normalize("NFC");
    if (tag === "" || seen.has(tag.toLowerCase())) continue;
    seen.add(tag.toLowerCase());
    tags.push(tag);
  }
  if (tags.some((tag) => tag.length > LIMITS.tag)) return { tags, problem: t("fields.tags.tooLong", { max: LIMITS.tag }) };
  if (tags.some((tag) => /[\p{Cc}\p{Cf}]/u.test(tag))) return { tags, problem: t("fields.tags.control") };
  if (tags.length > LIMITS.tags) return { tags, problem: t("fields.tags.tooMany", { max: LIMITS.tags }) };
  return { tags, problem: null };
}

/** Every tag of the entries with the number of entries that have it, by name. */
export function allTags(entries: readonly Entry[]): { tag: string; count: number }[] {
  const counts = new Map<string, { tag: string; count: number }>();
  for (const e of entries) {
    for (const tag of e.details?.tags ?? []) {
      const key = tag.toLowerCase();
      const item = counts.get(key) ?? { tag, count: 0 };
      item.count++;
      counts.set(key, item);
    }
  }
  return [...counts.values()].sort((a, b) => a.tag.localeCompare(b.tag, undefined, { sensitivity: "base" }));
}

export const hasTag = (entry: Entry, tag: string): boolean => (entry.details?.tags ?? []).some((own) => own.toLowerCase() === tag.toLowerCase());

export const isFavorite = (entry: Entry): boolean => entry.details?.favorite === true;

/** Favourites first, then by title and username. */
export function compareFavoritesFirst(a: Entry, b: Entry): number {
  return Number(isFavorite(b)) - Number(isFavorite(a)) || a.site.localeCompare(b.site) || a.username.localeCompare(b.username);
}

/** The content of an entry as PUT …/content takes it, keeping the re-prompt flag. */
export function contentOf(d: EntryDetails): EntryContent {
  return { kind: d.kind, title: d.title, username: d.username, urls: d.urls, notes: d.notes, tags: d.tags, favorite: d.favorite, expires: d.expires, reprompt: null };
}

/** The fields shown as values: every field but those of a later kind still shows its label. */
export const fieldLabel = (field: EntryField): string => field.label.trim() || FIELD_KINDS.find((k) => k.id === field.kind)?.label || t("fields.fieldKind.fallback");
