import type { Entry, EntryFields } from "../api/types";
import { t } from "../i18n";
/**
 * Field limits from docs/API.md. The server counts characters as UTF-16 code units (Java
 * String.length), so do the helpers here (JS string .length) and the inputs' maxLength:
 * an emoji outside the BMP counts twice on both sides.
 */
export const FIELD_LIMITS = { site: 200, url: 2000, username: 200, notes: 4000 } as const;
export const MAX_STORED_PASSWORD = 4096;

const LABELS = {
  site: "entries.field.site",
  url: "entries.field.url",
  username: "entries.field.username",
  notes: "entries.field.notes",
} as const satisfies Record<keyof EntryFields, string>;

/** The label of a descriptive field in the current language. */
export const entryFieldLabel = (key: keyof EntryFields): string => t(LABELS[key]);

/** Fields as they are sent and as the server stores them: site, URL and username trimmed, notes as typed. */
export function trimmedFields(f: EntryFields): EntryFields {
  return { site: f.site.trim(), url: f.url.trim(), username: f.username.trim(), notes: f.notes };
}

/** First problem with the (trimmed) fields, or null. */
export function entryFieldsProblem(fields: EntryFields): string | null {
  const f = trimmedFields(fields);
  if (f.site === "") return t("entries.problem.siteMissing");
  for (const key of ["site", "url", "username", "notes"] as const) {
    const max = FIELD_LIMITS[key];
    if (f[key].length > max) return t("entries.problem.tooLong", { field: entryFieldLabel(key), max });
  }
  return null;
}

/** Problem with an entered existing password, or null. */
export function storedPasswordProblem(password: string): string | null {
  if (password === "") return t("entries.problem.passwordMissing");
  if (password.length > MAX_STORED_PASSWORD) return t("entries.problem.passwordTooLong", { max: String(MAX_STORED_PASSWORD) });
  return null;
}

/**
 * An entry with the same site and username, case-insensitive and ignoring surrounding
 * whitespace (the server stores both trimmed), or null: the warning when an entry is added or
 * edited. The CSV import's rule is broader (same site and username, or same username at the
 * same web address; docs/API.md).
 */
export function findDuplicate(entries: readonly Entry[], fields: Pick<EntryFields, "site" | "username">, exceptId?: string): Entry | null {
  const site = fields.site.trim().toLowerCase();
  const username = fields.username.trim().toLowerCase();
  if (site === "") return null;
  return entries.find((e) => e.id !== exceptId && (e.entryKind ?? "login") === "login" && e.site.toLowerCase() === site && e.username.toLowerCase() === username) ?? null;
}

/** Key of the site/username pair that findDuplicate compares. */
export const duplicateKey = (f: Pick<EntryFields, "site" | "username">): string =>
  `${f.site.trim().toLowerCase()}\n${f.username.trim().toLowerCase()}`;
