import type { Entry, EntryFields } from "../api/types";
import { countCodePoints } from "./text";

/** Field limits from docs/API.md (characters = Unicode code points, like the server). */
export const FIELD_LIMITS = { site: 200, url: 2000, username: 200, notes: 4000 } as const;
export const MAX_STORED_PASSWORD = 4096;

const LABELS: Record<keyof EntryFields, string> = { site: "Site", url: "URL", username: "Username", notes: "Notes" };

/** Fields as they are sent: site and URL trimmed, username and notes as typed. */
export function trimmedFields(f: EntryFields): EntryFields {
  return { site: f.site.trim(), url: f.url.trim(), username: f.username, notes: f.notes };
}

/** First problem with the (trimmed) fields, or null. */
export function entryFieldsProblem(fields: EntryFields): string | null {
  const f = trimmedFields(fields);
  if (f.site === "") return "Enter a site name.";
  for (const key of ["site", "url", "username", "notes"] as const) {
    const max = FIELD_LIMITS[key];
    if (countCodePoints(f[key]) > max) return `${LABELS[key]} can have at most ${max.toLocaleString()} characters.`;
  }
  return null;
}

/** Problem with an entered existing password, or null. */
export function storedPasswordProblem(password: string): string | null {
  if (password === "") return "Enter the password.";
  if (countCodePoints(password) > MAX_STORED_PASSWORD) return `At most ${MAX_STORED_PASSWORD} characters.`;
  return null;
}

/**
 * An entry with the same site and username, case-insensitive (the server's duplicate
 * rule for the CSV import), or null.
 */
export function findDuplicate(entries: readonly Entry[], fields: Pick<EntryFields, "site" | "username">, exceptId?: string): Entry | null {
  const site = fields.site.trim().toLowerCase();
  const username = fields.username.toLowerCase();
  if (site === "") return null;
  return entries.find((e) => e.id !== exceptId && e.site.toLowerCase() === site && e.username.toLowerCase() === username) ?? null;
}
