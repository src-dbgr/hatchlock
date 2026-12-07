import type { Entry } from "../api/types";
import { searchText } from "./entryModel";

/**
 * Client-side filter: every whitespace-separated term must occur in the title, username, a
 * website, a tag, the notes or the value of a text field (never in a hidden value).
 */
export function filterEntries(entries: readonly Entry[], query: string): Entry[] {
  const terms = query.toLocaleLowerCase().split(/\s+/u).filter(Boolean);
  if (terms.length === 0) return [...entries];
  return entries.filter((e) => {
    const haystack = searchText(e);
    return terms.every((t) => haystack.includes(t));
  });
}

export function compareEntries(a: Entry, b: Entry): number {
  return a.site.localeCompare(b.site) || a.username.localeCompare(b.username);
}
