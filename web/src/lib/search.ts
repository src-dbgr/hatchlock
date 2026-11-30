import type { Entry } from "../api/types";

/** Client-side filter: every whitespace-separated term must occur in site, username, url or notes. */
export function filterEntries(entries: readonly Entry[], query: string): Entry[] {
  const terms = query.toLocaleLowerCase().split(/\s+/u).filter(Boolean);
  if (terms.length === 0) return [...entries];
  return entries.filter((e) => {
    const haystack = `${e.site}\n${e.username}\n${e.url}\n${e.notes}`.toLocaleLowerCase();
    return terms.every((t) => haystack.includes(t));
  });
}

export function compareEntries(a: Entry, b: Entry): number {
  return a.site.localeCompare(b.site) || a.username.localeCompare(b.username);
}
