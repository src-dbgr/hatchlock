import type { Entry } from "../api/types";
import { isFavorite } from "./entryModel";

/**
 * The orders of the entry list: by name (A–Z, Z–A), by creation and by last change (newest or
 * oldest first). Favourites always come first; the order applies within the favourites and within
 * the rest. There is no "last used": recording every copy would write the vault each time.
 */
export const SORT_ORDERS = ["name", "-name", "-created", "created", "-changed", "changed"] as const;
export type SortOrder = (typeof SORT_ORDERS)[number];
export const DEFAULT_SORT: SortOrder = "name";

/** The choice of this browser (localStorage; an order is not a secret). */
export const SORT_KEY = "hatchlock.sort";

export function savedSort(): SortOrder {
  try {
    const saved = window.localStorage.getItem(SORT_KEY);
    return (SORT_ORDERS as readonly string[]).includes(saved ?? "") ? (saved as SortOrder) : DEFAULT_SORT;
  } catch {
    return DEFAULT_SORT;
  }
}

export function saveSort(order: SortOrder): void {
  try {
    if (order === DEFAULT_SORT) window.localStorage.removeItem(SORT_KEY);
    else window.localStorage.setItem(SORT_KEY, order);
  } catch {
    // storage unavailable: the choice lasts until the page is left
  }
}

/**
 * Names as people sort them in the language of the UI: "Ärzte" with the A, "Bank 2" before
 * "Bank 10", case ignored (ties fall back to the exact spelling).
 */
export function nameCollator(locale: string): Intl.Collator {
  return new Intl.Collator(locale, { numeric: true, sensitivity: "base" });
}

const time = (iso: string): number => {
  const ms = Date.parse(iso);
  return Number.isNaN(ms) ? 0 : ms;
};

/** A comparator for `order`: favourites first, then the order, then title, username and id (stable). */
export function entryComparator(order: SortOrder, locale: string): (a: Entry, b: Entry) => number {
  const collator = nameCollator(locale);
  const byName = (a: Entry, b: Entry) =>
    collator.compare(a.site, b.site) || collator.compare(a.username, b.username) || (a.site < b.site ? -1 : a.site > b.site ? 1 : 0);
  const key = (a: Entry, b: Entry): number => {
    switch (order) {
      case "name":
        return byName(a, b);
      case "-name":
        return byName(b, a);
      case "created":
        return time(a.created) - time(b.created);
      case "-created":
        return time(b.created) - time(a.created);
      case "changed":
        return time(a.updated) - time(b.updated);
      case "-changed":
        return time(b.updated) - time(a.updated);
    }
  };
  return (a, b) => Number(isFavorite(b)) - Number(isFavorite(a)) || key(a, b) || byName(a, b) || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0);
}
