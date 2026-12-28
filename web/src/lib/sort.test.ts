// @vitest-environment jsdom
import { afterEach, describe, expect, it } from "vitest";
import type { Entry } from "../api/types";
import { DEFAULT_SORT, entryComparator, saveSort, savedSort, SORT_KEY, type SortOrder } from "./sort";

function entry(site: string, created = "2026-01-01T00:00:00Z", updated = created, favorite = false, username = ""): Entry {
  return {
    id: site,
    site,
    url: "",
    username,
    notes: "",
    kind: "STORED",
    token: null,
    policy: null,
    entropyBits: null,
    historyCount: 0,
    created,
    updated,
    entryKind: "login",
    details: { kind: "login", urls: [], fields: [], tags: [], favorite, expires: null, reprompt: false, readOnly: false, attachments: [] } as unknown as Entry["details"],
  };
}

const sorted = (entries: Entry[], order: SortOrder, locale = "en") => [...entries].sort(entryComparator(order, locale)).map((e) => e.site);

describe("entry order", () => {
  afterEach(() => window.localStorage.clear());

  it("sorts names as people do: numbers by value, umlauts with their letter, case ignored", () => {
    const names = ["Bank 10", "bank 2", "Zoo", "Ärzte", "Apotheke", "Bank 1"].map((n) => entry(n));
    for (const locale of ["de", "en"]) {
      expect(sorted(names, "name", locale)).toEqual(["Apotheke", "Ärzte", "Bank 1", "bank 2", "Bank 10", "Zoo"]);
      expect(sorted(names, "-name", locale)).toEqual(["Zoo", "Bank 10", "bank 2", "Bank 1", "Ärzte", "Apotheke"]);
    }
  });

  it("sorts by creation and by last change, newest or oldest first, names breaking ties", () => {
    const a = entry("a", "2026-01-01T00:00:00Z", "2026-06-01T00:00:00Z");
    const b = entry("b", "2026-02-01T00:00:00Z", "2026-03-01T00:00:00Z");
    const c = entry("c", "2026-02-01T00:00:00Z", "2026-04-01T00:00:00Z");
    expect(sorted([a, b, c], "-created")).toEqual(["b", "c", "a"]);
    expect(sorted([a, b, c], "created")).toEqual(["a", "b", "c"]);
    expect(sorted([a, b, c], "-changed")).toEqual(["a", "c", "b"]);
    expect(sorted([a, b, c], "changed")).toEqual(["b", "c", "a"]);
  });

  it("keeps favourites first in every order", () => {
    const old = entry("old", "2020-01-01T00:00:00Z", "2020-01-01T00:00:00Z", true);
    const z = entry("z", "2026-01-01T00:00:00Z");
    const a = entry("a", "2025-01-01T00:00:00Z");
    expect(sorted([z, a, old], "name")).toEqual(["old", "a", "z"]);
    expect(sorted([z, a, old], "-name")).toEqual(["old", "z", "a"]);
    expect(sorted([z, a, old], "-created")).toEqual(["old", "z", "a"]);
  });

  it("remembers the choice in this browser, ignoring an unknown value", () => {
    expect(savedSort()).toBe(DEFAULT_SORT);
    saveSort("-changed");
    expect(window.localStorage.getItem(SORT_KEY)).toBe("-changed");
    expect(savedSort()).toBe("-changed");
    saveSort(DEFAULT_SORT);
    expect(window.localStorage.getItem(SORT_KEY)).toBeNull();
    window.localStorage.setItem(SORT_KEY, "lastUsed");
    expect(savedSort()).toBe(DEFAULT_SORT);
  });
});
