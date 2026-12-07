import { describe, expect, it } from "vitest";
import type { Entry, EntryDetails } from "../api/types";
import { allTags, cardHint, compareExpiry, compareFavoritesFirst, detailsOf, expiryState, formatSize, parseDateInput, parseTags, searchText, validDate } from "./entryModel";

const details = (over: Partial<EntryDetails> = {}): EntryDetails => ({
  id: "1",
  kind: "card",
  title: "Visa",
  username: "",
  urls: ["https://bank.example"],
  notes: "",
  fields: [],
  tags: [],
  favorite: false,
  expires: null,
  reprompt: false,
  hasPassword: false,
  readOnly: false,
  trashed: null,
  rev: 1,
  created: "",
  updated: "",
  ...over,
});

const entry = (d: EntryDetails | null): Entry => ({
  id: "1",
  site: "Visa",
  url: "https://login.example",
  username: "jane",
  notes: "n",
  kind: "STORED",
  token: null,
  policy: null,
  entropyBits: null,
  historyCount: 0,
  created: "",
  updated: "",
  movedNotes: false,
  entryKind: d?.kind ?? "login",
  details: d,
});

describe("dates", () => {
  it("accepts YYYY-MM-DD and YYYY-MM of real days only", () => {
    expect(validDate("2029-03")).toBe(true);
    expect(validDate("2024-02-29")).toBe(true);
    expect(validDate("2023-02-29")).toBe(false);
    expect(validDate("2029-13")).toBe(false);
    expect(validDate("0000-01")).toBe(false);
    expect(validDate("29-03")).toBe(false);
  });

  it("reads the card form MM/YY and MM/YYYY as YYYY-MM", () => {
    expect(parseDateInput("03/29")).toBe("2029-03");
    expect(parseDateInput(" 3/2031 ")).toBe("2031-03");
    expect(parseDateInput("2029-03-31")).toBe("2029-03-31");
    expect(parseDateInput("13/29")).toBeNull();
    expect(parseDateInput("soon")).toBeNull();
  });

  it("expires at the end of the month or day; soon is within 30 days", () => {
    const now = new Date(2026, 11, 7); // 7 December 2026, local
    expect(expiryState("2026-12", now)).toBe("soon");
    expect(expiryState("2026-11", now)).toBe("expired");
    expect(expiryState("2026-12-06", now)).toBe("expired");
    expect(expiryState("2026-12-07", now)).toBe("soon");
    expect(expiryState("2027-01-06", now)).toBe("soon");
    expect(expiryState("2027-01-07", now)).toBeNull();
    expect(expiryState(null, now)).toBeNull();
    expect(["2027-01", "2026-12-20", null].sort(compareExpiry)).toEqual(["2026-12-20", "2027-01", null]);
  });
});

describe("entries", () => {
  it("makes logins of a vault without kinds", () => {
    expect(detailsOf(entry(null))).toMatchObject({ kind: "login", title: "Visa", username: "jane", urls: ["https://login.example"], hasPassword: true });
  });

  it("shows the card number hint only when the server sends one", () => {
    const number = { id: "f", kind: "hidden", label: "Number", role: "card.number", value: null, hint: "4242", known: true };
    expect(cardHint(details({ fields: [number] }))).toBe("4242");
    expect(cardHint(details({ fields: [{ ...number, hint: "" }] }))).toBeNull();
  });

  it("searches text values and tags, never hidden or date fields", () => {
    const d = details({
      tags: ["Bank"],
      fields: [
        { id: "a", kind: "text", label: "Holder", role: "card.holder", value: "Jane Roe", hint: null, known: true },
        { id: "b", kind: "date", label: "Expiry", role: "card.expiry", value: "2029-03", hint: null, known: true },
        { id: "c", kind: "hidden", label: "PIN", role: "card.pin", value: null, hint: "", known: true },
      ],
    });
    const haystack = searchText(entry(d));
    expect(haystack).toContain("jane roe");
    expect(haystack).toContain("bank");
    expect(haystack).toContain("bank.example");
    expect(haystack).not.toContain("2029");
  });

  it("parses tags: trimmed, NFC, each once ignoring case, within the limits", () => {
    expect(parseTags(" Bank, bank ,, café ")).toEqual({ tags: ["Bank", "café"], problem: null });
    expect(parseTags("x".repeat(51)).problem).toBe("A tag can have at most 50 characters.");
    expect(parseTags(Array.from({ length: 21 }, (_, i) => `t${i}`).join(",")).problem).toBe("An entry can have at most 20 tags.");
  });

  it("counts tags across entries and puts favourites first", () => {
    const a = entry(details({ id: "a", title: "B", tags: ["Bank", "work"], favorite: false }));
    const b = { ...entry(details({ id: "b", tags: ["bank"], favorite: true })), id: "b", site: "Z" };
    expect(allTags([a, b])).toEqual([
      { tag: "Bank", count: 2 },
      { tag: "work", count: 1 },
    ]);
    expect([a, b].sort(compareFavoritesFirst).map((e) => e.id)).toEqual(["b", "1"]);
  });

  it("formats sizes in binary units", () => {
    expect(formatSize(1)).toBe("1 byte");
    expect(formatSize(1023)).toBe("1023 bytes");
    expect(formatSize(17_920)).toBe("17.5 KiB");
    expect(formatSize(1024 * 1024)).toBe("1.0 MiB");
  });
});
