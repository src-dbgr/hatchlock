import { describe, expect, it } from "vitest";
import type { Entry } from "../api/types";
import { entryPolicySummary, formatDuration, KIND_INFO, KIND_TOOLTIP, lockedMessage, normaliseClasses, policySummary, safeHttpUrl } from "./format";
import { filterEntries } from "./search";

describe("format helpers", () => {
  it("summarises a policy", () => expect(policySummary({ length: 32, classes: "luds" }, 207.7)).toBe("32 chars · luds · 208 bits"));
  it("shows the policy only for generated entries", () => {
    expect(entryPolicySummary({ kind: "GENERATED", policy: { length: 20, classes: "lud" }, entropyBits: 118.2 })).toBe("20 chars · lud · 118 bits");
    expect(entryPolicySummary({ kind: "STORED", policy: null, entropyBits: null })).toBeNull();
  });
  it("explains both entry kinds", () => {
    expect(KIND_INFO.STORED.label).toBe("saved");
    expect(KIND_INFO.GENERATED.label).toBe("generated");
    expect(KIND_TOOLTIP).toContain("saved encrypted in the vault");
    expect(KIND_TOOLTIP).toContain("never saved");
  });
  it("normalises class order", () => expect(normaliseClasses(["s", "l", "d"])).toBe("lds"));
  it("formats the lock message", () => {
    expect(lockedMessage(300)).toBe("Locked (inactive for 5 minutes)");
    expect(lockedMessage(600)).toBe("Locked (inactive for 10 minutes)");
    expect(formatDuration(60)).toBe("1 minute");
    expect(formatDuration(90)).toBe("90 seconds");
  });
  it("allows only http(s) URLs as links", () => {
    expect(safeHttpUrl("https://github.com/login")).toBe("https://github.com/login");
    expect(safeHttpUrl(" http://192.168.1.1 ")).toBe("http://192.168.1.1/");
    expect(safeHttpUrl("javascript:alert(1)")).toBeNull();
    expect(safeHttpUrl("data:text/html,x")).toBeNull();
    expect(safeHttpUrl("github.com")).toBeNull();
    expect(safeHttpUrl("")).toBeNull();
  });
});

describe("filterEntries", () => {
  const e = (site: string, username = "", url = "", notes = ""): Entry => ({
    id: site,
    site,
    url,
    username,
    notes,
    kind: "GENERATED",
    token: "spm1:x",
    policy: { length: 32, classes: "luds" },
    entropyBits: 200,
    historyCount: 0,
    created: "",
    updated: "",
    movedNotes: false,
    entryKind: "login",
    details: null,
  });
  const list = [e("GitHub", "octocat"), e("Bank", "jane", "https://bank.example"), e("Mail", "", "", "recovery codes in safe")];

  it("matches site, username, url and notes case-insensitively", () => {
    expect(filterEntries(list, "github").map((x) => x.site)).toEqual(["GitHub"]);
    expect(filterEntries(list, "JANE").map((x) => x.site)).toEqual(["Bank"]);
    expect(filterEntries(list, "bank.example").map((x) => x.site)).toEqual(["Bank"]);
    expect(filterEntries(list, "safe").map((x) => x.site)).toEqual(["Mail"]);
  });
  it("requires all terms", () => expect(filterEntries(list, "bank octocat")).toEqual([]));
  it("returns everything for a blank query", () => expect(filterEntries(list, "  ")).toHaveLength(3));
});
