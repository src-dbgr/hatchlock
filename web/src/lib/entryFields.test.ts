import { describe, expect, it } from "vitest";
import type { Entry } from "../api/types";
import { duplicateKey, entryFieldsProblem, findDuplicate, MAX_STORED_PASSWORD, storedPasswordProblem, trimmedFields } from "./entryFields";

const fields = { site: "x", url: "", username: "", notes: "" };

describe("entry field limits count UTF-16 code units, like the server (Java String.length)", () => {
  it("counts an emoji outside the BMP twice", () => {
    expect(entryFieldsProblem({ ...fields, username: "🔑".repeat(100) })).toBeNull(); // 200 units
    expect(entryFieldsProblem({ ...fields, username: `${"🔑".repeat(100)}a` })).toBe("Username can have at most 200 characters.");
    expect(entryFieldsProblem({ ...fields, site: "🔑".repeat(101) })).toBe("Site can have at most 200 characters.");
  });

  it("checks the stored password length the same way", () => {
    expect(storedPasswordProblem("🔑".repeat(MAX_STORED_PASSWORD / 2))).toBeNull();
    expect(storedPasswordProblem(`${"🔑".repeat(MAX_STORED_PASSWORD / 2)}a`)).toBe(`At most ${MAX_STORED_PASSWORD} characters.`);
  });
});

describe("username trimming", () => {
  it("sends the username trimmed, as the server stores it; notes stay as typed", () => {
    expect(trimmedFields({ site: " a ", url: " u ", username: "  me  ", notes: " n " })).toEqual({ site: "a", url: "u", username: "me", notes: " n " });
  });

  it("finds a duplicate regardless of case and surrounding whitespace", () => {
    const entry = { id: "1", site: "github.com", username: "octocat" } as Entry;
    expect(findDuplicate([entry], { site: " GitHub.com ", username: " OctoCat  " })).toBe(entry);
    expect(findDuplicate([entry], { site: "github.com", username: "octocat2" })).toBeNull();
    expect(findDuplicate([entry], { site: "github.com", username: " octocat" }, "1")).toBeNull();
    expect(duplicateKey({ site: " A ", username: " B " })).toBe(duplicateKey({ site: "a", username: "b" }));
  });
});
