import { describe, expect, it } from "vitest";
import { detectLanguage, LANGUAGES, t } from ".";
import { de } from "./de";
import { en as enCatalog, enParts } from "./en";
import type { Message } from "./types";

const PLACEHOLDER = /\{(\w+)\}/g;

function texts(message: Message): string[] {
  return typeof message === "string" ? [message] : [message.one, message.other];
}

function placeholders(message: Message): string[] {
  const names = new Set<string>();
  for (const text of texts(message)) for (const m of text.matchAll(PLACEHOLDER)) names.add(m[1]!);
  if (typeof message !== "string") names.add("count");
  return [...names].sort();
}

const catalogs: Record<(typeof LANGUAGES)[number], Record<string, Message>> = { en: enCatalog, de };

describe("message catalogs", () => {
  const en = catalogs.en;

  it("have exactly the same keys in every language", () => {
    for (const language of LANGUAGES) {
      expect(Object.keys(catalogs[language]).sort(), language).toEqual(Object.keys(en).sort());
    }
  });

  it("have no empty texts", () => {
    for (const language of LANGUAGES) {
      for (const [key, message] of Object.entries(catalogs[language])) {
        for (const text of texts(message)) expect(text.trim(), `${language} ${key}`).not.toBe("");
      }
    }
  });

  it("use the same placeholders and the same message shape in every language", () => {
    for (const language of LANGUAGES) {
      for (const [key, message] of Object.entries(catalogs[language])) {
        const source = en[key]!;
        expect(typeof message, `${language} ${key}`).toBe(typeof source);
        expect(placeholders(message), `${language} ${key}`).toEqual(placeholders(source));
      }
    }
  });

  it("have parts with keys that do not overlap", () => {
    const sizes = Object.values(enParts).reduce<number>((n, part) => n + Object.keys(part).length, 0);
    expect(sizes).toBe(Object.keys(en).length);
  });

  it("write German with Swiss spelling (ss, never ß)", () => {
    for (const [key, message] of Object.entries(catalogs.de)) {
      for (const text of texts(message)) expect(text, key).not.toContain("ß");
    }
  });
});

describe("language detection", () => {
  it("takes the first browser language with a catalog", () => {
    expect(detectLanguage(["de-CH", "en"])).toBe("de");
    expect(detectLanguage(["fr-CH", "de"])).toBe("de");
    expect(detectLanguage(["fr", "it"])).toBe("en");
    expect(detectLanguage([])).toBe("en");
  });

  it("fills in placeholders", () => {
    expect(t("language.auto", { language: "English" })).toBe("Browser language (English)");
  });
});
