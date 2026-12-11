// @vitest-environment jsdom
import { readFileSync, existsSync } from "node:fs";
import { dirname, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { getLanguage, initLanguage, loadedLanguages, setLanguage, t } from ".";

const SRC = resolve(dirname(fileURLToPath(import.meta.url)), "..");

/** Resolves a relative import like the bundler: file, .ts/.tsx, or index.ts(x) of a folder. */
function resolveImport(from: string, spec: string): string | null {
  const base = resolve(dirname(from), spec);
  for (const candidate of [base, `${base}.ts`, `${base}.tsx`, join(base, "index.ts"), join(base, "index.tsx")]) {
    if (existsSync(candidate) && !candidate.endsWith("/") && /\.(ts|tsx)$/.test(candidate)) return candidate;
  }
  return null;
}

/** Every source file the entry point reaches through static value imports (no `import type`, no `import()`). */
function staticGraph(entry: string): Set<string> {
  const seen = new Set<string>();
  const todo = [entry];
  const statement = /^(?:import|export)\s+(?!type\b)(?:[^;]*?\sfrom\s+)?"(\.{1,2}\/[^"]+)"/gm;
  while (todo.length > 0) {
    const file = todo.pop()!;
    if (seen.has(file)) continue;
    seen.add(file);
    for (const m of readFileSync(file, "utf8").matchAll(statement)) {
      const target = resolveImport(file, m[1]!);
      if (target !== null) todo.push(target);
    }
  }
  return seen;
}

describe("lazy catalogs", () => {
  it("keeps the German catalog out of the main chunk: main.tsx reaches it only through a dynamic import", () => {
    const graph = [...staticGraph(join(SRC, "main.tsx"))].map((f) => relative(SRC, f).split(sep).join("/"));
    expect(graph).toContain("i18n/index.ts");
    expect(graph).toContain("i18n/en/index.ts");
    expect(graph.filter((f) => f.startsWith("i18n/de/"))).toEqual([]);
    expect(readFileSync(join(SRC, "i18n/index.ts"), "utf8")).toMatch(/import\("\.\/de"\)/);
  });

  it("loads German only when it is chosen, then switches", async () => {
    expect(loadedLanguages()).toEqual(["en"]);
    expect(t("common.cancel")).toBe("Cancel");
    const switching = setLanguage("de");
    expect(getLanguage()).toBe("en"); // shown until the catalog has arrived
    await switching;
    expect(loadedLanguages()).toEqual(["en", "de"]);
    expect(getLanguage()).toBe("de");
    expect(t("common.cancel")).toBe("Abbrechen");
  });

  it("waits for the saved language before the first render", async () => {
    await setLanguage("en");
    window.localStorage.setItem("hatchlock.language", "de");
    await initLanguage(5000);
    expect(getLanguage()).toBe("de");
  });

  it("the latest choice wins while a catalog is loading", async () => {
    await setLanguage("en");
    const de = setLanguage("de");
    await setLanguage("en");
    await de;
    expect(getLanguage()).toBe("en");
  });
});
