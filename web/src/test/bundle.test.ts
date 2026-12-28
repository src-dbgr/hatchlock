import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { build, type Rolldown } from "vite";
import { beforeAll, describe, expect, it, vi } from "vitest";

/**
 * No code may come from the network after the page has loaded: once the app has stopped, another
 * program may answer at the tab's address, and a script loaded late would run in the open tab
 * without any page proof (lib/instanceProof). So the build is one script, whatever the sources
 * import dynamically. This builds the real app with its real config (nothing is written).
 *
 * If this fails: keep `codeSplitting: false` in vite.config.ts, and import() only literal paths,
 * which the bundler can inline.
 */
describe("the built app", () => {
  let files: (Rolldown.OutputChunk | Rolldown.OutputAsset)[];

  beforeAll(async () => {
    const root = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
    vi.stubEnv("NODE_ENV", "production"); // vitest sets "test", which would build React's development version
    const result = await build({ root, configFile: resolve(root, "vite.config.ts"), logLevel: "silent", build: { write: false } });
    files = (Array.isArray(result) ? result : [result as Rolldown.RolldownOutput]).flatMap((r) => r.output);
    vi.unstubAllEnvs();
  }, 60_000);

  it("is one script that loads no other", () => {
    const scripts = files.filter((f) => /\.m?js$/.test(f.fileName));
    expect(scripts).toHaveLength(1);
    const [script] = scripts;
    if (script?.type !== "chunk") throw new Error("the script is not a chunk");
    expect(script.isEntry).toBe(true);
    expect(script.imports).toEqual([]);
    expect(script.dynamicImports).toEqual([]);
    // what the bundler could not resolve stays in the code as it is
    expect(script.code.match(/.{0,40}(?<![\w$.])import\s*\(.{0,40}/g) ?? []).toEqual([]);
    expect(script.code.match(/.{0,40}(?:\bimportScripts\b|\bnew (?:Shared)?Worker\b|\bserviceWorker\b).{0,40}/g) ?? []).toEqual([]);
  });

  it("the page names that script and one stylesheet, and preloads nothing", () => {
    const html = files.find((f) => f.fileName === "index.html");
    if (html?.type !== "asset") throw new Error("no index.html");
    const page = String(html.source);
    expect(page.match(/<script\b[^>]*>/gi)).toHaveLength(1);
    expect(page.match(/<link\b[^>]*rel="?(?:stylesheet|preload|modulepreload|prefetch)[^>]*>/gi)).toHaveLength(1);
  });

  it("the stylesheet loads nothing from the address", () => {
    const styles = files.filter((f) => f.fileName.endsWith(".css"));
    expect(styles).toHaveLength(1);
    const css = String((styles[0] as Rolldown.OutputAsset).source);
    expect(css).not.toMatch(/@import/);
    expect((css.match(/url\(\s*["']?.{0,10}/g) ?? []).filter((u) => !/url\(\s*["']?data:/.test(u))).toEqual([]);
  });
});
