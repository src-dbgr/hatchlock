import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

/**
 * Colour contrast of the design tokens in base.css, light and dark (WCAG 2.2 1.4.3 and 1.4.11). The
 * component tests run in jsdom without style sheets, so contrast is checked here, on the tokens every
 * rule uses. A new token pair that carries text or marks a control belongs in the lists below.
 */
const css = readFileSync(new URL("./base.css", import.meta.url), "utf8");

function tokens(block: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const m of block.matchAll(/--([a-z-]+):\s*(#[0-9a-f]{6})\s*;/gi)) out[m[1]!] = m[2]!.toLowerCase();
  return out;
}

const light = tokens(css.slice(css.indexOf(":root {"), css.indexOf("}", css.indexOf(":root {"))));
const darkStart = css.indexOf("@media (prefers-color-scheme: dark)");
const dark = { ...light, ...tokens(css.slice(darkStart, css.indexOf("}", darkStart))) };

function luminance(hex: string): number {
  const [r, g, b] = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255).map((c) => (c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4));
  return 0.2126 * r! + 0.7152 * g! + 0.0722 * b!;
}

export function contrast(a: string, b: string): number {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (hi! + 0.05) / (lo! + 0.05);
}

const SURFACES = ["bg", "bg-elevated", "bg-sunken", "bg-hover"];

/** Text (4.5:1): foreground token, the surfaces it is shown on. */
const TEXT: [string, string[]][] = [
  ["text", SURFACES],
  ["text-muted", [...SURFACES, "accent-soft"]],
  ["text-faint", SURFACES],
  ["accent", ["bg", "bg-elevated", "bg-sunken", "accent-soft"]],
  ["accent-text", ["accent", "accent-hover"]],
  ["accent-soft-text", ["accent-soft"]],
  ["success", ["bg-elevated", "success-soft"]],
  ["warning", ["bg-elevated", "warning-soft"]],
  ["danger", ["bg", "bg-elevated", "danger-soft"]],
];

/** Controls and focus (3:1): the boundary of inputs, the focus ring, filled controls. */
const UI: [string, string[]][] = [
  ["border-input", ["bg", "bg-elevated"]],
  ["focus", [...SURFACES, "accent-soft"]],
  ["accent", SURFACES],
  ["danger", SURFACES],
];

describe.each([
  ["light", light],
  ["dark", dark],
])("contrast, %s theme", (_name, theme) => {
  it.each(TEXT)("text %s: 4.5:1", (fg, backgrounds) => {
    for (const bg of backgrounds) {
      expect(theme[fg], fg).toBeDefined();
      expect(theme[bg], bg).toBeDefined();
      expect({ pair: `${fg} on ${bg}`, ratio: contrast(theme[fg]!, theme[bg]!) >= 4.5 }).toEqual({ pair: `${fg} on ${bg}`, ratio: true });
    }
  });

  it.each(UI)("control %s: 3:1", (fg, backgrounds) => {
    for (const bg of backgrounds) {
      expect({ pair: `${fg} on ${bg}`, ratio: contrast(theme[fg]!, theme[bg]!) >= 3 }).toEqual({ pair: `${fg} on ${bg}`, ratio: true });
    }
  });
});

it("computes the WCAG ratio", () => {
  expect(contrast("#000000", "#ffffff")).toBeCloseTo(21, 5);
  expect(contrast("#777777", "#ffffff")).toBeCloseTo(4.48, 2);
});
