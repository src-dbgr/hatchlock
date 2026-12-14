/** Number of Unicode code points (a surrogate pair counts once, like the server). */
export function countCodePoints(value: string): number {
  let count = 0;
  for (const _ of value) count++;
  return count;
}

/** Number of words separated by whitespace or hyphens (as in a suggested passphrase). */
export function countWords(value: string): number {
  return value.split(/[\s-]+/u).filter((w) => w.length > 0).length;
}

/** What replaces an unsafe character in text another program wrote (as the command line does). */
export const PLACEHOLDER = "?";

/**
 * Text another app wrote (a device's label or model), made safe to show in one line: every control character
 * (C0, DEL, C1), invisible formatting character (bidi overrides and isolates, zero-width characters, the byte
 * order mark, tag characters) and line or paragraph separator becomes "?", the rule of `hatch` (Printable);
 * then it is cut to `max` code points with "…".
 */
export function printable(value: string, max: number): string {
  const safe = value.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, PLACEHOLDER);
  const points = [...safe];
  return points.length <= max ? safe : `${points.slice(0, max).join("")}…`;
}
