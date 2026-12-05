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
