/**
 * The Pwned Passwords file the user checked their passwords against ("Check passwords"): only its path, on this
 * computer, remembered after a check with it succeeded. The screens that set a new master or export passphrase
 * send the path along (header X-Breach-File), so the server can refuse a passphrase that the file lists
 * (DESIGN.md §6.2). Nothing is looked up online.
 */

/** Where the path is remembered (localStorage). */
export const BREACH_FILE_KEY = "hatchlock.breachFile";

/** The remembered path, "" if none (or storage is unavailable). */
export function rememberedBreachFile(): string {
  try {
    return (localStorage.getItem(BREACH_FILE_KEY) ?? "").trim();
  } catch {
    return "";
  }
}

/** Remembers the path; if storage refuses it, it is typed again next time. */
export function rememberBreachFile(path: string): void {
  try {
    localStorage.setItem(BREACH_FILE_KEY, path);
  } catch {
    // storage refused
  }
}

/** The last part of a path (either separator), for a short mention. */
export function fileName(path: string): string {
  const parts = path.split(/[\\/]/).filter((part) => part !== "");
  return parts.at(-1) ?? path;
}
