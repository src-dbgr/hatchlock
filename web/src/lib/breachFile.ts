/**
 * The Pwned Passwords file the user last checked their passwords against ("Check passwords"): only its path, on
 * this computer. The app remembers it (GET /api/state `breachFile`), since this page's own storage belongs to its
 * address and the port changes at every start; here it is only kept in memory. The screens that set a new master or
 * export passphrase send the path along (header X-Breach-File), so the server can refuse a passphrase that the file
 * lists (DESIGN.md §6.2). Nothing is looked up online.
 */

let current = "";
/** Numbers the requests for the state and the changes made in this tab, in the order they began. */
let latest = 0;
/** The number that `current` comes from: an answer to anything that began earlier is out of date. */
let applied = 0;
const listeners = new Set<() => void>();

function set(path: string | null | undefined): void {
  const next = path ?? "";
  if (next === current) return;
  current = next;
  for (const listener of [...listeners]) listener();
}

/** The remembered path, "" if none. */
export function rememberedBreachFile(): string {
  return current;
}

/** For useSyncExternalStore. */
export function subscribeBreachFile(listener: () => void): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

/** The app's answer to a check with a file, or null after it was forgotten. */
export function breachFileChanged(path: string | null): void {
  applied = ++latest;
  set(path);
}

/** Call before the state is asked for; the result takes the answer's `breachFile`, unless it is out of date. */
export function breachFileFromState(): (path: string | null | undefined) => void {
  const asked = ++latest;
  return (path) => {
    if (asked < applied) return;
    applied = asked;
    set(path);
  };
}

/** The last part of a path (either separator), for a short mention. */
export function fileName(path: string): string {
  const parts = path.split(/[\\/]/).filter((part) => part !== "");
  return parts.at(-1) ?? path;
}
