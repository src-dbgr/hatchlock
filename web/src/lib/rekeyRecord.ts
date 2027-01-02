/**
 * What a page that is loaded anew has to know about a decision on another computer's re-key (components/OtherRekeyView): that one was
 * sent, and whether the vault may have got another master passphrase by it. In this tab's session storage; nothing in it is secret.
 */
export interface RekeyRecord {
  /** The vault's name. */
  vault: string;
  /** What GET /api/sync/rekey/<job> asks for; null while the request has no answer yet, or once the outcome is known. */
  job: string | null;
  /** Another master passphrase opens the vault now ("taken"), or nobody knows whether ("unknown"). Until the vault is unlocked. */
  changed: "taken" | "unknown" | null;
}

const KEY = "hatch-rekey";

/** A request that had no answer when the page went is one whose outcome nobody knows. */
export function loadRekeyRecord(): RekeyRecord | null {
  try {
    const record = JSON.parse(window.sessionStorage.getItem(KEY) ?? "null") as RekeyRecord | null;
    if (record === null || typeof record.vault !== "string") return null;
    const job = typeof record.job === "string" ? record.job : null;
    return { vault: record.vault, job, changed: record.changed === "taken" ? "taken" : job === null ? "unknown" : null };
  } catch {
    return null;
  }
}

export function saveRekeyRecord(record: RekeyRecord | null): void {
  try {
    if (record === null) window.sessionStorage.removeItem(KEY);
    else window.sessionStorage.setItem(KEY, JSON.stringify(record));
  } catch {
    // without storage only a reload of the page forgets it
  }
}
