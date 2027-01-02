import { ApiError } from "../api/client";

/**
 * What a page that is loaded anew has to know about a decision on another computer's re-key (components/OtherRekeyView): that one was
 * sent, and whether the vault may have got another master passphrase by it. In this tab's session storage; nothing in it is secret.
 */
export interface RekeyRecord {
  /** "rekey": a re-key of this computer's own (components/RekeyDialog), whose outcome only its dialog asks for. */
  decision: Decision;
  /** What GET /api/sync/rekey/<job> asks for; null while the request has no answer yet, or if nobody knows the outcome. */
  job: string | null;
  /** Another master passphrase opens the vault now ("taken"), or nobody knows whether ("unknown"). Until the user has read it, or unlocked the vault. */
  changed: "taken" | "unknown" | null;
}

export type Decision = "take" | "keep" | "rekey";

/** By the vault's name. */
export type RekeyRecords = Readonly<Record<string, RekeyRecord>>;

export type RekeyEvent =
  /** The request goes out. */
  | { kind: "sent"; decision: Decision }
  /** It goes on under this id. */
  | { kind: "running"; job: string }
  /** The lock screen has to say that the master passphrase is (or may be) another one. */
  | { kind: "changed"; changed: "taken" | "unknown" }
  /** The user knows the outcome, or nothing was changed. */
  | { kind: "over" };

/** The vault has another name now, or is gone (null). */
export function renamedRecord(records: RekeyRecords, from: string, to: string | null): RekeyRecords {
  if (!Object.hasOwn(records, from)) return records;
  return Object.fromEntries(Object.entries(records).flatMap(([name, record]) => (name !== from ? [[name, record]] : to === null ? [] : [[to, record]])));
}

export function withEvent(records: RekeyRecords, vault: string, event: RekeyEvent): RekeyRecords {
  const others = Object.fromEntries(Object.entries(records).filter(([name]) => name !== vault));
  const before = Object.hasOwn(records, vault) ? records[vault]! : null;
  switch (event.kind) {
    case "sent":
      return { ...others, [vault]: { decision: event.decision, job: null, changed: null } };
    case "running":
      return before === null ? records : { ...others, [vault]: { ...before, job: event.job } };
    case "changed":
      // the id stays: while the app runs it tells again what was taken over, should the page go before the user has read it
      return { ...others, [vault]: { decision: before?.decision ?? "take", job: event.changed === "taken" ? (before?.job ?? null) : null, changed: event.changed } };
    case "over":
      return before === null ? records : others;
  }
}

const KEY = "hatch-rekey";

/** A take-over or re-key that had no answer when the page went is one whose outcome nobody knows; the other decision never changes the vault. */
export function loadRekeyRecords(): RekeyRecords {
  try {
    const stored = JSON.parse(window.sessionStorage.getItem(KEY) ?? "{}") as Record<string, Partial<RekeyRecord>>;
    return Object.fromEntries(Object.entries(stored).flatMap(([vault, r]): [string, RekeyRecord][] => {
      const decision = r.decision === "keep" || r.decision === "rekey" ? r.decision : "take";
      const job = typeof r.job === "string" ? r.job : null;
      if (job !== null) return [[vault, { decision, job, changed: r.changed === "taken" ? "taken" : null }]];
      return decision === "keep" ? [] : [[vault, { decision, job, changed: r.changed === "taken" ? "taken" : "unknown" }]];
    }));
  } catch {
    return {};
  }
}

export function saveRekeyRecords(records: RekeyRecords): void {
  try {
    if (Object.keys(records).length === 0) window.sessionStorage.removeItem(KEY);
    else window.sessionStorage.setItem(KEY, JSON.stringify(records));
  } catch {
    // without storage only a reload of the page forgets it
  }
}

/**
 * Whether an error is the outcome of a decision, which then changed nothing. Anything else (no answer, an app that ends, an
 * unexpected error, an id that is not the last one) leaves it open whether the vault was written.
 *
 * @param asked true for a question about a decision that runs: one that did not get through says nothing about it
 */
export function isOutcome(err: unknown, asked: boolean): err is ApiError {
  if (!(err instanceof ApiError)) return false;
  if (!err.sent) return !asked;
  if (err.superseded) return false;
  if (!asked && (err.status === 429 || err.status === 423)) return true;
  // a browser repeats a request by itself whose connection was cut: then this one met its own first one, which goes on
  if (err.reason === "SYNC_REKEY_RUNNING") return false;
  return err.reason !== null && err.reason !== "INTERNAL_ERROR" && [400, 401, 409, 500].includes(err.status);
}
