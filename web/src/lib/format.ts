import type { Entry, EntryKind, Policy } from "../api/types";

export const CLASS_INFO = [
  { id: "l", label: "Lowercase", sample: "a–z" },
  { id: "u", label: "Uppercase", sample: "A–Z" },
  { id: "d", label: "Digits", sample: "0–9" },
  { id: "s", label: "Symbols", sample: "!#$%…" },
] as const;

/** Normalises a set of class letters to canonical "luds" order. */
export function normaliseClasses(classes: Iterable<string>): string {
  const set = new Set(classes);
  return CLASS_INFO.map((c) => c.id)
    .filter((id) => set.has(id))
    .join("");
}

/** "32 chars · luds · 208 bits" */
export function policySummary(policy: Policy, entropyBits: number): string {
  return `${policy.length} chars · ${policy.classes} · ${Math.round(entropyBits)} bits`;
}

export const KIND_INFO: Record<EntryKind, { label: string; explanation: string }> = {
  STORED: {
    label: "saved",
    explanation: "Saved: an imported or manually entered password, saved encrypted in the vault.",
  },
  GENERATED: {
    label: "generated",
    explanation: "Generated: generated from the vault's key and the token – the password itself is never saved, and changing your master passphrase doesn't change it.",
  },
};

/** Tooltip for the kind badge: explains both kinds. */
export const KIND_TOOLTIP = `${KIND_INFO.STORED.explanation} ${KIND_INFO.GENERATED.explanation}`;

/** Policy summary for generated entries; null for saved ones (they have no policy). */
export function entryPolicySummary(entry: Pick<Entry, "kind" | "policy" | "entropyBits">): string | null {
  if (entry.kind !== "GENERATED" || entry.policy === null || entry.entropyBits === null) return null;
  return policySummary(entry.policy, entry.entropyBits);
}

/** Only http(s) URLs may become links. Returns the normalised URL or null. */
export function safeHttpUrl(value: string): string | null {
  const trimmed = value.trim();
  if (trimmed === "") return null;
  try {
    const url = new URL(trimmed);
    return url.protocol === "http:" || url.protocol === "https:" ? url.href : null;
  } catch {
    return null;
  }
}

/** "10 minutes", "1 minute", "45 seconds" */
export function formatDuration(seconds: number): string {
  if (seconds >= 60 && seconds % 60 === 0) {
    const minutes = seconds / 60;
    return `${minutes} ${minutes === 1 ? "minute" : "minutes"}`;
  }
  return `${seconds} ${seconds === 1 ? "second" : "seconds"}`;
}

/** Shown when the tab comes back and finds the vault locked (the computer slept, or the idle time passed). */
export const AWAY_NOTICE = "Locked while this tab was in the background";

export function lockedMessage(idleLockSeconds: number): string {
  return `Locked (inactive for ${formatDuration(idleLockSeconds)})`;
}

const dateFormat = new Intl.DateTimeFormat(undefined, { dateStyle: "medium" });

export function formatDate(iso: string): string {
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? "" : dateFormat.format(date);
}
