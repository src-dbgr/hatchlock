import type { Entry, EntryKind, Policy } from "../api/types";
import { getLocale, t } from "../i18n";

/** The character classes; `label` is read in the current language. */
export const CLASS_INFO = [
  {
    id: "l",
    get label() {
      return t("app.class.l");
    },
    sample: "a–z",
  },
  {
    id: "u",
    get label() {
      return t("app.class.u");
    },
    sample: "A–Z",
  },
  {
    id: "d",
    get label() {
      return t("app.class.d");
    },
    sample: "0–9",
  },
  {
    id: "s",
    get label() {
      return t("app.class.s");
    },
    sample: "!#$%…",
  },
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
  return t("app.policySummary", { length: policy.length, classes: policy.classes, bits: Math.round(entropyBits) });
}

/** Label and explanation of each password kind, read in the current language. */
export const KIND_INFO: Readonly<Record<EntryKind, { readonly label: string; readonly explanation: string }>> = {
  STORED: {
    get label() {
      return t("app.kind.stored.label");
    },
    get explanation() {
      return t("app.kind.stored.explanation");
    },
  },
  GENERATED: {
    get label() {
      return t("app.kind.generated.label");
    },
    get explanation() {
      return t("app.kind.generated.explanation");
    },
  },
};

/** Tooltip for the kind badge: explains both kinds, in the current language. */
export function kindTooltip(): string {
  return `${KIND_INFO.STORED.explanation} ${KIND_INFO.GENERATED.explanation}`;
}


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
    return t("app.duration.minutes", { count: seconds / 60 });
  }
  return t("app.duration.seconds", { count: seconds });
}

/** Shown when the tab comes back and finds the vault locked (the computer slept, or the idle time passed). */
export function awayNotice(): string {
  return t("app.lock.away");
}

export function lockedMessage(idleLockSeconds: number): string {
  return t("app.lock.idle", { duration: formatDuration(idleLockSeconds) });
}

let dateFormat: { locale: string; format: Intl.DateTimeFormat } | null = null;

/** A date in the current language ("11 Dec 2026", "11.12.2026"). */
export function formatDate(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "";
  const locale = getLocale();
  if (dateFormat?.locale !== locale) dateFormat = { locale, format: new Intl.DateTimeFormat(locale, { dateStyle: "medium" }) };
  return dateFormat.format.format(date);
}
