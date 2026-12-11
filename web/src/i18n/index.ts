/**
 * Internationalisation of the web UI: a small typed module instead of a library (no extra
 * dependency in a password manager, nothing evaluated at run time, CSP unchanged).
 *
 * - Catalogs are TypeScript objects per language (`en/`, `de/`). English is the source: every
 *   other catalog has exactly its keys (compile error otherwise), and `t()` accepts only known
 *   keys with exactly the placeholders their English text names.
 * - `{name}` placeholders; a {@link Plural} message picks its form with `Intl.PluralRules`.
 * - The language comes from the saved choice (localStorage, not a secret), else from
 *   `navigator.languages`, else English. `<html lang>` follows it.
 *
 * Components call {@link useI18n} so that they render again when the language changes. Code
 * outside components (helpers that return a message) may call {@link t} directly: it always
 * uses the current language.
 */
import { createElement, Fragment, useSyncExternalStore, type ReactNode } from "react";
import { de } from "./de";
import { en } from "./en";
import type { Message, ParamNames, Plural } from "./types";

export type { Plural } from "./types";

export const LANGUAGES = ["en", "de"] as const;
export type Language = (typeof LANGUAGES)[number];

/** The saved choice; absent means "follow the browser". */
export const LANGUAGE_KEY = "hatchlock.language";

type Messages = typeof en;
export type MessageKey = keyof Messages;
type Params<K extends MessageKey> = Record<ParamNames<Messages[K]>, string | number>;
/** No argument for a message without placeholders, else exactly its placeholders. */
type Args<K extends MessageKey> = [ParamNames<Messages[K]>] extends [never] ? [] : [params: Params<K>];
type RichArgs<K extends MessageKey> = [ParamNames<Messages[K]>] extends [never] ? [] : [params: Record<ParamNames<Messages[K]>, ReactNode>];

const CATALOGS: Record<Language, Readonly<Record<MessageKey, Message>>> = { en, de };

function isLanguage(value: unknown): value is Language {
  return typeof value === "string" && (LANGUAGES as readonly string[]).includes(value);
}

function browserLanguages(): readonly string[] {
  if (typeof navigator === "undefined") return [];
  return navigator.languages?.length ? navigator.languages : navigator.language ? [navigator.language] : [];
}

/** The first browser language we have a catalog for, else English. */
export function detectLanguage(preferred: readonly string[] = browserLanguages()): Language {
  for (const tag of preferred) {
    const base = tag.toLowerCase().split("-")[0];
    if (isLanguage(base)) return base;
  }
  return "en";
}

function storage(): Storage | null {
  try {
    return typeof window === "undefined" ? null : window.localStorage;
  } catch {
    return null; // storage disabled
  }
}

/** The saved choice, or null to follow the browser. */
export function savedLanguage(): Language | null {
  try {
    const value = storage()?.getItem(LANGUAGE_KEY);
    return isLanguage(value) ? value : null;
  } catch {
    return null;
  }
}

/** For dates and numbers: the browser's own tag of the chosen language (e.g. de-CH), else the language itself. */
function intlLocaleFor(language: Language): string {
  return browserLanguages().find((tag) => tag.toLowerCase().split("-")[0] === language) ?? language;
}

let current: Language = savedLanguage() ?? detectLanguage();
let locale = intlLocaleFor(current);
let pluralRules = new Intl.PluralRules(locale);
let numberFormat = new Intl.NumberFormat(locale);
const listeners = new Set<() => void>();

function applyDocumentLanguage(): void {
  if (typeof document !== "undefined") document.documentElement.lang = current;
}
applyDocumentLanguage();

export function getLanguage(): Language {
  return current;
}

/** The locale for `Intl` formatters (dates, numbers). */
export function getLocale(): string {
  return locale;
}

/**
 * Switches the language and saves the choice; `null` forgets the choice and follows the browser
 * again. Everything rendered with {@link useI18n} renders again.
 */
export function setLanguage(choice: Language | null): void {
  const s = storage();
  try {
    if (choice === null) s?.removeItem(LANGUAGE_KEY);
    else s?.setItem(LANGUAGE_KEY, choice);
  } catch {
    // not saved: the choice holds for this page only
  }
  const next = choice ?? detectLanguage();
  if (next === current && intlLocaleFor(next) === locale) return;
  current = next;
  locale = intlLocaleFor(next);
  pluralRules = new Intl.PluralRules(locale);
  numberFormat = new Intl.NumberFormat(locale);
  applyDocumentLanguage();
  for (const listener of listeners) listener();
}

function subscribe(listener: () => void): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

function lookup(key: MessageKey, count: number | undefined): string {
  const message = CATALOGS[current][key] ?? en[key];
  if (typeof message === "string") return message;
  const plural = message as Plural;
  return count !== undefined && pluralRules.select(count) === "one" ? plural.one : plural.other;
}

function value(v: string | number): string {
  return typeof v === "number" ? numberFormat.format(v) : v;
}

/** The message in the current language, placeholders filled in (numbers formatted for the locale). */
export function t<K extends MessageKey>(key: K, ...args: Args<K>): string {
  const params = args[0] as Record<string, string | number> | undefined;
  const count = typeof params?.["count"] === "number" ? params["count"] : undefined;
  const text = lookup(key, count);
  if (params === undefined) return text;
  return text.replace(/\{(\w+)\}/g, (match, name: string) => (name in params ? value(params[name]!) : match));
}

/**
 * Like {@link t}, but placeholders may be elements (a link, `<strong>`, a code span), so a
 * sentence stays one message that each language can order as it needs.
 */
export function rich<K extends MessageKey>(key: K, ...args: RichArgs<K>): ReactNode {
  const params = args[0] as Record<string, ReactNode> | undefined;
  const count = typeof params?.["count"] === "number" ? params["count"] : undefined;
  const text = lookup(key, count);
  if (params === undefined) return text;
  const parts = text.split(/\{(\w+)\}/);
  return createElement(
    Fragment,
    null,
    ...parts.map((part, i) => {
      const node = i % 2 === 0 ? part : part in params ? params[part] : `{${part}}`;
      return createElement(Fragment, { key: i }, typeof node === "number" ? value(node) : node);
    }),
  );
}

/** A number for the current locale ("1’234" in de-CH). */
export function formatNumber(n: number, options?: Intl.NumberFormatOptions): string {
  return options ? new Intl.NumberFormat(locale, options).format(n) : numberFormat.format(n);
}

/** A date for the current locale. */
export function formatDateTime(date: Date, options: Intl.DateTimeFormatOptions): string {
  return new Intl.DateTimeFormat(locale, options).format(date);
}

/** A list for the current locale: "a, b and c" / "a, b und c". */
export function formatList(items: readonly string[], type: "conjunction" | "disjunction" = "conjunction"): string {
  return new Intl.ListFormat(locale, { style: "long", type }).format(items);
}

export interface I18n {
  language: Language;
  t: typeof t;
  rich: typeof rich;
}

/** For components: the translate functions, and a new render whenever the language changes. */
export function useI18n(): I18n {
  const language = useSyncExternalStore(subscribe, getLanguage, getLanguage);
  return { language, t, rich };
}

/** The catalogs, for tests. */
export const catalogs: Readonly<Record<Language, Readonly<Record<string, Message>>>> = CATALOGS;
