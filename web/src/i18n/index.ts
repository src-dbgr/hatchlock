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
 * - Only English is in the main bundle (fallback and first paint). Every other catalog is a
 *   separate same-origin chunk, loaded with a dynamic import when its language is detected or
 *   chosen; the UI switches when it has arrived ({@link initLanguage}, {@link setLanguage}).
 *
 * Components call {@link useI18n} so that they render again when the language changes. Code
 * outside components (helpers that return a message) may call {@link t} directly: it always
 * uses the current language.
 */
import { createElement, Fragment, useSyncExternalStore, type ReactNode } from "react";
import { en } from "./en";
import type { Message, ParamNames, Plural, Translation } from "./types";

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

type Catalog = Readonly<Record<MessageKey, Message>>;

/** The catalogs loaded so far; English always. */
const CATALOGS: Partial<Record<Language, Catalog>> = { en };

/**
 * The other languages, each in a chunk of its own. Typed against the English catalog, so a
 * missing or extra key is still a compile error.
 */
const LOADERS: Record<Exclude<Language, "en">, () => Promise<Translation<Messages>>> = {
  de: () => import("./de").then((m) => m.de),
};

/** How long the first render waits for the catalog of a non-English language before it shows English. */
export const FIRST_RENDER_WAIT_MS = 1000;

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

/** The language shown: its catalog is loaded. */
let current: Language = "en";
let locale = intlLocaleFor(current);
let pluralRules = new Intl.PluralRules(locale);
let numberFormat = new Intl.NumberFormat(locale);
/** Changes with every switch and every saved choice; what components subscribe to. */
let snapshot: { language: Language; choice: Language | null } = { language: current, choice: savedLanguage() };
/** Only the latest request may switch, when several catalogs are loading at once. */
let request = 0;
const listeners = new Set<() => void>();

function notify(): void {
  snapshot = { language: current, choice: savedLanguage() };
  for (const listener of listeners) listener();
}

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

/** The languages whose catalog is loaded (for tests). */
export function loadedLanguages(): Language[] {
  return LANGUAGES.filter((language) => CATALOGS[language] !== undefined);
}

/** Loads the catalog of a language; false if its chunk could not be loaded. */
async function load(language: Language): Promise<boolean> {
  if (CATALOGS[language] !== undefined) return true;
  try {
    CATALOGS[language] = await LOADERS[language as Exclude<Language, "en">]();
    return true;
  } catch {
    return false; // stays on the language shown
  }
}

function show(language: Language): void {
  const nextLocale = intlLocaleFor(language);
  if (language === current && nextLocale === locale) return;
  current = language;
  locale = nextLocale;
  pluralRules = new Intl.PluralRules(locale);
  numberFormat = new Intl.NumberFormat(locale);
  applyDocumentLanguage();
}

/** Switches to a language once its catalog is there; synchronous if it is already loaded. */
function switchTo(language: Language): Promise<void> {
  const mine = ++request;
  if (CATALOGS[language] !== undefined) {
    show(language);
    notify();
    return Promise.resolve();
  }
  notify(); // the saved choice changed already
  return load(language).then((ok) => {
    if (ok && mine === request) {
      show(language);
      notify();
    }
  });
}

/**
 * Before the first render: loads the catalog of the saved or browser language. Resolves when it
 * is there, or after `waitMs` with English shown (the catalog still switches the page when it
 * arrives), so a German user sees no flash of English and a slow chunk never blocks the app.
 */
export function initLanguage(waitMs = FIRST_RENDER_WAIT_MS): Promise<void> {
  const loading = switchTo(savedLanguage() ?? detectLanguage());
  return Promise.race([loading, new Promise<void>((resolve) => setTimeout(resolve, waitMs))]);
}

/**
 * Switches the language and saves the choice; `null` forgets the choice and follows the browser
 * again. Everything rendered with {@link useI18n} renders again (in place: open dialogs keep their
 * state) as soon as the catalog is loaded.
 */
export function setLanguage(choice: Language | null): Promise<void> {
  const s = storage();
  try {
    if (choice === null) s?.removeItem(LANGUAGE_KEY);
    else s?.setItem(LANGUAGE_KEY, choice);
  } catch {
    // not saved: the choice holds for this page only
  }
  return switchTo(choice ?? detectLanguage());
}

function subscribe(listener: () => void): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

function lookup(key: MessageKey, count: number | undefined): string {
  const message = CATALOGS[current]?.[key] ?? en[key];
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
  /** The saved choice; null follows the browser. */
  choice: Language | null;
  t: typeof t;
  rich: typeof rich;
}

function getSnapshot(): { language: Language; choice: Language | null } {
  return snapshot;
}

/** For components: the translate functions, and a new render whenever the language changes. */
export function useI18n(): I18n {
  const { language, choice } = useSyncExternalStore(subscribe, getSnapshot, getSnapshot);
  return { language, choice, t, rich };
}
