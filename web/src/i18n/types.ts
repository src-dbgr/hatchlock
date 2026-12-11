/**
 * Types of the message catalogs. English is the source catalog: its keys and its `{name}`
 * placeholders define what every other catalog must provide (a missing or extra key is a
 * compile error) and what `t()` must be given.
 */

/** A message that depends on a number: `Intl.PluralRules` picks the form, `{count}` is the number. */
export interface Plural {
  readonly one: string;
  readonly other: string;
}

export type Message = string | Plural;

/** The catalog of a further language: the same keys as the English one, every value a translation. */
export type Translation<T> = { readonly [K in keyof T]: T[K] extends string ? string : Plural };

/** Placeholder names in a message text: "Open {name} in {app}" → "name" | "app". */
type Names<S extends string> = S extends `${string}{${infer P}}${infer Rest}` ? P | Names<Rest> : never;

/** Placeholder names of a message; a plural message always takes `count`. */
export type ParamNames<M> = M extends string ? Names<M> : M extends Plural ? Names<M["one"]> | Names<M["other"]> | "count" : never;
