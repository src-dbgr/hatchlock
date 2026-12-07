import { createRef, useEffect, useId, useMemo, useRef, useState, type FormEvent, type RefObject } from "react";
import { api } from "../api/client";
import type { Entry, EntryContent, EntryDetails, FieldSpec, NewKindEntry } from "../api/types";
import { BUILT_IN, detailsOf, isKnownKind, KINDS, kindLabel, LIMITS, parseDateInput, parseTags, type FreeKind } from "../lib/entryModel";
import { safeHttpUrl } from "../lib/format";
import { Dialog } from "./Dialog";
import { FormActions, SubmitProblem, useSubmit, type FormState } from "./EntryDialogs";
import { TextField } from "./Field";
import { ArrowUpIcon, CloseIcon, PlusIcon } from "./Icons";
import { PassphraseInput } from "./PassphraseInput";
import type { CopyField } from "./ReadOnly";
import { useReprompt } from "./Reprompt";

/** The websites of an entry; the first is the main one. Always at least one (possibly empty) row. */
export function WebsitesInput({ value, onChange, disabled = false }: { value: string[]; onChange: (urls: string[]) => void; disabled?: boolean }) {
  const legendId = useId();
  const listRef = useRef<HTMLUListElement>(null);
  const [focusRow, setFocusRow] = useState<number | null>(null);
  const rows = value.length === 0 ? [""] : value;

  useEffect(() => {
    if (focusRow === null) return;
    listRef.current?.querySelectorAll<HTMLInputElement>("input")[focusRow]?.focus();
    setFocusRow(null);
  }, [focusRow]);

  const set = (i: number, url: string) => onChange(rows.map((u, j) => (j === i ? url : u)));
  const remove = (i: number) => {
    const next = rows.filter((_, j) => j !== i);
    onChange(next);
    setFocusRow(Math.max(0, Math.min(i, next.length - 1)));
  };
  const makeMain = (i: number) => {
    onChange([rows[i]!, ...rows.filter((_, j) => j !== i)]);
    setFocusRow(0);
  };
  const add = () => {
    onChange([...rows, ""]);
    setFocusRow(rows.length);
  };
  const notLink = rows.some((u) => u.trim() !== "" && safeHttpUrl(u) === null);

  return (
    <fieldset className="field websites" aria-labelledby={legendId} disabled={disabled}>
      <legend id={legendId}>
        Websites<span className="optional"> optional</span>
      </legend>
      <ul ref={listRef} className="websites-list">
        {rows.map((url, i) => {
          const name = i === 0 ? "Main website" : `Website ${i + 1}`;
          return (
            <li key={i} className="website-row">
              <input
                className="input"
                type="text"
                inputMode="url"
                autoComplete="off"
                autoCapitalize="off"
                spellCheck={false}
                maxLength={LIMITS.url}
                placeholder={i === 0 ? "https://example.com/login" : "https://"}
                aria-label={name}
                value={url}
                onChange={(e) => set(i, e.target.value)}
              />
              {i > 0 ? (
                <button type="button" className="icon-button" onClick={() => makeMain(i)} aria-label={`Make website ${i + 1} the main website`} title="Make main website">
                  <ArrowUpIcon />
                </button>
              ) : null}
              {rows.length > 1 || url !== "" ? (
                <button type="button" className="icon-button" onClick={() => remove(i)} aria-label={`Remove ${name.toLowerCase()}`} title="Remove">
                  <CloseIcon />
                </button>
              ) : null}
            </li>
          );
        })}
      </ul>
      <div className="websites-foot">
        <button type="button" className="button button-sm" onClick={add} disabled={rows.length >= LIMITS.urls}>
          <PlusIcon /> Add website
        </button>
        {notLink ? <span className="field-hint">Only http:// and https:// addresses are shown as links.</span> : null}
      </div>
    </fieldset>
  );
}

/** Websites as they are sent: trimmed, empty rows left out. */
export const cleanUrls = (urls: string[]): string[] => urls.map((u) => u.trim()).filter((u) => u !== "");

/** First problem with a typed date field, or null; `value` is the stored form then. */
export function dateProblem(label: string, typed: string): string | null {
  if (typed.trim() === "") return null;
  return parseDateInput(typed) === null ? `${label}: enter a date as YYYY-MM-DD, YYYY-MM or MM/YY.` : null;
}

/**
 * Edits what an entry of format 7 holds besides its fields and password (PUT /api/entries/{id}/content):
 * kind (among note, card, identity and other), title, username (logins), websites and notes.
 */
export function EditContentDialog({ entry, onClose, onSaved }: { entry: Entry; onClose: () => void; onSaved: (d: EntryDetails) => void }) {
  const d = detailsOf(entry);
  const isLogin = d.kind === "login";
  const confirm = useReprompt();
  const initial = {
    kind: d.kind,
    title: d.title,
    username: d.username,
    urls: d.urls.length === 0 ? [""] : d.urls,
    notes: d.notes,
    tags: d.tags.join(", "),
    expires: d.expires ?? "",
    favorite: d.favorite,
    reprompt: d.reprompt,
  };
  const [form, setForm] = useState(initial);
  const [touched, setTouched] = useState(false);
  const kindId = useId();
  const set = <K extends keyof typeof initial>(key: K) => (value: (typeof initial)[K]) => setForm((f) => ({ ...f, [key]: value }));
  const content = (): EntryContent => ({
    kind: form.kind,
    title: form.title.trim(),
    username: isLogin ? form.username.trim() : "",
    urls: cleanUrls(form.urls),
    notes: form.notes,
    tags: parseTags(form.tags).tags,
    favorite: form.favorite,
    expires: form.expires.trim() === "" ? null : parseDateInput(form.expires),
    // only a change is sent: clearing the flag asks for the master passphrase (re-prompt)
    reprompt: form.reprompt === d.reprompt ? null : form.reprompt,
  });
  const { busy, error, setError, refused, submit } = useSubmit(() => confirm(() => api.editContent(entry.id, content())), onSaved);
  const dirty = JSON.stringify(form) !== JSON.stringify(initial);

  const onSubmit = (e: FormEvent) => {
    e.preventDefault();
    setTouched(true);
    if (form.title.trim() === "") return setError(isLogin ? "Enter a site name." : "Enter a title.");
    const tagProblem = parseTags(form.tags).problem;
    if (tagProblem) return setError(tagProblem);
    const expiresProblem = dateProblem("Expires", form.expires);
    if (expiresProblem) return setError(expiresProblem);
    void submit();
  };
  const copies = (): CopyField[] =>
    [
      { label: isLogin ? "Site" : "Title", value: () => form.title },
      { label: "Username", value: () => form.username },
      { label: "Websites", value: () => cleanUrls(form.urls).join("\n") },
      { label: "Notes", value: () => form.notes },
      { label: "Tags", value: () => form.tags },
    ].filter((c) => c.value() !== "");

  return (
    <Dialog title={`Edit ${entry.site}`} onClose={onClose} busy={busy} dirty={dirty} description={isLogin ? "Changing these details does not change the password." : "Fields are changed with Fields."}>
      <form onSubmit={onSubmit} noValidate className="form">
        {isLogin || !isKnownKind(d.kind) ? null : (
          <div className="field">
            <label htmlFor={kindId}>Kind</label>
            <select id={kindId} className="input" value={form.kind} disabled={busy} onChange={(e) => set("kind")(e.target.value)}>
              {KINDS.filter((k) => k.id !== "login").map((k) => (
                <option key={k.id} value={k.id}>
                  {k.label}
                </option>
              ))}
            </select>
            {form.kind !== d.kind ? <p className="field-hint">The fields stay as they are; built-in fields of the old kind show as your own fields.</p> : null}
          </div>
        )}
        <TextField
          label={isLogin ? "Site" : "Title"}
          value={form.title}
          onChange={set("title")}
          maxLength={LIMITS.title}
          required
          autoFocus
          invalid={touched && form.title.trim() === ""}
        />
        {isLogin ? <TextField label="Username" value={form.username} onChange={set("username")} maxLength={200} /> : null}
        <WebsitesInput value={form.urls} onChange={set("urls")} disabled={busy} />
        <TextField label="Notes" value={form.notes} onChange={set("notes")} maxLength={LIMITS.notes} multiline counter />
        <TagsInput value={form.tags} onChange={set("tags")} />
        <ExpiresInput value={form.expires} onChange={set("expires")} />
        <FavoriteCheckbox checked={form.favorite} onChange={set("favorite")} disabled={busy} />
        <RepromptCheckbox checked={form.reprompt} onChange={set("reprompt")} disabled={busy} clearing={d.reprompt && !form.reprompt} />
        <SubmitProblem error={error} refused={refused} copies={copies} />
        <FormActions busy={busy} label="Save" busyLabel="Saving…" onCancel={onClose} />
      </form>
    </Dialog>
  );
}

/** Tags, separated by commas; a tag filter in the list replaces folders. */
export function TagsInput({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  return (
    <TextField
      label="Tags"
      value={value}
      onChange={onChange}
      maxLength={LIMITS.tags * (LIMITS.tag + 2)}
      placeholder="work, bank"
      hint="Separate tags with commas. Filter the list by a tag instead of using folders."
    />
  );
}

/** The expiry date of the entry (a card, a passport, a contract); empty: none. */
export function ExpiresInput({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  return (
    <div className="expires-input">
      <TextField
        label="Expires"
        value={value}
        onChange={onChange}
        maxLength={10}
        placeholder="YYYY-MM-DD"
        hint="YYYY-MM-DD, YYYY-MM or MM/YY. The list marks it 30 days before. Leave it empty for none."
      />
      {value !== "" ? (
        <button type="button" className="button button-sm" onClick={() => onChange("")}>
          Clear expiry date
        </button>
      ) : null}
    </div>
  );
}

export function FavoriteCheckbox({ checked, onChange, disabled }: { checked: boolean; onChange: (v: boolean) => void; disabled: boolean }) {
  const id = useId();
  return (
    <div className="field check-field">
      <label htmlFor={id} className="check-label">
        <input id={id} type="checkbox" checked={checked} disabled={disabled} onChange={(e) => onChange(e.target.checked)} />
        Favourite: list it first
      </label>
    </div>
  );
}

/** The per-entry re-prompt flag (concept 4.2), with what it does and does not do. */
export function RepromptCheckbox({ checked, onChange, disabled, clearing = false }: { checked: boolean; onChange: (v: boolean) => void; disabled: boolean; clearing?: boolean }) {
  const id = useId();
  const hintId = useId();
  return (
    <div className="field check-field">
      <label htmlFor={id} className="check-label">
        <input id={id} type="checkbox" checked={checked} disabled={disabled} onChange={(e) => onChange(e.target.checked)} aria-describedby={hintId} />
        Ask for the master passphrase before showing secrets
      </label>
      <p id={hintId} className="field-hint">
        {clearing
          ? "Turning this off asks for the master passphrase once more."
          : "Its passwords, hidden values and one-time codes are shown or copied only after the master passphrase; one confirmation opens such entries for two minutes. This guards an unattended session; it is not extra encryption."}
      </p>
    </div>
  );
}

const DESCRIPTIONS: Record<FreeKind, string> = {
  note: "A secure note: text kept encrypted in the vault.",
  card: "Number, security code and PIN are hidden values: shown or copied only when you ask.",
  identity: "Personal details for forms. The document number is a hidden value.",
  other: "Anything else. Add your own fields once it is saved.",
};

/**
 * New note, card, identity or other entry (POST /api/entries/kinds) with the built-in fields of its
 * kind. Hidden values stay in uncontrolled inputs (never React state) and go out in the frame.
 */
export function NewKindEntryForm({
  kind,
  onCancel,
  onSaved,
  onState,
}: {
  kind: FreeKind;
  onCancel: () => void;
  onSaved: (d: EntryDetails) => void;
  onState: (s: FormState) => void;
}) {
  const builtIns = BUILT_IN[kind];
  const [title, setTitle] = useState("");
  const [urls, setUrls] = useState<string[]>([]);
  const [notes, setNotes] = useState("");
  const [values, setValues] = useState<Record<string, string>>({});
  const [hiddenFilled, setHiddenFilled] = useState(false);
  const [reprompt, setReprompt] = useState(false);
  const [tags, setTags] = useState("");
  const [expires, setExpires] = useState("");
  const [favorite, setFavorite] = useState(false);
  const [touched, setTouched] = useState(false);
  const hiddenRefs = useMemo(
    () => Object.fromEntries(builtIns.filter((f) => f.kind === "hidden").map((f) => [f.role, createRef<HTMLInputElement>()])) as Record<string, RefObject<HTMLInputElement | null>>,
    [builtIns],
  );
  const hiddenValue = (role: string): string => hiddenRefs[role]?.current?.value ?? "";

  const build = (): NewKindEntry => {
    const fields: NewKindEntry["fields"] = [];
    for (const f of builtIns) {
      if (f.kind === "hidden") {
        const secret = hiddenValue(f.role);
        if (secret !== "") fields.push({ spec: { kind: "hidden", label: f.label, role: f.role, value: null }, secret });
      } else {
        const typed = (values[f.role] ?? "").trim();
        if (typed === "") continue;
        const value = f.kind === "date" ? parseDateInput(typed)! : typed;
        const spec: FieldSpec = { kind: f.kind, label: f.label, role: f.role, value };
        fields.push({ spec, secret: null });
      }
    }
    return { kind, title: title.trim(), urls: cleanUrls(urls), notes, tags: parseTags(tags).tags, favorite, expires: expires.trim() === "" ? null : parseDateInput(expires), reprompt, fields };
  };

  const { busy, error, setError, refused, submit } = useSubmit(
    () => api.createKindEntry(build()),
    (details) => {
      for (const ref of Object.values(hiddenRefs)) if (ref.current) ref.current.value = "";
      onSaved(details);
    },
  );

  const dirty = title !== "" || cleanUrls(urls).length > 0 || notes !== "" || Object.values(values).some((v) => v !== "") || hiddenFilled || reprompt || tags !== "" || favorite || expires !== "";
  const description = DESCRIPTIONS[kind];
  useEffect(() => onState({ busy, dirty, description }), [busy, dirty, description, onState]);

  const onSubmit = (e: FormEvent) => {
    e.preventDefault();
    setTouched(true);
    if (title.trim() === "") return setError("Enter a title.");
    const tagProblem = parseTags(tags).problem;
    if (tagProblem) return setError(tagProblem);
    const expiresProblem = dateProblem("Expires", expires);
    if (expiresProblem) return setError(expiresProblem);
    for (const f of builtIns) {
      if (f.kind !== "date") continue;
      const problem = dateProblem(f.label, values[f.role] ?? "");
      if (problem) return setError(problem);
    }
    void submit();
  };

  const copies = (): CopyField[] => [
    { label: "Title", value: () => title },
    ...builtIns.map((f) => (f.kind === "hidden" ? { label: f.label, value: () => hiddenValue(f.role), secret: true } : { label: f.label, value: () => values[f.role] ?? "" })),
    { label: "Notes", value: () => notes },
  ].filter((c) => c.value() !== "");

  return (
    <form onSubmit={onSubmit} noValidate className="form">
      <TextField label="Title" value={title} onChange={setTitle} maxLength={LIMITS.title} required autoFocus invalid={touched && title.trim() === ""} placeholder={kindLabel(kind)} />
      {builtIns.map((f) =>
        f.kind === "hidden" ? (
          <PassphraseInput
            key={f.role}
            label={f.label}
            inputRef={hiddenRefs[f.role]!}
            disabled={busy}
            maxLength={LIMITS.hidden}
            optional
            onInput={() => setHiddenFilled(Object.keys(hiddenRefs).some((role) => hiddenValue(role) !== ""))}
          />
        ) : (
          <TextField
            key={f.role}
            label={f.label}
            value={values[f.role] ?? ""}
            onChange={(v) => setValues((old) => ({ ...old, [f.role]: v }))}
            maxLength={f.kind === "date" ? 10 : LIMITS.text}
            multiline={f.multiline ?? false}
            placeholder={f.kind === "date" ? (f.role === "card.expiry" ? "MM/YY" : "YYYY-MM-DD") : undefined}
            hint={f.kind === "date" ? "YYYY-MM-DD, YYYY-MM or MM/YY" : undefined}
          />
        ),
      )}
      <WebsitesInput value={urls} onChange={setUrls} disabled={busy} />
      <TextField label="Notes" value={notes} onChange={setNotes} maxLength={LIMITS.notes} multiline counter />
      <TagsInput value={tags} onChange={setTags} />
      <ExpiresInput value={expires} onChange={setExpires} />
      <FavoriteCheckbox checked={favorite} onChange={setFavorite} disabled={busy} />
      <RepromptCheckbox checked={reprompt} onChange={setReprompt} disabled={busy} />
      <SubmitProblem error={error} refused={refused} copies={copies} />
      <FormActions busy={busy} label="Create entry" busyLabel="Saving…" onCancel={onCancel} />
    </form>
  );
}
