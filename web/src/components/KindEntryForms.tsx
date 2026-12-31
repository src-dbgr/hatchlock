import { createRef, useEffect, useId, useMemo, useRef, useState, type FormEvent, type RefObject } from "react";
import { api, ApiError } from "../api/client";
import type { Entry, EntryContent, EntryDetails, EntryField, FieldSpec, NewKindEntry } from "../api/types";
import { BUILT_IN, detailsOf, isKnownKind, KINDS, kindLabel, LIMITS, NOTE_BODY, NOTE_BODY_BYTES, noteBody, parseDateInput, parseTags, sameField, utf8Length, type FreeKind } from "../lib/entryModel";
import { safeHttpUrl } from "../lib/format";
import { t, useI18n } from "../i18n";
import { Dialog } from "./Dialog";
import { FormActions, SubmitProblem, useSubmit, type FormState } from "./EntryDialogs";
import { TextField } from "./Field";
import { ArrowUpIcon, CloseIcon, PlusIcon } from "./Icons";
import { PassphraseInput } from "./PassphraseInput";
import type { CopyField } from "./ReadOnly";
import { useReprompt } from "./Reprompt";
import { NewFieldsInput, useNewFields } from "./NewFieldsInput";

/** The websites of an entry; the first is the main one. Always at least one (possibly empty) row. */
export function WebsitesInput({ value, onChange, disabled = false }: { value: string[]; onChange: (urls: string[]) => void; disabled?: boolean }) {
  const { t } = useI18n();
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
        {t("fields.label.websites")}<span className="optional">{t("fields.optional")}</span>
      </legend>
      <ul ref={listRef} className="websites-list">
        {rows.map((url, i) => {
          const name = i === 0 ? t("fields.websites.main") : t("fields.websites.nth", { n: String(i + 1) });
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
                <button type="button" className="icon-button" onClick={() => makeMain(i)} aria-label={t("fields.websites.makeMain", { n: String(i + 1) })} title={t("fields.websites.makeMainTitle")}>
                  <ArrowUpIcon />
                </button>
              ) : null}
              {rows.length > 1 || url !== "" ? (
                <button type="button" className="icon-button" onClick={() => remove(i)} aria-label={i === 0 ? t("fields.websites.removeMain") : t("fields.websites.removeNth", { n: String(i + 1) })} title={t("common.remove")}>
                  <CloseIcon />
                </button>
              ) : null}
            </li>
          );
        })}
      </ul>
      <div className="websites-foot">
        <button type="button" className="button button-sm" onClick={add} disabled={rows.length >= LIMITS.urls}>
          <PlusIcon /> {t("fields.websites.add")}
        </button>
        {notLink ? <span className="field-hint">{t("fields.websites.notLink")}</span> : null}
      </div>
    </fieldset>
  );
}

/** Websites as they are sent: trimmed, empty rows left out. */
export const cleanUrls = (urls: string[]): string[] => urls.map((u) => u.trim()).filter((u) => u !== "");

/** First problem with a typed date field, or null; `value` is the stored form then. */
export function dateProblem(label: string, typed: string): string | null {
  if (typed.trim() === "") return null;
  return parseDateInput(typed) === null ? t("fields.date.problem", { label }) : null;
}

/** The text of a secret note before the notes the entry has; as they are if an unmarking that failed half way put it there. */
function joinNotes(secret: string, notes: string): string {
  if (notes === "") return secret;
  return notes === secret || notes.startsWith(`${secret}\n\n`) ? notes : `${secret}\n\n${notes}`;
}

/**
 * Edits what an entry of format 7 holds besides its fields and password (PUT /api/entries/{id}/content):
 * kind (among note, card, identity and other), title, username (logins), websites and notes.
 */
export function EditContentDialog({ entry, onClose, onSaved, onChangedElsewhere }: { entry: Entry; onClose: () => void; onSaved: (d: EntryDetails) => void; onChangedElsewhere: () => void }) {
  const { t } = useI18n();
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
  // A secret note keeps its text in a hidden field (role note.body) instead of `notes` (concept 3.8).
  // Marking adds that field first and then empties `notes`; unmarking writes the text back into `notes`
  // first and then removes the field: a failure in between leaves both, never neither.
  const body = d.kind === "note" ? noteBody(d) : null;
  const [secretNote, setSecretNote] = useState(body !== null);
  const marking = secretNote && body === null;
  const unmarking = !secretNote && body !== null;
  // The content this form began with, or as its own last edit of the content left it (also in a save that failed half
  // way). Never from the answer to a change of a field: that one can have another tab's notes, title or tags already,
  // and the next edit would take them for known and undo them.
  const known = useRef(d);
  const began = useRef(d);
  /**
   * The field that a save of this form wrote for the secret text, if it failed after that: as the server answered that
   * write. Never from a later answer, which can have another tab's text already: that one must not be replaced.
   */
  const added = useRef<EntryField | null>(null);
  const edit = async (next: EntryContent): Promise<EntryDetails> => (known.current = await confirm(() => api.editContent(entry.id, next, known.current)));
  const save = async (): Promise<EntryDetails> => {
    const next = content();
    const mine = added.current;
    const now = marking || unmarking || mine !== null ? noteBody(await api.entryDetails(entry.id)) : null;
    // Nothing is written if a secret text that is not this form's was written elsewhere, or if the one that this save is
    // about was removed (unless this save is to remove it anyway).
    if (now === null ? unmarking || (marking && mine !== null) : !unmarking && (mine === null || !sameField(now, mine))) {
      throw new ApiError(409, t("server.ENTRY_CHANGED", { title: entry.site }), "ENTRY_CHANGED", { title: entry.site });
    }
    if (marking) {
      // the content first: it is refused if the entry was changed elsewhere, before anything is written
      await edit(next);
      const spec: FieldSpec = { kind: "hidden", label: t("fields.builtIn.noteBody"), role: NOTE_BODY, value: null };
      const saved = await confirm(() => (mine === null ? api.addField(entry.id, spec, form.notes) : api.updateField(entry.id, mine, spec, form.notes)));
      added.current = noteBody(saved);
      return edit({ ...next, notes: "" });
    }
    if (unmarking && now !== null) {
      // `now` is from before the text is read: if the text is changed after that, the field is not removed
      const text = await confirm(() => api.fieldValue(entry.id, now.id));
      next.notes = joinNotes(text, known.current.notes);
      if (next.notes.length > LIMITS.notes) {
        const why = next.notes === text ? "fields.edit.noteTooLong" : "fields.edit.notesTooLongTogether";
        throw new ApiError(400, t(why, { length: next.notes.length, max: LIMITS.notes }));
      }
      await edit(next);
      return confirm(() => api.removeField(entry.id, now));
    }
    const saved = await edit(next);
    if (mine === null || now === null) return saved;
    const removed = await confirm(() => api.removeField(entry.id, mine)); // marked secret, saved half way, and unmarked again
    added.current = null;
    return removed;
  };
  const close = () => {
    if (known.current !== began.current) onChangedElsewhere(); // a save wrote something before it failed: the list is out of date
    onClose();
  };
  const { busy, error, setError, refused, submit } = useSubmit(save, onSaved, onChangedElsewhere);
  const dirty = JSON.stringify(form) !== JSON.stringify(initial) || secretNote !== (body !== null);

  const onSubmit = (e: FormEvent) => {
    e.preventDefault();
    setTouched(true);
    if (form.title.trim() === "") return setError(isLogin ? t("fields.edit.enterSite") : t("fields.edit.enterTitle"));
    if (marking && form.notes.trim() === "") return setError(t("fields.edit.writeNoteFirst"));
    const tagProblem = parseTags(form.tags).problem;
    if (tagProblem) return setError(tagProblem);
    const expiresProblem = dateProblem(t("fields.expires.label"), form.expires);
    if (expiresProblem) return setError(expiresProblem);
    void submit();
  };
  const copies = (): CopyField[] =>
    [
      { label: isLogin ? t("fields.label.site") : t("fields.label.title"), value: () => form.title },
      { label: t("fields.label.username"), value: () => form.username },
      { label: t("fields.label.websites"), value: () => cleanUrls(form.urls).join("\n") },
      { label: t("fields.label.notes"), value: () => form.notes },
      { label: t("fields.tags.label"), value: () => form.tags },
    ].filter((c) => c.value() !== "");

  return (
    <Dialog title={t("fields.edit.title", { site: entry.site })} onClose={close} busy={busy} dirty={dirty} description={isLogin ? t("fields.edit.descriptionLogin") : t("fields.edit.description")}>
      <form onSubmit={onSubmit} noValidate className="form">
        {isLogin || !isKnownKind(d.kind) ? null : (
          <div className="field">
            <label htmlFor={kindId}>{t("fields.edit.kind")}</label>
            <select id={kindId} className="input" value={form.kind} disabled={busy} onChange={(e) => set("kind")(e.target.value)}>
              {KINDS.filter((k) => k.id !== "login").map((k) => (
                <option key={k.id} value={k.id}>
                  {k.label}
                </option>
              ))}
            </select>
            {form.kind !== d.kind ? <p className="field-hint">{t("fields.edit.kindHint")}</p> : null}
          </div>
        )}
        <TextField
          label={isLogin ? t("fields.label.site") : t("fields.label.title")}
          value={form.title}
          onChange={set("title")}
          maxLength={LIMITS.title}
          required
          autoFocus
          invalid={touched && form.title.trim() === ""}
        />
        {isLogin ? <TextField label={t("fields.label.username")} value={form.username} onChange={set("username")} maxLength={200} /> : null}
        <WebsitesInput value={form.urls} onChange={set("urls")} disabled={busy} />
        {body !== null ? (
          <p className="field-hint">
            {t(secretNote ? "fields.edit.secretNoteInFields" : d.notes === "" ? "fields.edit.secretNoteBecomesNotes" : "fields.edit.secretNoteBeforeNotes")}
          </p>
        ) : (
          <TextField label={t("fields.label.notes")} value={form.notes} onChange={set("notes")} maxLength={LIMITS.notes} multiline counter />
        )}
        {d.kind === "note" && form.kind === "note" ? <SecretNoteCheckbox checked={secretNote} onChange={setSecretNote} disabled={busy} unmarking={unmarking} /> : null}
        <TagsInput value={form.tags} onChange={set("tags")} />
        <ExpiresInput value={form.expires} onChange={set("expires")} />
        <FavoriteCheckbox checked={form.favorite} onChange={set("favorite")} disabled={busy} />
        <RepromptCheckbox checked={form.reprompt} onChange={set("reprompt")} disabled={busy} clearing={d.reprompt && !form.reprompt} />
        <SubmitProblem error={error} refused={refused} partly={known.current !== began.current} copies={copies} />
        <FormActions busy={busy} label={t("common.save")} busyLabel={t("common.saving")} onCancel={close} />
      </form>
    </Dialog>
  );
}

/** Marks a note secret: its text moves into a hidden field, opened only on request (concept 3.8). */
export function SecretNoteCheckbox({ checked, onChange, disabled, unmarking = false }: { checked: boolean; onChange: (v: boolean) => void; disabled: boolean; unmarking?: boolean }) {
  const { t } = useI18n();
  const id = useId();
  const hintId = useId();
  return (
    <div className="field check-field">
      <label htmlFor={id} className="check-label">
        <input id={id} type="checkbox" checked={checked} disabled={disabled} onChange={(e) => onChange(e.target.checked)} aria-describedby={hintId} />
        {t("fields.secretNote.label")}
      </label>
      <p id={hintId} className="field-hint">
        {unmarking ? t("fields.secretNote.unmarkHint", { max: LIMITS.notes }) : t("fields.secretNote.hint", { max: NOTE_BODY_BYTES })}
      </p>
    </div>
  );
}

/** Tags, separated by commas; a tag filter in the list replaces folders. */
export function TagsInput({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  const { t } = useI18n();
  return (
    <TextField
      label={t("fields.tags.label")}
      value={value}
      onChange={onChange}
      maxLength={LIMITS.tags * (LIMITS.tag + 2)}
      placeholder={t("fields.tags.placeholder")}
      hint={t("fields.tags.hint")}
    />
  );
}

/** The expiry date of the entry (a card, a passport, a contract); empty: none. */
export function ExpiresInput({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  const { t } = useI18n();
  return (
    <div className="expires-input">
      <TextField
        label={t("fields.expires.label")}
        value={value}
        onChange={onChange}
        maxLength={10}
        placeholder={t("fields.date.placeholder")}
        hint={t("fields.expires.hint")}
      />
      {value !== "" ? (
        <button type="button" className="button button-sm" onClick={() => onChange("")}>
          {t("fields.expires.clear")}
        </button>
      ) : null}
    </div>
  );
}

export function FavoriteCheckbox({ checked, onChange, disabled }: { checked: boolean; onChange: (v: boolean) => void; disabled: boolean }) {
  const { t } = useI18n();
  const id = useId();
  return (
    <div className="field check-field">
      <label htmlFor={id} className="check-label">
        <input id={id} type="checkbox" checked={checked} disabled={disabled} onChange={(e) => onChange(e.target.checked)} />
        {t("fields.favorite.label")}
      </label>
    </div>
  );
}

/** The per-entry re-prompt flag (concept 4.2), with what it does and does not do. */
export function RepromptCheckbox({ checked, onChange, disabled, clearing = false }: { checked: boolean; onChange: (v: boolean) => void; disabled: boolean; clearing?: boolean }) {
  const { t } = useI18n();
  const id = useId();
  const hintId = useId();
  return (
    <div className="field check-field">
      <label htmlFor={id} className="check-label">
        <input id={id} type="checkbox" checked={checked} disabled={disabled} onChange={(e) => onChange(e.target.checked)} aria-describedby={hintId} />
        {t("fields.reprompt.label")}
      </label>
      <p id={hintId} className="field-hint">
        {clearing ? t("fields.reprompt.clearing") : t("fields.reprompt.hint")}
      </p>
    </div>
  );
}

/** What a new entry of a kind is for, in the current language. */
function kindDescription(kind: FreeKind): string {
  switch (kind) {
    case "note":
      return t("fields.kind.description.note");
    case "card":
      return t("fields.kind.description.card");
    case "identity":
      return t("fields.kind.description.identity");
    case "other":
      return t("fields.kind.description.other");
  }
}

/**
 * New note, card, identity or other entry (POST /api/entries/kinds) with the built-in fields of its
 * kind. Hidden values stay in uncontrolled inputs (never React state) and go out in the frame.
 */
export function NewKindEntryForm({
  kind,
  firstTotp = false,
  onCancel,
  onSaved,
  onState,
}: {
  kind: FreeKind;
  /** No field of the vault is a one-time code yet (concept 4.1). */
  firstTotp?: boolean;
  onCancel: () => void;
  onSaved: (d: EntryDetails) => void;
  onState: (s: FormState) => void;
}) {
  const { t } = useI18n();
  const builtIns = BUILT_IN[kind];
  // the built-in fields and the body of a secret note leave room for the rest of the field limit
  const extra = useNewFields(LIMITS.fields - builtIns.length - (kind === "note" ? 1 : 0));
  const [title, setTitle] = useState("");
  const [urls, setUrls] = useState<string[]>([]);
  const [notes, setNotes] = useState("");
  const [values, setValues] = useState<Record<string, string>>({});
  const [hiddenFilled, setHiddenFilled] = useState(false);
  // a new card asks for the master passphrase before its number is shown, copied or filled into a browser's form
  // (docs/concepts/browser-extension.md 5.7); the user may turn it off for the card
  const repromptDefault = kind === "card";
  const [reprompt, setReprompt] = useState(repromptDefault);
  const [tags, setTags] = useState("");
  const [expires, setExpires] = useState("");
  const [favorite, setFavorite] = useState(false);
  const [touched, setTouched] = useState(false);
  // a secret note: the text in an uncontrolled textarea (never React state), sent as the note.body field
  const [secretNote, setSecretNote] = useState(false);
  const bodyRef = useRef<HTMLTextAreaElement>(null);
  const carried = useRef("");
  const [bodyFilled, setBodyFilled] = useState(false);
  const bodyId = useId();
  const bodyHintId = useId();
  const toggleSecretNote = (on: boolean) => {
    if (on) {
      carried.current = notes; // the textarea starts with what was typed as notes
      setNotes("");
      setBodyFilled(notes !== "");
    } else {
      setNotes(bodyRef.current?.value ?? ""); // whole, also if it is too long for notes: saving says so
      setBodyFilled(false);
    }
    setSecretNote(on);
  };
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
    fields.push(...extra.build());
    const body = secretNote ? (bodyRef.current?.value ?? "") : "";
    if (body !== "") fields.push({ spec: { kind: "hidden", label: t("fields.builtIn.noteBody"), role: NOTE_BODY, value: null }, secret: body });
    return { kind, title: title.trim(), urls: cleanUrls(urls), notes, tags: parseTags(tags).tags, favorite, expires: expires.trim() === "" ? null : parseDateInput(expires), reprompt, fields };
  };

  const { busy, error, setError, refused, submit } = useSubmit(
    () => api.createKindEntry(build()),
    (details) => {
      for (const ref of Object.values(hiddenRefs)) if (ref.current) ref.current.value = "";
      if (bodyRef.current) bodyRef.current.value = "";
      carried.current = "";
      extra.clear();
      onSaved(details);
    },
  );

  const dirty = title !== "" || cleanUrls(urls).length > 0 || notes !== "" || Object.values(values).some((v) => v !== "") || hiddenFilled || bodyFilled || reprompt !== repromptDefault || tags !== "" || favorite || expires !== "" || extra.dirty;
  const description = kindDescription(kind);
  useEffect(() => onState({ busy, dirty, description }), [busy, dirty, description, onState]);

  const onSubmit = (e: FormEvent) => {
    e.preventDefault();
    setTouched(true);
    if (title.trim() === "") return setError(t("fields.edit.enterTitle"));
    // without a text there is no secret field, and the entry would open as an ordinary note
    if (secretNote && !(bodyRef.current?.value ?? "").trim()) return setError(t("fields.edit.writeNoteFirst"));
    if (secretNote && utf8Length(bodyRef.current?.value ?? "") > NOTE_BODY_BYTES) {
      return setError(t("fields.secretNote.tooLong", { max: NOTE_BODY_BYTES }));
    }
    if (notes.length > LIMITS.notes) return setError(t(kind === "note" ? "fields.edit.newNoteTooLong" : "server.TEXT_TOO_LONG.notes", { max: LIMITS.notes }));
    const tagProblem = parseTags(tags).problem;
    if (tagProblem) return setError(tagProblem);
    const expiresProblem = dateProblem(t("fields.expires.label"), expires);
    if (expiresProblem) return setError(expiresProblem);
    for (const f of builtIns) {
      if (f.kind !== "date") continue;
      const problem = dateProblem(f.label, values[f.role] ?? "");
      if (problem) return setError(problem);
    }
    const fieldProblem = extra.problem();
    if (fieldProblem) return setError(fieldProblem);
    void submit();
  };

  const copies = (): CopyField[] => [
    { label: t("fields.label.title"), value: () => title },
    ...builtIns.map((f) => (f.kind === "hidden" ? { label: f.label, value: () => hiddenValue(f.role), secret: true } : { label: f.label, value: () => values[f.role] ?? "" })),
    { label: t("fields.label.notes"), value: () => notes },
    ...extra.copies(),
  ].filter((c) => c.value() !== "");

  return (
    <form onSubmit={onSubmit} noValidate className="form">
      <TextField label={t("fields.label.title")} value={title} onChange={setTitle} maxLength={LIMITS.title} required autoFocus invalid={touched && title.trim() === ""} placeholder={kindLabel(kind)} />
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
            placeholder={f.kind === "date" ? (f.role === "card.expiry" ? t("fields.date.placeholderCard") : t("fields.date.placeholder")) : undefined}
            hint={f.kind === "date" ? t("fields.date.formats") : undefined}
          />
        ),
      )}
      <WebsitesInput value={urls} onChange={setUrls} disabled={busy} />
      {secretNote ? (
        <div className="field">
          <label htmlFor={bodyId}>{t("fields.secretNote.label")}</label>
          <textarea
            ref={bodyRef}
            id={bodyId}
            className="input"
            rows={8}
            defaultValue={carried.current}
            disabled={busy}
            autoComplete="off"
            spellCheck={false}
            aria-describedby={bodyHintId}
            onInput={() => setBodyFilled((bodyRef.current?.value ?? "") !== "")}
          />
          <p id={bodyHintId} className="field-hint">
            {t("fields.secretNote.bodyHint", { max: NOTE_BODY_BYTES })}
          </p>
        </div>
      ) : (
        <TextField label={t("fields.label.notes")} value={notes} onChange={setNotes} maxLength={LIMITS.notes} multiline counter />
      )}
      {kind === "note" ? <SecretNoteCheckbox checked={secretNote} onChange={toggleSecretNote} disabled={busy} /> : null}
      <NewFieldsInput fields={extra} disabled={busy} firstTotp={firstTotp} onError={setError} />
      <TagsInput value={tags} onChange={setTags} />
      <ExpiresInput value={expires} onChange={setExpires} />
      <FavoriteCheckbox checked={favorite} onChange={setFavorite} disabled={busy} />
      <RepromptCheckbox checked={reprompt} onChange={setReprompt} disabled={busy} />
      <SubmitProblem error={error} refused={refused} copies={copies} />
      <FormActions busy={busy} label={t("fields.newEntry.create")} busyLabel={t("common.saving")} onCancel={onCancel} />
    </form>
  );
}
