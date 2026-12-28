import { useEffect, useId, useRef, useState, type FormEvent } from "react";
import { api, ApiError, isReadOnlyRefusal, needsMasterForImport, UNLOCK_FAILURE_MESSAGES, unlockFailure } from "../api/client";
import type { Entry, EntryFields, ImportEntry, KindName, NewLogin, Policy } from "../api/types";
import { useApp } from "../context";
import { useI18n } from "../i18n";
import { entryFromDetails, kindLabel, KINDS, parseDateInput, parseTags } from "../lib/entryModel";
import { cleanUrls, dateProblem, ExpiresInput, FavoriteCheckbox, NewKindEntryForm, RepromptCheckbox, TagsInput, WebsitesInput } from "./KindEntryForms";
import { NewFieldsInput, useNewFields } from "./NewFieldsInput";
import { duplicateKey, entryFieldLabel, entryFieldsProblem, FIELD_LIMITS, findDuplicate, MAX_STORED_PASSWORD, storedPasswordProblem, trimmedFields } from "../lib/entryFields";
import { safeHttpUrl } from "../lib/format";
import { Dialog } from "./Dialog";
import { TextField } from "./Field";
import { AlertIcon, ChevronIcon } from "./Icons";
import { KeyFilePicker, useReEntryKeyFile } from "./KeyFilePicker";
import { PassphraseInput } from "./PassphraseInput";
import { ReadOnlyRefusal, useReadOnlyControl, writeTitle, type CopyField } from "./ReadOnly";
import { DEFAULT_POLICY, PolicyFields, policyError } from "./PolicyFields";

const EMPTY_FIELDS: EntryFields = { site: "", url: "", username: "", notes: "" };

const sameFields = (a: EntryFields, b: EntryFields): boolean =>
  a.site === b.site && a.url === b.url && a.username === b.username && a.notes === b.notes;

const samePolicy = (a: Policy, b: Policy): boolean => a.length === b.length && a.classes === b.classes;

/**
 * Shared submit logic: busy flag, inline errors for 400/404/409, everything else global. A save
 * refused with 409 VAULT_READ_ONLY sets `refused` (the form keeps its content and offers Copy
 * buttons) and re-reads the state, so that the app shows the vault as read-only.
 */
export function useSubmit<T>(run: () => Promise<T>, onDone: (value: T) => void) {
  const { handleError, refreshInfo } = useApp();
  const [busy, setBusy] = useState(false);
  const [error, setErrorState] = useState<string | null>(null);
  const [refused, setRefused] = useState<string | null>(null);
  const setError = (message: string | null) => {
    setErrorState(message);
    if (message !== null) setRefused(null);
  };
  const submit = async (e?: FormEvent) => {
    e?.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const value = await run();
      setBusy(false);
      onDone(value);
    } catch (err) {
      setBusy(false);
      if (isReadOnlyRefusal(err)) {
        setRefused(err.message);
        void refreshInfo();
      } else if (err instanceof ApiError && err.kind === "invalid") setError(err.message);
      else handleError(err);
    }
  };
  return { busy, error, setError, refused, submit };
}

/** Copy buttons for the descriptive fields of a refused save (see ReadOnlyRefusal); empty ones are left out. */
function fieldCopies(fields: EntryFields): CopyField[] {
  const all: CopyField[] = [
    { label: entryFieldLabel("site"), value: () => fields.site },
    { label: entryFieldLabel("url"), value: () => fields.url },
    { label: entryFieldLabel("username"), value: () => fields.username },
    { label: entryFieldLabel("notes"), value: () => fields.notes },
  ];
  return all.filter((f) => f.value() !== "");
}

/** The inline error, or the read-only refusal with Copy buttons for what the form holds. */
export function SubmitProblem({ error, refused, copies }: { error: string | null; refused: string | null; copies: () => CopyField[] }) {
  if (refused !== null) return <ReadOnlyRefusal message={refused} fields={copies()} />;
  return <FormError message={error} />;
}

/**
 * Site, URL, username and notes. With {@code websites} (a new login in a vault with kinds) the single URL
 * field becomes the list of websites, as in the edit dialog: the first is the main one.
 */
function EntryFieldInputs({
  value,
  onChange,
  siteInvalid,
  websites,
}: {
  value: EntryFields;
  onChange: (f: EntryFields) => void;
  siteInvalid: boolean;
  websites?: { urls: string[]; onChange: (urls: string[]) => void; disabled: boolean } | undefined;
}) {
  const { t } = useI18n();
  const set = (key: keyof EntryFields) => (v: string) => onChange({ ...value, [key]: v });
  const urlHint = value.url.trim() !== "" && safeHttpUrl(value.url) === null ? t("entries.field.urlHint") : undefined;
  return (
    <>
      <TextField label={t("entries.field.site")} value={value.site} onChange={set("site")} maxLength={FIELD_LIMITS.site} required autoFocus invalid={siteInvalid} placeholder="github.com" />
      {websites ? (
        <WebsitesInput value={websites.urls} onChange={websites.onChange} disabled={websites.disabled} />
      ) : (
        <TextField label={t("entries.field.url")} value={value.url} onChange={set("url")} maxLength={FIELD_LIMITS.url} inputMode="url" placeholder="https://github.com/login" hint={urlHint} />
      )}
      <TextField label={t("entries.field.username")} value={value.username} onChange={set("username")} maxLength={FIELD_LIMITS.username} />
      <TextField label={t("entries.field.notes")} value={value.notes} onChange={set("notes")} maxLength={FIELD_LIMITS.notes} multiline counter />
    </>
  );
}

/** Cancel and save; saving is disabled while the vault is read-only (the form stays open with its content). */
export function FormActions({ busy, label, busyLabel, onCancel, disabled = false }: { busy: boolean; label: string; busyLabel: string; onCancel: () => void; disabled?: boolean }) {
  const { info } = useApp();
  const { t } = useI18n();
  const readOnly = info.readOnly !== null;
  const ro = useReadOnlyControl();
  return (
    <div className="dialog-actions">
      {ro.reason}
      <button type="button" className="button" onClick={onCancel} disabled={busy}>
        {t("common.cancel")}
      </button>
      <button type="submit" className="button button-primary" disabled={busy || disabled || readOnly} title={writeTitle(info)} {...ro.a11y}>
        {busy ? <span className="spinner" aria-hidden="true" /> : null}
        {busy ? busyLabel : label}
      </button>
    </div>
  );
}

export function FormError({ message }: { message: string | null }) {
  return message ? (
    <p className="form-error" role="alert">
      {message}
    </p>
  ) : null;
}

/**
 * Uncontrolled password field for an existing password plus its validation state.
 * `take()` returns the value and clears the input right away. `filled` (whether
 * anything was typed) marks the dialog as dirty without keeping the value in state.
 */
function useSecretInput() {
  const ref = useRef<HTMLInputElement>(null);
  const [invalid, setInvalid] = useState(false);
  const [filled, setFilled] = useState(false);
  const validate = (): string | null => {
    const problem = storedPasswordProblem(ref.current?.value ?? "");
    setInvalid(problem !== null);
    if (problem !== null) ref.current?.focus();
    return problem;
  };
  const take = (): string => {
    const input = ref.current;
    const value = input?.value ?? "";
    if (input) input.value = "";
    setFilled(false);
    return value;
  };
  /** Puts a taken value back (a save refused because the vault is read-only: nothing typed is lost). */
  const restore = (value: string) => {
    if (ref.current) ref.current.value = value;
    setFilled(value !== "");
  };
  /** Sends the taken value; puts it back if the vault refused the save as read-only. */
  const send = async <T,>(save: (value: string) => Promise<T>): Promise<T> => {
    const value = take();
    try {
      return await save(value);
    } catch (err) {
      if (isReadOnlyRefusal(err)) restore(value);
      throw err;
    }
  };
  const onInput = () => setFilled((ref.current?.value ?? "") !== "");
  const copy = (label: string): CopyField => ({ label, value: () => ref.current?.value ?? "", secret: true });
  return { ref, invalid, setInvalid, validate, take, send, copy, filled, onInput };
}

type PasswordSource = "generate" | "existing";

/** What a form inside a shared dialog tells the dialog. */
export interface FormState {
  busy: boolean;
  dirty: boolean;
  description: string;
}

/**
 * New entry: a login (with a generated or a saved password) or, in a vault with kinds, a note,
 * card, identity or other entry. `entries` is the loaded list: a login with the same site and
 * username (case-insensitive) asks for a second confirmation.
 */
export function AddEntryDialog({
  entries,
  kinds,
  onClose,
  onSaved,
}: {
  entries: readonly Entry[];
  /** The vault has entry kinds (format 7). */
  kinds: boolean;
  onClose: () => void;
  onSaved: (e: Entry) => void;
}) {
  const { t, language } = useI18n();
  const [kind, setKind] = useState<KindName>("login");
  // no field of the vault is a one-time code yet: a new one says what that costs (concept 4.1)
  const firstTotp = !entries.some((e) => e.details?.fields.some((f) => f.kind === "totp"));
  const [state, setState] = useState<FormState>({ busy: false, dirty: false, description: "" });
  const kindId = useId();
  // a kind switch would drop what was typed: asked first
  const [pendingKind, setPendingKind] = useState<KindName | null>(null);
  const keepRef = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    if (pendingKind !== null) keepRef.current?.focus();
  }, [pendingKind]);
  const choose = (next: KindName) => {
    if (next === kind) return setPendingKind(null);
    if (state.dirty) setPendingKind(next);
    else setKind(next);
  };
  return (
    <Dialog title={t("entries.add.title")} onClose={onClose} busy={state.busy} dirty={state.dirty} description={state.description}>
      {kinds ? (
        <div className="field kind-field">
          <label htmlFor={kindId}>{t("entries.add.kind")}</label>
          <select id={kindId} className="input" value={kind} disabled={state.busy} onChange={(e) => choose(e.target.value as KindName)}>
            {KINDS.map((k) => (
              <option key={k.id} value={k.id}>
                {kindLabel(k.id)}
              </option>
            ))}
          </select>
          {pendingKind !== null ? (
            <div className="warning small kind-switch" role="alert">
              <AlertIcon />
              <div>
                <p>
                  {t("entries.add.switchWarning", {
                    kind: kindLabel(pendingKind),
                    // an English kind is a common noun in the sentence; German nouns keep their capital
                    current: language === "en" ? kindLabel(kind).toLowerCase() : kindLabel(kind),
                  })}
                </p>
                <div className="convert-actions">
                  <button ref={keepRef} type="button" className="button button-sm" onClick={() => setPendingKind(null)}>
                    {t("dialog.keepEditing")}
                  </button>
                  <button
                    type="button"
                    className="button button-sm button-danger"
                    onClick={() => {
                      setKind(pendingKind);
                      setPendingKind(null);
                    }}
                  >
                    {t("entries.add.switchAndClear")}
                  </button>
                </div>
              </div>
            </div>
          ) : null}
        </div>
      ) : null}
      {kind === "login" ? (
        <LoginForm entries={entries} kinds={kinds} firstTotp={firstTotp} onClose={onClose} onSaved={onSaved} onState={setState} />
      ) : (
        <NewKindEntryForm key={kind} kind={kind} firstTotp={firstTotp} onCancel={onClose} onSaved={(d) => onSaved(entryFromDetails(d))} onState={setState} />
      )}
    </Dialog>
  );
}

/**
 * A new login. In a vault with kinds (format 7) it is saved with POST /api/entries/login, which also takes
 * tags, expiry, favourite, re-prompt and fields of its own ("More options"), all in one transaction; an
 * older vault has only site, URL, username and notes.
 */
function LoginForm({
  entries,
  kinds,
  firstTotp,
  onClose,
  onSaved,
  onState,
}: {
  entries: readonly Entry[];
  kinds: boolean;
  firstTotp: boolean;
  onClose: () => void;
  onSaved: (e: Entry) => void;
  onState: (s: FormState) => void;
}) {
  const { t } = useI18n();
  const [fieldsState, setFields] = useState<EntryFields>(EMPTY_FIELDS);
  const [urls, setUrls] = useState<string[]>([]);
  // With kinds the websites list holds the URLs; the main website stands in for the URL field
  // (duplicate check, validation, read-only copies).
  const fields: EntryFields = kinds ? { ...fieldsState, url: cleanUrls(urls)[0] ?? "" } : fieldsState;
  const [tags, setTags] = useState("");
  const [expires, setExpires] = useState("");
  const [favorite, setFavorite] = useState(false);
  const [reprompt, setReprompt] = useState(false);
  const extra = useNewFields();
  const [optionsOpen, setOptionsOpen] = useState(false);
  const optionsId = useId();
  const [policy, setPolicy] = useState<Policy>(DEFAULT_POLICY);
  const [source, setSource] = useState<PasswordSource>("generate");
  const [touched, setTouched] = useState(false);
  // Key (site + username) of the duplicate the user was warned about; a second submit with it saves.
  const [warnedKey, setWarnedKey] = useState<string | null>(null);
  const secret = useSecretInput();
  const choiceName = useId();
  const login = (withPolicy: Policy | null): NewLogin => {
    const f = trimmedFields(fields);
    return {
      title: f.site,
      username: f.username,
      urls: cleanUrls(urls),
      notes: f.notes,
      tags: parseTags(tags).tags,
      favorite,
      expires: expires.trim() === "" ? null : parseDateInput(expires),
      reprompt,
      policy: withPolicy,
      fields: extra.build(),
    };
  };
  const save = (): Promise<Entry> => {
    if (!kinds) {
      return source === "generate"
        ? api.createEntry({ ...trimmedFields(fields), policy })
        : secret.send((password) => api.createStoredEntry(trimmedFields(fields), password));
    }
    return source === "generate" ? api.createLogin(login(policy), "") : secret.send((password) => api.createLogin(login(null), password));
  };
  const { busy, error, setError, refused, submit } = useSubmit(save, (entry) => {
    extra.clear();
    onSaved(entry);
  });
  const siteMissing = fields.site.trim() === "";
  const duplicate = findDuplicate(entries, fields);
  const warned = duplicate !== null && warnedKey === duplicateKey(fields);
  // The warning appears at the end of a possibly scrolled dialog: bring it into view and
  // move focus to it, so the user notices why nothing was saved yet.
  const warningRef = useRef<HTMLParagraphElement>(null);
  useEffect(() => {
    if (warnedKey === null) return;
    const el = warningRef.current;
    el?.scrollIntoView?.({ block: "nearest" });
    el?.focus();
  }, [warnedKey]);
  const dirty =
    !sameFields(fields, EMPTY_FIELDS) ||
    cleanUrls(urls).length > 0 ||
    !samePolicy(policy, DEFAULT_POLICY) ||
    source !== "generate" ||
    secret.filled ||
    tags !== "" ||
    expires !== "" ||
    favorite ||
    reprompt ||
    extra.dirty;

  const onSubmit = (e: FormEvent) => {
    e.preventDefault();
    setTouched(true);
    const fieldProblem = entryFieldsProblem(fields);
    if (fieldProblem) return setError(fieldProblem);
    const problem = source === "generate" ? policyError(policy) : secret.validate();
    if (problem) return setError(problem);
    if (kinds) {
      const optionProblem = parseTags(tags).problem ?? dateProblem(t("entries.field.expires"), expires) ?? extra.problem();
      if (optionProblem) {
        setOptionsOpen(true);
        return setError(optionProblem);
      }
    }
    setError(null);
    if (duplicate !== null && !warned) {
      setWarnedKey(duplicateKey(fields));
      return;
    }
    void submit();
  };

  const choose = (next: PasswordSource) => {
    setSource(next);
    setError(null);
    secret.setInvalid(false);
  };

  const saveLabel = source === "generate" ? t("entries.login.create") : t("entries.login.save");
  const anywayLabel = source === "generate" ? t("entries.login.createAnyway") : t("entries.login.saveAnyway");
  const description = source === "generate" ? t("entries.login.descriptionGenerate") : t("entries.login.descriptionExisting");
  useEffect(() => onState({ busy, dirty, description }), [busy, dirty, description, onState]);

  return (
      <form onSubmit={onSubmit} noValidate className="form">
        <EntryFieldInputs
          value={fields}
          onChange={setFields}
          siteInvalid={touched && siteMissing}
          websites={kinds ? { urls, onChange: setUrls, disabled: busy } : undefined}
        />
        <fieldset className="choice" disabled={busy}>
          <legend>{t("entries.field.password")}</legend>
          <label className="choice-option">
            <input type="radio" name={choiceName} checked={source === "generate"} onChange={() => choose("generate")} />
            <span>
              <strong>{t("entries.login.generate")}</strong>
              <span className="choice-hint">{t("entries.login.generateHint")}</span>
            </span>
          </label>
          <label className="choice-option">
            <input type="radio" name={choiceName} checked={source === "existing"} onChange={() => choose("existing")} />
            <span>
              <strong>{t("entries.login.existing")}</strong>
              <span className="choice-hint">{t("entries.login.existingHint")}</span>
            </span>
          </label>
        </fieldset>
        {source === "generate" ? (
          <PolicyFields policy={policy} onChange={setPolicy} disabled={busy} />
        ) : (
          <PassphraseInput
            label={t("entries.login.existingPassword")}
            inputRef={secret.ref}
            disabled={busy}
            invalid={secret.invalid}
            maxLength={MAX_STORED_PASSWORD}
            onInput={() => {
              secret.onInput();
              if (secret.invalid) {
                secret.setInvalid(false);
                setError(null);
              }
            }}
          />
        )}
        {kinds ? (
          <section className={`options-section${optionsOpen ? " is-open" : ""}`}>
            <button type="button" className="disclosure" aria-expanded={optionsOpen} aria-controls={optionsId} onClick={() => setOptionsOpen((o) => !o)}>
              <span className="disclosure-label">{t("entries.login.moreOptions")}</span>
              {extra.rows.length > 0 ? <span className="badge">{t("entries.login.fieldCount", { count: extra.rows.length })}</span> : null}
              <ChevronIcon className="disclosure-chevron" />
            </button>
            <div id={optionsId} className="options-body" hidden={!optionsOpen}>
              <TagsInput value={tags} onChange={setTags} />
              <ExpiresInput value={expires} onChange={setExpires} />
              <FavoriteCheckbox checked={favorite} onChange={setFavorite} disabled={busy} />
              <RepromptCheckbox checked={reprompt} onChange={setReprompt} disabled={busy} />
              <NewFieldsInput fields={extra} disabled={busy} firstTotp={firstTotp} onError={setError} />
            </div>
          </section>
        ) : null}
        {warned && duplicate ? (
          <p ref={warningRef} className="warning small" role="alert" tabIndex={-1}>
            <AlertIcon />
            <span>
              {duplicate.username
                ? t("entries.login.duplicateWithUsername", { site: duplicate.site, username: duplicate.username, action: anywayLabel })
                : t("entries.login.duplicateWithoutUsername", { site: duplicate.site, action: anywayLabel })}
            </span>
          </p>
        ) : null}
        <SubmitProblem
          error={error}
          refused={refused}
          copies={() => [
            ...fieldCopies(fields),
            ...(source === "existing" ? [secret.copy(t("entries.field.password"))] : []),
            ...(tags !== "" ? [{ label: t("entries.field.tags"), value: () => tags }] : []),
            ...extra.copies(),
          ]}
        />
        <FormActions busy={busy} label={warned ? anywayLabel : saveLabel} busyLabel={t("common.saving")} onCancel={onClose} />
      </form>
  );
}

export function EditEntryDialog({ entry, onClose, onSaved }: { entry: Entry; onClose: () => void; onSaved: (e: Entry) => void }) {
  const { t } = useI18n();
  const initial: EntryFields = { site: entry.site, url: entry.url, username: entry.username, notes: entry.notes };
  const [fields, setFields] = useState<EntryFields>(initial);
  const { busy, error, setError, refused, submit } = useSubmit(() => api.updateEntry(entry.id, trimmedFields(fields)), onSaved);
  const siteMissing = fields.site.trim() === "";

  const onSubmit = (e: FormEvent) => {
    e.preventDefault();
    const problem = entryFieldsProblem(fields);
    if (problem) return setError(problem);
    void submit();
  };
  const copies = () => fieldCopies(fields);

  return (
    <Dialog
      title={t("entries.edit.title", { site: entry.site })}
      onClose={onClose}
      busy={busy}
      dirty={!sameFields(fields, initial)}
      description={t("entries.edit.description")}
    >
      <form onSubmit={onSubmit} noValidate className="form">
        <EntryFieldInputs value={fields} onChange={setFields} siteInvalid={siteMissing} />
        <SubmitProblem error={error} refused={refused} copies={copies} />
        <FormActions busy={busy} label={t("common.save")} busyLabel={t("common.saving")} onCancel={onClose} />
      </form>
    </Dialog>
  );
}

export function ImportDialog({ onClose, onSaved }: { onClose: () => void; onSaved: (e: Entry) => void }) {
  const { t } = useI18n();
  const [fields, setFields] = useState<EntryFields>(EMPTY_FIELDS);
  const [token, setToken] = useState("");
  const [touched, setTouched] = useState(false);
  // 400 MASTER_REQUIRED: the token was made outside this vault; ask for the master passphrase once.
  const [pending, setPending] = useState<ImportEntry | null>(null);
  const cleanToken = token.replace(/\s+/g, "");
  const { busy, error, setError, refused, submit } = useSubmit(
    async (): Promise<Entry | null> => {
      const body: ImportEntry = { ...trimmedFields(fields), token: cleanToken };
      try {
        return await api.importEntry(body);
      } catch (err) {
        if (!needsMasterForImport(err)) throw err;
        setPending(body);
        return null;
      }
    },
    (entry) => {
      if (entry !== null) onSaved(entry);
    },
  );
  const siteMissing = fields.site.trim() === "";
  const tokenInvalid = !cleanToken.startsWith("spm1:");

  const onSubmit = (e: FormEvent) => {
    e.preventDefault();
    setTouched(true);
    const problem = entryFieldsProblem(fields);
    if (problem) return setError(problem);
    if (tokenInvalid) return setError(t("entries.import.tokenInvalid"));
    void submit();
  };

  const copies = () => [...fieldCopies(fields), ...(token !== "" ? [{ label: t("entries.field.token"), value: () => token }] : [])];

  if (pending !== null) {
    return <ImportMasterDialog entry={pending} onBack={() => setPending(null)} onClose={onClose} onSaved={onSaved} />;
  }

  return (
    <Dialog
      title={t("entries.import.title")}
      onClose={onClose}
      busy={busy}
      dirty={!sameFields(fields, EMPTY_FIELDS) || token !== ""}
      description={t("entries.import.description")}
    >
      <form onSubmit={onSubmit} noValidate className="form">
        <EntryFieldInputs value={fields} onChange={setFields} siteInvalid={touched && siteMissing} />
        <TextField
          label={t("entries.field.token")}
          value={token}
          onChange={setToken}
          maxLength={8000}
          required
          multiline
          mono
          placeholder="spm1:…"
          invalid={touched && tokenInvalid}
          hint={t("entries.import.tokenHint")}
        />
        <SubmitProblem error={error} refused={refused} copies={copies} />
        <FormActions busy={busy} label={t("entries.import.submit")} busyLabel={t("entries.import.busy")} onCancel={onClose} />
      </form>
    </Dialog>
  );
}

/**
 * Second step of a token import that answered MASTER_REQUIRED. A vault without a master passphrase has nothing to
 * compare the typed one with, so it is asked for twice.
 */
function ImportMasterDialog({ entry, onBack, onClose, onSaved }: { entry: ImportEntry; onBack: () => void; onClose: () => void; onSaved: (e: Entry) => void }) {
  const { info, handleError, refreshInfo } = useApp();
  const { t } = useI18n();
  const masterRef = useRef<HTMLInputElement>(null);
  const repeatRef = useRef<HTMLInputElement>(null);
  const twice = !info.slots.master;
  const ro = useReadOnlyControl();
  const keyFile = useReEntryKeyFile();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<{ field: "master" | "keyFile" | null; message: string } | null>(null);
  const [refused, setRefused] = useState<string | null>(null);

  const fail = (field: "master" | "keyFile" | null, message: string) => {
    setError({ field, message });
    const target = field === "keyFile" ? keyFile.inputRef : masterRef;
    window.setTimeout(() => target.current?.focus(), 0);
  };

  const onSubmit = async (e: FormEvent) => {
    e.preventDefault();
    const input = masterRef.current;
    if (!input) return;
    if (input.value === "") return fail("master", t("entries.master.missing"));
    if (twice && input.value !== (repeatRef.current?.value ?? "")) return fail("master", t("passkey.token.mismatch"));
    setBusy(true);
    setError(null);
    setRefused(null);
    let bytes: Uint8Array | null = null;
    try {
      const read = await keyFile.read();
      if (!read.ok) {
        setBusy(false);
        return fail("keyFile", read.message);
      }
      bytes = read.bytes;
      const sending = api.importEntryWithMaster(entry, { master: input.value, keyFile: bytes });
      input.value = "";
      if (repeatRef.current) repeatRef.current.value = "";
      const saved = await sending;
      setBusy(false);
      onSaved(saved);
    } catch (err) {
      setBusy(false);
      const failure = unlockFailure(err);
      if (failure === "wrongMaster") fail("master", UNLOCK_FAILURE_MESSAGES[failure]);
      else if (failure !== null) {
        keyFile.force();
        fail("keyFile", UNLOCK_FAILURE_MESSAGES[failure]);
      } else if (isReadOnlyRefusal(err)) {
        setRefused(err.message);
        void refreshInfo();
      } else if (err instanceof ApiError && err.kind === "invalid") fail("master", err.message);
      else handleError(err);
    } finally {
      bytes?.fill(0);
    }
  };

  const copies = (): CopyField[] => [
    ...fieldCopies(entry),
    { label: t("entries.field.token"), value: () => entry.token },
  ];

  return (
    <Dialog
      title={t("entries.master.title")}
      onClose={onClose}
      busy={busy}
      // The token and the entry details were entered in the step before.
      dirty
      description={t(twice ? "passkey.token.description" : "entries.import.masterDescription")}
    >
      <form onSubmit={(e) => void onSubmit(e)} noValidate className="form" aria-busy={busy}>
        <PassphraseInput label={t(twice ? "passkey.token.label" : "entries.master.label")} inputRef={masterRef} disabled={busy} autoFocus invalid={error?.field === "master"} />
        {twice ? (
          <PassphraseInput label={t("passkey.token.repeat")} inputRef={repeatRef} disabled={busy} invalid={error?.field === "master"} />
        ) : null}
        {keyFile.needed ? <KeyFilePicker inputRef={keyFile.inputRef} disabled={busy} invalid={error?.field === "keyFile"} /> : null}
        <SubmitProblem error={error?.message ?? null} refused={refused} copies={copies} />
        <div className="dialog-actions">
          {ro.reason}
          <button type="button" className="button" onClick={onBack} disabled={busy}>
            {t("common.back")}
          </button>
          <button type="submit" className="button button-primary" disabled={busy || info.readOnly !== null} title={writeTitle(info)} {...ro.a11y}>
            {busy ? <span className="spinner" aria-hidden="true" /> : null}
            {busy ? t("entries.import.busy") : t("entries.import.addEntry")}
          </button>
        </div>
      </form>
    </Dialog>
  );
}

/** Replaces the saved password of a STORED entry with another existing password. */
export function ChangePasswordDialog({ entry, onClose, onSaved }: { entry: Entry; onClose: () => void; onSaved: (e: Entry) => void }) {
  const { t, rich } = useI18n();
  const secret = useSecretInput();
  const { busy, error, setError, refused, submit } = useSubmit(
    () => secret.send((password) => api.changeStoredPassword(entry.id, password)),
    onSaved,
  );

  const onSubmit = (e: FormEvent) => {
    e.preventDefault();
    const problem = secret.validate();
    if (problem) return setError(problem);
    void submit();
  };

  return (
    <Dialog
      title={t("entries.changePassword.title", { site: entry.site })}
      onClose={onClose}
      busy={busy}
      dirty={secret.filled}
      description={
        <p>{rich("entries.changePassword.description", { previous: <strong>{t("entries.previousPassword1")}</strong> })}</p>
      }
    >
      <form onSubmit={onSubmit} noValidate className="form">
        <PassphraseInput
          label={t("entries.changePassword.newPassword")}
          inputRef={secret.ref}
          disabled={busy}
          autoFocus
          invalid={secret.invalid}
          maxLength={MAX_STORED_PASSWORD}
          onInput={() => {
            secret.onInput();
            if (secret.invalid) {
              secret.setInvalid(false);
              setError(null);
            }
          }}
        />
        <SubmitProblem error={error} refused={refused} copies={() => [secret.copy(t("entries.changePassword.newPassword"))]} />
        <FormActions busy={busy} label={t("entries.changePassword.submit")} busyLabel={t("common.saving")} onCancel={onClose} />
      </form>
    </Dialog>
  );
}

export function RotateDialog({ entry, onClose, onSaved }: { entry: Entry; onClose: () => void; onSaved: (e: Entry) => void }) {
  const { t, rich } = useI18n();
  const initial = entry.policy ?? DEFAULT_POLICY;
  const [policy, setPolicy] = useState<Policy>({ ...initial });
  const { busy, error, setError, refused, submit } = useSubmit(() => api.rotateEntry(entry.id, policy), onSaved);
  const stored = entry.kind === "STORED";

  const onSubmit = (e: FormEvent) => {
    e.preventDefault();
    const pe = policyError(policy);
    if (pe) return setError(pe);
    void submit();
  };

  return (
    <Dialog
      title={t("entries.rotate.title", { site: entry.site })}
      onClose={onClose}
      busy={busy}
      dirty={!samePolicy(policy, initial)}
      description={
        <p>
          {rich(stored ? "entries.rotate.descriptionStored" : "entries.rotate.description", {
            previous: <strong>{t("entries.previousPassword1")}</strong>,
          })}
        </p>
      }
    >
      <form onSubmit={onSubmit} noValidate className="form">
        <PolicyFields policy={policy} onChange={setPolicy} disabled={busy} />
        <SubmitProblem error={error} refused={refused} copies={() => []} />
        <FormActions busy={busy} label={t("entries.rotate.submit")} busyLabel={t("entries.rotate.busy")} onCancel={onClose} />
      </form>
    </Dialog>
  );
}
