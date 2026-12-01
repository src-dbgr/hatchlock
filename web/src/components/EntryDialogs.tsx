import { useEffect, useId, useRef, useState, type FormEvent } from "react";
import { api, ApiError, needsMasterForImport, UNLOCK_FAILURE_MESSAGES, unlockFailure } from "../api/client";
import type { Entry, EntryFields, ImportEntry, Policy } from "../api/types";
import { useApp } from "../context";
import { duplicateKey, entryFieldsProblem, FIELD_LIMITS, findDuplicate, MAX_STORED_PASSWORD, storedPasswordProblem, trimmedFields } from "../lib/entryFields";
import { safeHttpUrl } from "../lib/format";
import { Dialog } from "./Dialog";
import { TextField } from "./Field";
import { AlertIcon } from "./Icons";
import { PassphraseInput } from "./PassphraseInput";
import { DEFAULT_POLICY, PolicyFields, policyError } from "./PolicyFields";

const EMPTY_FIELDS: EntryFields = { site: "", url: "", username: "", notes: "" };

const sameFields = (a: EntryFields, b: EntryFields): boolean =>
  a.site === b.site && a.url === b.url && a.username === b.username && a.notes === b.notes;

const samePolicy = (a: Policy, b: Policy): boolean => a.length === b.length && a.classes === b.classes;

/** Shared submit logic: busy flag, inline errors for 400/404/409, everything else global. */
function useSubmit<T>(run: () => Promise<T>, onDone: (value: T) => void) {
  const { handleError } = useApp();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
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
      if (err instanceof ApiError && err.kind === "invalid") setError(err.message);
      else handleError(err);
    }
  };
  return { busy, error, setError, submit };
}

function EntryFieldInputs({ value, onChange, siteInvalid }: { value: EntryFields; onChange: (f: EntryFields) => void; siteInvalid: boolean }) {
  const set = (key: keyof EntryFields) => (v: string) => onChange({ ...value, [key]: v });
  const urlHint =
    value.url.trim() !== "" && safeHttpUrl(value.url) === null
      ? "Only http:// and https:// addresses are shown as links."
      : undefined;
  return (
    <>
      <TextField label="Site" value={value.site} onChange={set("site")} maxLength={FIELD_LIMITS.site} required autoFocus invalid={siteInvalid} placeholder="github.com" />
      <TextField label="URL" value={value.url} onChange={set("url")} maxLength={FIELD_LIMITS.url} inputMode="url" placeholder="https://github.com/login" hint={urlHint} />
      <TextField label="Username" value={value.username} onChange={set("username")} maxLength={FIELD_LIMITS.username} />
      <TextField label="Notes" value={value.notes} onChange={set("notes")} maxLength={FIELD_LIMITS.notes} multiline counter />
    </>
  );
}

function FormActions({ busy, label, busyLabel, onCancel, disabled = false }: { busy: boolean; label: string; busyLabel: string; onCancel: () => void; disabled?: boolean }) {
  return (
    <div className="dialog-actions">
      <button type="button" className="button" onClick={onCancel} disabled={busy}>
        Cancel
      </button>
      <button type="submit" className="button button-primary" disabled={busy || disabled}>
        {busy ? <span className="spinner" aria-hidden="true" /> : null}
        {busy ? busyLabel : label}
      </button>
    </div>
  );
}

function FormError({ message }: { message: string | null }) {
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
  const onInput = () => setFilled((ref.current?.value ?? "") !== "");
  return { ref, invalid, setInvalid, validate, take, filled, onInput };
}

type PasswordSource = "generate" | "existing";

/**
 * New entry with a generated or a saved password. `entries` is the loaded list: an
 * entry with the same site and username (case-insensitive) asks for a second confirmation.
 */
export function AddEntryDialog({ entries, onClose, onSaved }: { entries: readonly Entry[]; onClose: () => void; onSaved: (e: Entry) => void }) {
  const [fields, setFields] = useState<EntryFields>(EMPTY_FIELDS);
  const [policy, setPolicy] = useState<Policy>(DEFAULT_POLICY);
  const [source, setSource] = useState<PasswordSource>("generate");
  const [touched, setTouched] = useState(false);
  // Key (site + username) of the duplicate the user was warned about; a second submit with it saves.
  const [warnedKey, setWarnedKey] = useState<string | null>(null);
  const secret = useSecretInput();
  const choiceName = useId();
  const { busy, error, setError, submit } = useSubmit(
    (): Promise<Entry> =>
      source === "generate" ? api.createEntry({ ...trimmedFields(fields), policy }) : api.createStoredEntry(trimmedFields(fields), secret.take()),
    onSaved,
  );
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
  const dirty = !sameFields(fields, EMPTY_FIELDS) || !samePolicy(policy, DEFAULT_POLICY) || source !== "generate" || secret.filled;

  const onSubmit = (e: FormEvent) => {
    e.preventDefault();
    setTouched(true);
    const fieldProblem = entryFieldsProblem(fields);
    if (fieldProblem) return setError(fieldProblem);
    const problem = source === "generate" ? policyError(policy) : secret.validate();
    if (problem) return setError(problem);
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

  const saveLabel = source === "generate" ? "Create entry" : "Save entry";

  return (
    <Dialog
      title="New entry"
      onClose={onClose}
      busy={busy}
      dirty={dirty}
      description={
        source === "generate"
          ? "A new random password is generated from the vault's key and a fresh token."
          : "Keep a password you already use. It is saved encrypted in the vault."
      }
    >
      <form onSubmit={onSubmit} noValidate className="form">
        <EntryFieldInputs value={fields} onChange={setFields} siteInvalid={touched && siteMissing} />
        <fieldset className="choice" disabled={busy}>
          <legend>Password</legend>
          <label className="choice-option">
            <input type="radio" name={choiceName} checked={source === "generate"} onChange={() => choose("generate")} />
            <span>
              <strong>Generate a password</strong>
              <span className="choice-hint">Random, generated from the vault's key – the password itself is never saved, and changing your master passphrase doesn't change it.</span>
            </span>
          </label>
          <label className="choice-option">
            <input type="radio" name={choiceName} checked={source === "existing"} onChange={() => choose("existing")} />
            <span>
              <strong>Save an existing password</strong>
              <span className="choice-hint">For a password you keep using. It is saved encrypted in the vault.</span>
            </span>
          </label>
        </fieldset>
        {source === "generate" ? (
          <PolicyFields policy={policy} onChange={setPolicy} disabled={busy} />
        ) : (
          <PassphraseInput
            label="Existing password"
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
        {warned && duplicate ? (
          <p ref={warningRef} className="warning small" role="alert" tabIndex={-1}>
            <AlertIcon />
            <span>
              There is already an entry for {duplicate.site}
              {duplicate.username ? ` with the username ${duplicate.username}` : " without a username"}. Select “
              {saveLabel} anyway” to add another one.
            </span>
          </p>
        ) : null}
        <FormError message={error} />
        <FormActions busy={busy} label={warned ? `${saveLabel} anyway` : saveLabel} busyLabel="Saving…" onCancel={onClose} />
      </form>
    </Dialog>
  );
}

export function EditEntryDialog({ entry, onClose, onSaved }: { entry: Entry; onClose: () => void; onSaved: (e: Entry) => void }) {
  const initial: EntryFields = { site: entry.site, url: entry.url, username: entry.username, notes: entry.notes };
  const [fields, setFields] = useState<EntryFields>(initial);
  const { busy, error, setError, submit } = useSubmit(() => api.updateEntry(entry.id, trimmedFields(fields)), onSaved);
  const siteMissing = fields.site.trim() === "";

  const onSubmit = (e: FormEvent) => {
    e.preventDefault();
    const problem = entryFieldsProblem(fields);
    if (problem) return setError(problem);
    void submit();
  };

  return (
    <Dialog
      title={`Edit ${entry.site}`}
      onClose={onClose}
      busy={busy}
      dirty={!sameFields(fields, initial)}
      description="Changing these details does not change the password."
    >
      <form onSubmit={onSubmit} noValidate className="form">
        <EntryFieldInputs value={fields} onChange={setFields} siteInvalid={siteMissing} />
        <FormError message={error} />
        <FormActions busy={busy} label="Save" busyLabel="Saving…" onCancel={onClose} />
      </form>
    </Dialog>
  );
}

export function ImportDialog({ onClose, onSaved }: { onClose: () => void; onSaved: (e: Entry) => void }) {
  const [fields, setFields] = useState<EntryFields>(EMPTY_FIELDS);
  const [token, setToken] = useState("");
  const [touched, setTouched] = useState(false);
  // 400 MASTER_REQUIRED: the token was made outside this vault; ask for the master passphrase once.
  const [pending, setPending] = useState<ImportEntry | null>(null);
  const cleanToken = token.replace(/\s+/g, "");
  const { busy, error, setError, submit } = useSubmit(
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
    if (tokenInvalid) return setError("Paste a token that starts with spm1:");
    void submit();
  };

  if (pending !== null) {
    return <ImportMasterDialog entry={pending} onBack={() => setPending(null)} onClose={onClose} onSaved={onSaved} />;
  }

  return (
    <Dialog
      title="Import token"
      onClose={onClose}
      busy={busy}
      dirty={!sameFields(fields, EMPTY_FIELDS) || token !== ""}
      description="Add an entry for a token you already have. It gives back the same password as before."
    >
      <form onSubmit={onSubmit} noValidate className="form">
        <EntryFieldInputs value={fields} onChange={setFields} siteInvalid={touched && siteMissing} />
        <TextField
          label="Token"
          value={token}
          onChange={setToken}
          maxLength={8000}
          required
          multiline
          mono
          placeholder="spm1:…"
          invalid={touched && tokenInvalid}
          hint="Line breaks and spaces inside the token are ignored."
        />
        <FormError message={error} />
        <FormActions busy={busy} label="Import" busyLabel="Importing…" onCancel={onClose} />
      </form>
    </Dialog>
  );
}

/** Second step of a token import that answered MASTER_REQUIRED. */
function ImportMasterDialog({ entry, onBack, onClose, onSaved }: { entry: ImportEntry; onBack: () => void; onClose: () => void; onSaved: (e: Entry) => void }) {
  const { handleError } = useApp();
  const masterRef = useRef<HTMLInputElement>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const onSubmit = async (e: FormEvent) => {
    e.preventDefault();
    const input = masterRef.current;
    if (!input) return;
    if (input.value === "") {
      setError("Enter your master passphrase.");
      input.focus();
      return;
    }
    setBusy(true);
    setError(null);
    const sending = api.importEntryWithMaster(entry, input.value);
    input.value = "";
    try {
      const saved = await sending;
      setBusy(false);
      onSaved(saved);
    } catch (err) {
      setBusy(false);
      const failure = unlockFailure(err);
      if (failure !== null) setError(UNLOCK_FAILURE_MESSAGES[failure]);
      else if (err instanceof ApiError && err.kind === "invalid") setError(err.message);
      else return handleError(err);
      window.setTimeout(() => masterRef.current?.focus(), 0);
    }
  };

  return (
    <Dialog
      title="Master passphrase needed"
      onClose={onClose}
      busy={busy}
      // The token and the entry details were entered in the step before.
      dirty
      description="This token was created outside this vault. Enter your master passphrase once to add it."
    >
      <form onSubmit={(e) => void onSubmit(e)} noValidate className="form" aria-busy={busy}>
        <PassphraseInput label="Master passphrase" inputRef={masterRef} disabled={busy} autoFocus invalid={error !== null} />
        <FormError message={error} />
        <div className="dialog-actions">
          <button type="button" className="button" onClick={onBack} disabled={busy}>
            Back
          </button>
          <button type="submit" className="button button-primary" disabled={busy}>
            {busy ? <span className="spinner" aria-hidden="true" /> : null}
            {busy ? "Importing…" : "Add entry"}
          </button>
        </div>
      </form>
    </Dialog>
  );
}

/** Replaces the saved password of a STORED entry with another existing password. */
export function ChangePasswordDialog({ entry, onClose, onSaved }: { entry: Entry; onClose: () => void; onSaved: (e: Entry) => void }) {
  const secret = useSecretInput();
  const { busy, error, setError, submit } = useSubmit(() => api.changeStoredPassword(entry.id, secret.take()), onSaved);

  const onSubmit = (e: FormEvent) => {
    e.preventDefault();
    const problem = secret.validate();
    if (problem) return setError(problem);
    void submit();
  };

  return (
    <Dialog
      title={`Change saved password for ${entry.site}`}
      onClose={onClose}
      busy={busy}
      dirty={secret.filled}
      description={
        <p>
          Enter the password you now use on the site. The current one becomes <strong>Previous password 1</strong>.
        </p>
      }
    >
      <form onSubmit={onSubmit} noValidate className="form">
        <PassphraseInput
          label="New password"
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
        <FormError message={error} />
        <FormActions busy={busy} label="Save password" busyLabel="Saving…" onCancel={onClose} />
      </form>
    </Dialog>
  );
}

export function RotateDialog({ entry, onClose, onSaved }: { entry: Entry; onClose: () => void; onSaved: (e: Entry) => void }) {
  const initial = entry.policy ?? DEFAULT_POLICY;
  const [policy, setPolicy] = useState<Policy>({ ...initial });
  const { busy, error, setError, submit } = useSubmit(() => api.rotateEntry(entry.id, policy), onSaved);
  const stored = entry.kind === "STORED";

  const onSubmit = (e: FormEvent) => {
    e.preventDefault();
    const pe = policyError(policy);
    if (pe) return setError(pe);
    void submit();
  };

  return (
    <Dialog
      title={`New password for ${entry.site}`}
      onClose={onClose}
      busy={busy}
      dirty={!samePolicy(policy, initial)}
      description={
        stored ? (
          <p>
            A generated password replaces the saved one: from now on it is generated from the vault's key and a new
            token. The saved password becomes <strong>Previous password 1</strong> (the last 5 are kept), so you can
            still log in to change it on the site.
          </p>
        ) : (
          <p>
            A new token and password replace the current ones. The old password becomes{" "}
            <strong>Previous password 1</strong> (the last 5 are kept), so you can still log in to change it on the site.
          </p>
        )
      }
    >
      <form onSubmit={onSubmit} noValidate className="form">
        <PolicyFields policy={policy} onChange={setPolicy} disabled={busy} />
        <FormError message={error} />
        <FormActions busy={busy} label="Create new password" busyLabel="Creating…" onCancel={onClose} />
      </form>
    </Dialog>
  );
}
