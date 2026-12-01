import { useId, useRef, useState, type FormEvent } from "react";
import { api, ApiError, needsMasterForImport, UNLOCK_FAILURE_MESSAGES, unlockFailure } from "../api/client";
import type { Entry, EntryFields, ImportEntry, Policy } from "../api/types";
import { useApp } from "../context";
import { safeHttpUrl } from "../lib/format";
import { countCodePoints } from "../lib/text";
import { Dialog } from "./Dialog";
import { TextField } from "./Field";
import { PassphraseInput } from "./PassphraseInput";
import { DEFAULT_POLICY, PolicyFields, policyError } from "./PolicyFields";

const EMPTY_FIELDS: EntryFields = { site: "", url: "", username: "", notes: "" };

export const MAX_STORED_PASSWORD = 4096;

/** Problem with an entered existing password, or null. */
export function storedPasswordProblem(password: string): string | null {
  if (password === "") return "Enter the password.";
  if (countCodePoints(password) > MAX_STORED_PASSWORD) return `At most ${MAX_STORED_PASSWORD} characters.`;
  return null;
}

function trimmed(f: EntryFields): EntryFields {
  return { site: f.site.trim(), url: f.url.trim(), username: f.username, notes: f.notes };
}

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
      <TextField label="Site" value={value.site} onChange={set("site")} maxLength={200} required autoFocus invalid={siteInvalid} placeholder="github.com" />
      <TextField label="URL" value={value.url} onChange={set("url")} maxLength={2000} inputMode="url" placeholder="https://github.com/login" hint={urlHint} />
      <TextField label="Username" value={value.username} onChange={set("username")} maxLength={200} />
      <TextField label="Notes" value={value.notes} onChange={set("notes")} maxLength={4000} multiline />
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
 * `take()` returns the value and clears the input right away.
 */
function useSecretInput() {
  const ref = useRef<HTMLInputElement>(null);
  const [invalid, setInvalid] = useState(false);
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
    return value;
  };
  return { ref, invalid, setInvalid, validate, take };
}

type PasswordSource = "generate" | "existing";

export function AddEntryDialog({ onClose, onSaved }: { onClose: () => void; onSaved: (e: Entry) => void }) {
  const [fields, setFields] = useState<EntryFields>(EMPTY_FIELDS);
  const [policy, setPolicy] = useState<Policy>(DEFAULT_POLICY);
  const [source, setSource] = useState<PasswordSource>("generate");
  const [touched, setTouched] = useState(false);
  const secret = useSecretInput();
  const choiceName = useId();
  const { busy, error, setError, submit } = useSubmit(
    (): Promise<Entry> =>
      source === "generate" ? api.createEntry({ ...trimmed(fields), policy }) : api.createStoredEntry(trimmed(fields), secret.take()),
    onSaved,
  );
  const siteMissing = fields.site.trim() === "";

  const onSubmit = (e: FormEvent) => {
    e.preventDefault();
    setTouched(true);
    if (siteMissing) return setError("Enter a site name.");
    const problem = source === "generate" ? policyError(policy) : secret.validate();
    if (problem) return setError(problem);
    void submit();
  };

  const choose = (next: PasswordSource) => {
    setSource(next);
    setError(null);
    secret.setInvalid(false);
  };

  return (
    <Dialog
      title="New entry"
      onClose={onClose}
      busy={busy}
      description={
        source === "generate"
          ? "A new random password is derived from your master passphrase and a fresh token."
          : "Keep a password you already use. It is stored encrypted in the vault."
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
              <span className="choice-hint">Random and derived from your master passphrase – nothing is stored.</span>
            </span>
          </label>
          <label className="choice-option">
            <input type="radio" name={choiceName} checked={source === "existing"} onChange={() => choose("existing")} />
            <span>
              <strong>Use an existing password</strong>
              <span className="choice-hint">Saved encrypted in the vault, for a password you keep.</span>
            </span>
          </label>
        </fieldset>
        {source === "generate" ? (
          <PolicyFields policy={policy} onChange={setPolicy} disabled={busy} />
        ) : (
          <PassphraseInput
            label="Password"
            inputRef={secret.ref}
            disabled={busy}
            invalid={secret.invalid}
            onInput={() => {
              if (secret.invalid) {
                secret.setInvalid(false);
                setError(null);
              }
            }}
          />
        )}
        <FormError message={error} />
        <FormActions busy={busy} label={source === "generate" ? "Create entry" : "Save entry"} busyLabel="Saving…" onCancel={onClose} />
      </form>
    </Dialog>
  );
}

export function EditEntryDialog({ entry, onClose, onSaved }: { entry: Entry; onClose: () => void; onSaved: (e: Entry) => void }) {
  const [fields, setFields] = useState<EntryFields>({ site: entry.site, url: entry.url, username: entry.username, notes: entry.notes });
  const { busy, error, setError, submit } = useSubmit(() => api.updateEntry(entry.id, trimmed(fields)), onSaved);
  const siteMissing = fields.site.trim() === "";

  const onSubmit = (e: FormEvent) => {
    e.preventDefault();
    if (siteMissing) return setError("Enter a site name.");
    void submit();
  };

  return (
    <Dialog title={`Edit ${entry.site}`} onClose={onClose} busy={busy} description="Changing these details does not change the password.">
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
      const body: ImportEntry = { ...trimmed(fields), token: cleanToken };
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
    if (siteMissing) return setError("Enter a site name.");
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
      description="Add an entry for a token you already have. Your master passphrase turns it back into the same password."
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

/** Replaces the password of a saved (STORED) entry with another existing password. */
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
      title={`Change password for ${entry.site}`}
      onClose={onClose}
      busy={busy}
      description={
        <p>
          Enter the password you now use on the site. The current one stays available under{" "}
          <strong>Previous passwords</strong>.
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
          onInput={() => {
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
  const [policy, setPolicy] = useState<Policy>({ ...(entry.policy ?? DEFAULT_POLICY) });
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
      description={
        stored ? (
          <p>
            A generated password replaces the saved one: from now on it is derived from your master passphrase and a new
            token. The current password stays available under <strong>Previous passwords</strong> (the last 5 are kept), so
            you can still log in to change it on the site.
          </p>
        ) : (
          <p>
            A new token and password replace the current ones. The old password stays available under{" "}
            <strong>Previous passwords</strong> (the last 5 are kept), so you can still log in to change it on the site.
          </p>
        )
      }
    >
      <form onSubmit={onSubmit} noValidate className="form">
        <PolicyFields policy={policy} onChange={setPolicy} disabled={busy} />
        <FormError message={error} />
        <FormActions busy={busy} label="Create new password" busyLabel="Rotating…" onCancel={onClose} />
      </form>
    </Dialog>
  );
}
