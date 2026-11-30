import { useState, type FormEvent } from "react";
import { api, ApiError } from "../api/client";
import type { Entry, EntryFields, Policy } from "../api/types";
import { useApp } from "../context";
import { safeHttpUrl } from "../lib/format";
import { Dialog } from "./Dialog";
import { TextField } from "./Field";
import { DEFAULT_POLICY, PolicyFields, policyError } from "./PolicyFields";

const EMPTY_FIELDS: EntryFields = { site: "", url: "", username: "", notes: "" };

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

export function AddEntryDialog({ onClose, onSaved }: { onClose: () => void; onSaved: (e: Entry) => void }) {
  const [fields, setFields] = useState<EntryFields>(EMPTY_FIELDS);
  const [policy, setPolicy] = useState<Policy>(DEFAULT_POLICY);
  const [touched, setTouched] = useState(false);
  const { busy, error, setError, submit } = useSubmit(() => api.createEntry({ ...trimmed(fields), policy }), onSaved);
  const siteMissing = fields.site.trim() === "";

  const onSubmit = (e: FormEvent) => {
    e.preventDefault();
    setTouched(true);
    if (siteMissing) return setError("Enter a site name.");
    const pe = policyError(policy);
    if (pe) return setError(pe);
    void submit();
  };

  return (
    <Dialog title="New entry" onClose={onClose} busy={busy} description="A new random password is derived from your master passphrase and a fresh token.">
      <form onSubmit={onSubmit} noValidate className="form">
        <EntryFieldInputs value={fields} onChange={setFields} siteInvalid={touched && siteMissing} />
        <PolicyFields policy={policy} onChange={setPolicy} disabled={busy} />
        <FormError message={error} />
        <FormActions busy={busy} label="Create entry" busyLabel="Creating…" onCancel={onClose} />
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
  const cleanToken = token.replace(/\s+/g, "");
  const { busy, error, setError, submit } = useSubmit(() => api.importEntry({ ...trimmed(fields), token: cleanToken }), onSaved);
  const siteMissing = fields.site.trim() === "";
  const tokenInvalid = !cleanToken.startsWith("spm1:");

  const onSubmit = (e: FormEvent) => {
    e.preventDefault();
    setTouched(true);
    if (siteMissing) return setError("Enter a site name.");
    if (tokenInvalid) return setError("Paste a token that starts with spm1:");
    void submit();
  };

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

export function RotateDialog({ entry, onClose, onSaved }: { entry: Entry; onClose: () => void; onSaved: (e: Entry) => void }) {
  const [policy, setPolicy] = useState<Policy>({ ...entry.policy });
  const { busy, error, setError, submit } = useSubmit(() => api.rotateEntry(entry.id, policy), onSaved);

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
        <>
          <p>
            A new token and password replace the current ones. The old password stays available under{" "}
            <strong>Previous passwords</strong> (the last 5 are kept), so you can still log in to change it on the site.
          </p>
        </>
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
