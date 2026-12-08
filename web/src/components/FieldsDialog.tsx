import { useEffect, useId, useRef, useState, type FormEvent } from "react";
import { api, ApiError, isReadOnlyRefusal } from "../api/client";
import type { Entry, EntryDetails, EntryField, FieldKind, FieldSpec } from "../api/types";
import { useApp } from "../context";
import { detailsOf, FIELD_KINDS, fieldLabel, formatDateValue, isSecretKind, LIMITS, NOTE_BODY, NOTE_BODY_BYTES, parseDateInput, utf8Length } from "../lib/entryModel";
import { canReadQrCodes, QrUnsupported, readQrCode } from "../lib/qr";
import { Dialog } from "./Dialog";
import { FormError } from "./EntryDialogs";
import { TextField } from "./Field";
import { AlertIcon, ArrowDownIcon, ArrowUpIcon, EditIcon, EyeIcon, PlusIcon, TrashIcon } from "./Icons";
import { PassphraseInput } from "./PassphraseInput";
import { useReadOnlyControl, writeTitle } from "./ReadOnly";
import { useReprompt } from "./Reprompt";

type View = { kind: "list" } | { kind: "add" } | { kind: "edit"; field: EntryField } | { kind: "remove"; field: EntryField };

const KNOWN_ROLES = /^(note\.body|card\.(holder|number|expiry|cvv|pin|brand)|id\.(name|email|phone|address|company|birthdate|document))$/;

/**
 * The fields of an entry: add, change, reorder and remove (each a request of its own, answered with
 * the new details). Hidden and TOTP values are typed into uncontrolled inputs and leave in a secret
 * frame; an empty value keeps the current one when a field is changed.
 */
export function FieldsDialog({ entry, firstTotp, onClose, onChanged }: { entry: Entry; firstTotp: boolean; onClose: () => void; onChanged: (d: EntryDetails) => void }) {
  const { info, handleError, refreshInfo } = useApp();
  const confirm = useReprompt();
  const ro = useReadOnlyControl();
  const readOnly = info.readOnly !== null;
  const [details, setDetails] = useState<EntryDetails>(() => detailsOf(entry));
  const [view, setView] = useState<View>({ kind: "list" });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [dirty, setDirty] = useState(false);
  const listRef = useRef<HTMLUListElement>(null);
  const [focusAfter, setFocusAfter] = useState<string | null>(null);

  useEffect(() => {
    if (focusAfter === null || view.kind !== "list") return;
    // a moved field at the top or the bottom has its arrow disabled: the other arrow, else its Edit button
    const [, id] = /^(?:up|down|edit)-(.+)$/.exec(focusAfter) ?? [];
    const candidates = id === undefined ? [focusAfter] : [focusAfter, focusAfter.startsWith("up-") ? `down-${id}` : `up-${id}`, `edit-${id}`];
    for (const key of candidates) {
      const target = listRef.current?.querySelector<HTMLButtonElement>(`[data-focus="${key}"]`) ?? document.querySelector<HTMLButtonElement>(`[data-focus="${key}"]`);
      if (target && !target.disabled) {
        target.focus();
        break;
      }
    }
    setFocusAfter(null);
  }, [focusAfter, view, details]);

  /** Runs a change; true if it was saved. Errors of the input show inline, everything else globally. */
  const change = async (run: () => Promise<EntryDetails>): Promise<boolean> => {
    setBusy(true);
    setError(null);
    try {
      const next = await confirm(run); // a hidden value that becomes text asks first (re-prompt)
      setDetails(next);
      onChanged(next);
      return true;
    } catch (err) {
      if (isReadOnlyRefusal(err)) {
        setError(err.message);
        void refreshInfo();
      } else if (err instanceof ApiError && err.kind === "invalid") setError(err.message);
      else handleError(err);
      return false;
    } finally {
      setBusy(false);
    }
  };

  const back = (focus: string | null = "add") => {
    setView({ kind: "list" });
    setError(null);
    setDirty(false);
    setFocusAfter(focus);
  };

  const move = async (index: number, by: -1 | 1) => {
    const order = details.fields.map((f) => f.id);
    const [id] = order.splice(index, 1);
    order.splice(index + by, 0, id!);
    if (await change(() => api.reorderFields(entry.id, order))) setFocusAfter(`${by < 0 ? "up" : "down"}-${id}`);
  };

  const viewKey = view.kind === "list" ? "list" : `${view.kind}-${"field" in view ? view.field.id : ""}`;
  const fields = details.fields;

  return (
    <Dialog
      title={`Fields of ${details.title}`}
      onClose={onClose}
      busy={busy}
      dirty={dirty}
      viewKey={viewKey}
      description={view.kind === "list" ? "Your own fields and the built-in fields of the kind, in the order shown on the entry." : undefined}
    >
      {view.kind === "list" ? (
        <>
          {fields.length === 0 ? (
            <p className="muted">No fields yet.</p>
          ) : (
            <ul ref={listRef} className="field-list">
              {fields.map((f, i) => (
                <li key={f.id} className="field-list-row">
                  <span className="field-list-name">
                    <strong>{fieldLabel(f)}</strong>
                    <span className="muted small"> · {f.role === NOTE_BODY ? "Secret note" : kindName(f.kind)}</span>
                    {f.kind === "text" && f.value ? <span className="field-list-value">{f.value}</span> : null}
                    {f.kind === "date" && f.value ? <span className="field-list-value">{formatDateValue(f.value)}</span> : null}
                  </span>
                  <span className="field-list-actions">
                    <button
                      type="button"
                      className="icon-button"
                      data-focus={`up-${f.id}`}
                      onClick={() => void move(i, -1)}
                      disabled={busy || readOnly || i === 0}
                      aria-label={`Move ${fieldLabel(f)} up`}
                      title="Move up"
                    >
                      <ArrowUpIcon />
                    </button>
                    <button
                      type="button"
                      className="icon-button"
                      data-focus={`down-${f.id}`}
                      onClick={() => void move(i, 1)}
                      disabled={busy || readOnly || i === fields.length - 1}
                      aria-label={`Move ${fieldLabel(f)} down`}
                      title="Move down"
                    >
                      <ArrowDownIcon />
                    </button>
                    <button
                      type="button"
                      className="icon-button"
                      data-focus={`edit-${f.id}`}
                      onClick={() => setView({ kind: "edit", field: f })}
                      disabled={busy || readOnly || !f.known}
                      aria-label={`Change ${fieldLabel(f)}`}
                      title={f.known ? writeTitle(info, "Change") : "A field of a newer Hatchlock version cannot be changed here"}
                    >
                      <EditIcon />
                    </button>
                    <button
                      type="button"
                      className="icon-button"
                      onClick={() => setView({ kind: "remove", field: f })}
                      disabled={busy || readOnly}
                      aria-label={`Remove ${fieldLabel(f)}`}
                      title={writeTitle(info, "Remove")}
                    >
                      <TrashIcon />
                    </button>
                  </span>
                </li>
              ))}
            </ul>
          )}
          <FormError message={error} />
          <div className="dialog-actions">
            {ro.reason}
            <button type="button" className="button" onClick={onClose} disabled={busy}>
              Done
            </button>
            <button
              type="button"
              className="button button-primary"
              data-autofocus
              data-focus="add"
              onClick={() => setView({ kind: "add" })}
              disabled={busy || readOnly || fields.length >= LIMITS.fields}
              title={writeTitle(info)}
              {...ro.a11y}
            >
              <PlusIcon /> Add field
            </button>
          </div>
        </>
      ) : view.kind === "remove" ? (
        <>
          <p>
            Remove the field <strong>{fieldLabel(view.field)}</strong>?{" "}
            {isSecretKind(view.field.kind) ? "Its hidden value is deleted with it. This cannot be undone." : "This cannot be undone."}
          </p>
          <FormError message={error} />
          <div className="dialog-actions">
            <button type="button" className="button" onClick={() => back(`edit-${view.field.id}`)} disabled={busy} data-autofocus>
              Cancel
            </button>
            <button
              type="button"
              className="button button-danger"
              disabled={busy}
              onClick={() => {
                void change(() => api.removeField(entry.id, view.field.id)).then((ok) => {
                  if (ok) back();
                });
              }}
            >
              {busy ? <span className="spinner" aria-hidden="true" /> : null}
              Remove field
            </button>
          </div>
        </>
      ) : (
        <FieldForm
          key={viewKey}
          field={view.kind === "edit" ? view.field : null}
          firstTotp={firstTotp && !details.fields.some((f) => f.kind === "totp")}
          busy={busy}
          error={error}
          setError={setError}
          onDirty={setDirty}
          onReveal={(field) => confirm(() => api.fieldValue(entry.id, field.id))}
          onCancel={() => back(view.kind === "edit" ? `edit-${view.field.id}` : "add")}
          onSave={async (spec, secret) => {
            const ok = await change(() => (view.kind === "edit" ? api.updateField(entry.id, view.field.id, spec, secret) : api.addField(entry.id, spec, secret)));
            if (ok) back(view.kind === "edit" ? `edit-${view.field.id}` : "add");
            return ok;
          }}
        />
      )}
    </Dialog>
  );
}

/**
 * The first one-time code of a vault (concept 4.1): what a code next to its password costs, and how
 * to keep the codes apart.
 */
export function SameVaultNotice() {
  return (
    <div className="warning small same-vault" role="note">
      <AlertIcon />
      <span>
        A one-time code in the same vault as its password turns two factors into one for anyone who opens the vault. To
        keep them apart, keep your one-time codes in a second vault with its own master passphrase (the vault menu at the
        top → <strong>New vault…</strong>).
      </span>
    </div>
  );
}

const kindName = (kind: string): string => FIELD_KINDS.find((k) => k.id === kind)?.label ?? "Field of a newer version";

/**
 * "Or read the QR code from an image" for the key of a one-time code, where the browser can read QR codes:
 * the text goes to `onRead` (for an uncontrolled input, never into state); the file input is cleared.
 */
export function QrImageInput({ disabled, onRead, onError }: { disabled: boolean; onRead: (text: string) => void; onError: (message: string | null) => void }) {
  const qrId = useId();
  const qrHintId = useId();
  const supported = useQrSupport();
  const [reading, setReading] = useState(false);
  const readImage = async (input: HTMLInputElement) => {
    const file = input.files?.[0];
    if (!file) return;
    setReading(true);
    onError(null);
    try {
      const text = await readQrCode(file);
      if (text === null) return onError("No QR code was found in this image. Try a sharper screenshot, or paste the key.");
      onRead(text);
    } catch (err) {
      onError(err instanceof QrUnsupported ? "This browser cannot read QR codes. Paste the key instead." : "This image could not be read. Paste the key instead.");
    } finally {
      input.value = "";
      setReading(false);
    }
  };
  if (!supported) return null;
  return (
    <div className="field">
      <label htmlFor={qrId}>
        Or read the QR code from an image<span className="optional"> optional</span>
      </label>
      <input
        id={qrId}
        className="input file-input"
        type="file"
        accept="image/*"
        disabled={disabled || reading}
        aria-describedby={qrHintId}
        onChange={(e) => void readImage(e.currentTarget)}
      />
      <p id={qrHintId} className="field-hint">
        A screenshot of the QR code. It is read in this page and not kept.
      </p>
    </div>
  );
}

/** Whether this browser can read QR codes (async: the formats of its BarcodeDetector); false until known. */
function useQrSupport(): boolean {
  const [supported, setSupported] = useState(false);
  useEffect(() => {
    let cancelled = false;
    void canReadQrCodes().then((ok) => {
      if (!cancelled) setSupported(ok);
    });
    return () => {
      cancelled = true;
    };
  }, []);
  return supported;
}

/**
 * Add or change one field. The hidden or TOTP value is read from its input on save and cleared then.
 * Changing the kind of a hidden or TOTP field deletes its value: the form says so and asks for a
 * confirmation, or offers "Show and convert", which fetches the value (re-prompt aware) into the new input.
 */
function FieldForm({
  firstTotp,
  field,
  busy,
  error,
  setError,
  onDirty,
  onReveal,
  onCancel,
  onSave,
}: {
  field: EntryField | null;
  /** No field of the vault is a one-time code yet: say what one costs (concept 4.1). */
  firstTotp: boolean;
  busy: boolean;
  error: string | null;
  setError: (message: string | null) => void;
  onDirty: (dirty: boolean) => void;
  /** The current hidden or TOTP value of the field, on an explicit click. */
  onReveal: (field: EntryField) => Promise<string>;
  onCancel: () => void;
  onSave: (spec: FieldSpec, secret: string) => Promise<boolean>;
}) {
  const { handleError } = useApp();
  const initialKind = (field?.kind ?? "text") as FieldKind;
  const [kind, setKind] = useState<FieldKind>(initialKind);
  const [label, setLabel] = useState(field?.label ?? "");
  const [value, setValue] = useState(field?.kind === "text" || field?.kind === "date" ? (field.value ?? "") : "");
  const [secretFilled, setSecretFilled] = useState(false);
  const secretRef = useRef<HTMLInputElement>(null);
  const bodyRef = useRef<HTMLTextAreaElement>(null);
  const kindId = useId();
  const bodyId = useId();
  const bodyHintId = useId();
  const ackId = useId();
  const role = field?.role ?? "";
  const roleBound = KNOWN_ROLES.test(role);
  const noteBody = role === NOTE_BODY && kind === "hidden";
  const secret = isSecretKind(kind);
  const keepsSecret = field !== null && secret && field.kind === kind;
  // the kind of a hidden or TOTP field changes: its stored value is deleted on save
  const losesSecret = field !== null && isSecretKind(field.kind) && field.kind !== kind;
  const [acknowledged, setAcknowledged] = useState(false);
  const [converted, setConverted] = useState(false);
  const [revealing, setRevealing] = useState(false);

  const secretValue = (): string => (noteBody ? bodyRef.current?.value : secretRef.current?.value) ?? "";
  const clearSecret = () => {
    if (secretRef.current) secretRef.current.value = "";
    if (bodyRef.current) bodyRef.current.value = "";
  };

  /** "Show and convert": the old value into the input of the new kind. */
  const revealInto = async () => {
    if (field === null) return;
    setRevealing(true);
    setError(null);
    try {
      const old = await onReveal(field);
      if (kind === "text" || kind === "date") {
        if (kind === "text" && old.length > LIMITS.text) return setError(`The value has more than ${LIMITS.text} characters, the most a text field can have.`);
        setValue(old);
      } else if (secretRef.current) {
        secretRef.current.value = old;
        setSecretFilled(true);
      }
      setConverted(true);
    } catch (err) {
      if (err instanceof ApiError && err.kind === "invalid") setError(err.message);
      else handleError(err); // a cancelled re-prompt is ignored there
    } finally {
      setRevealing(false);
    }
  };

  useEffect(() => {
    onDirty(kind !== initialKind || label !== (field?.label ?? "") || value !== (field?.value ?? "") || secretFilled);
  }, [kind, label, value, secretFilled, field, initialKind, onDirty]);

  const onSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (losesSecret && !converted && !acknowledged) {
      return setError("Confirm that the hidden value is deleted, or use “Show and convert”.");
    }
    let stored: string | null = null;
    if (kind === "date") {
      stored = parseDateInput(value);
      if (stored === null) return setError("Enter the date as YYYY-MM-DD, YYYY-MM or MM/YY.");
    } else if (kind === "text") stored = value;
    const typed = secret ? secretValue() : "";
    if (secret && typed === "" && !keepsSecret) {
      (noteBody ? bodyRef : secretRef).current?.focus();
      return setError(kind === "totp" ? "Paste the key or the otpauth:// address of the one-time code." : "Enter the hidden value.");
    }
    if (noteBody && utf8Length(typed) > NOTE_BODY_BYTES) {
      return setError(`A secret note can have at most ${NOTE_BODY_BYTES.toLocaleString()} bytes (letters outside ASCII take more than one).`);
    }
    const ok = await onSave({ kind, label: label.trim(), role, value: stored }, typed);
    if (ok) clearSecret();
  };

  return (
    <form onSubmit={(e) => void onSubmit(e)} noValidate className="form">
      <div className="field">
        <label htmlFor={kindId}>Kind of field</label>
        <select
          id={kindId}
          className="input"
          value={kind}
          disabled={busy || roleBound}
          onChange={(e) => {
            setKind(e.target.value as FieldKind);
            setError(null);
            setConverted(false);
            setAcknowledged(false);
          }}
          data-autofocus={field === null || undefined}
        >
          {FIELD_KINDS.map((k) => (
            <option key={k.id} value={k.id}>
              {k.label}
            </option>
          ))}
        </select>
        {roleBound ? <p className="field-hint">A built-in field keeps its kind.</p> : null}
      </div>
      {losesSecret ? (
        <div className="warning small convert-warning" role="alert">
          <AlertIcon />
          <div>
            <p>
              The {field?.kind === "totp" ? "key of the one-time code" : "hidden value"} is deleted when you save; copy it
              first, or let it be shown in the new field.
            </p>
            <div className="convert-actions">
              <button type="button" className="button button-sm" onClick={() => void revealInto()} disabled={busy || revealing || converted}>
                <EyeIcon /> {converted ? "Shown in the new field" : "Show and convert"}
              </button>
              {converted ? null : (
                <label htmlFor={ackId} className="check-label">
                  <input id={ackId} type="checkbox" checked={acknowledged} onChange={(e) => setAcknowledged(e.target.checked)} />
                  Delete the {field?.kind === "totp" ? "key" : "hidden value"}
                </label>
              )}
            </div>
          </div>
        </div>
      ) : null}
      <TextField label="Label" value={label} onChange={setLabel} maxLength={LIMITS.label} autoFocus={field !== null} />
      {kind === "text" ? <TextField label="Value" value={value} onChange={setValue} maxLength={LIMITS.text} multiline /> : null}
      {kind === "date" ? <TextField label="Date" value={value} onChange={setValue} maxLength={10} required placeholder="YYYY-MM-DD" hint="YYYY-MM-DD, YYYY-MM or MM/YY" /> : null}
      {kind === "totp" && firstTotp && field?.kind !== "totp" ? <SameVaultNotice /> : null}
      {noteBody ? (
        <div className="field">
          <label htmlFor={bodyId}>
            Secret note{keepsSecret ? <span className="optional"> optional</span> : null}
          </label>
          <textarea
            ref={bodyRef}
            id={bodyId}
            className="input"
            rows={8}
            disabled={busy}
            autoComplete="off"
            spellCheck={false}
            aria-describedby={bodyHintId}
            onInput={() => setSecretFilled((bodyRef.current?.value ?? "") !== "")}
          />
          <p id={bodyHintId} className="field-hint">
            {keepsSecret ? "Leave it empty to keep the current note. " : ""}At most {NOTE_BODY_BYTES.toLocaleString()} bytes; line
            breaks are kept.
          </p>
        </div>
      ) : secret ? (
        <>
          <PassphraseInput
            label={kind === "totp" ? "Key or otpauth:// address" : "Hidden value"}
            inputRef={secretRef}
            disabled={busy}
            maxLength={kind === "totp" ? 2048 : LIMITS.hidden}
            optional={keepsSecret}
            onInput={() => setSecretFilled((secretRef.current?.value ?? "") !== "")}
          />
          {keepsSecret ? <p className="field-hint">Leave it empty to keep the current value.</p> : null}
          {kind === "totp" ? (
            <p className="field-hint">
              The base32 key the website shows (“enter this code manually”), or the otpauth://totp/ address of its QR code.
            </p>
          ) : null}
          {kind === "totp" ? (
            <QrImageInput
              disabled={busy}
              onError={setError}
              onRead={(text) => {
                if (secretRef.current) secretRef.current.value = text;
                setSecretFilled(true);
              }}
            />
          ) : null}
        </>
      ) : null}
      <FormError message={error} />
      <div className="dialog-actions">
        <button type="button" className="button" onClick={onCancel} disabled={busy}>
          Back
        </button>
        <button type="submit" className="button button-primary" disabled={busy}>
          {busy ? <span className="spinner" aria-hidden="true" /> : null}
          {field === null ? "Add field" : "Save field"}
        </button>
      </div>
    </form>
  );
}
