import { useEffect, useId, useRef, useState, type FormEvent } from "react";
import { api, ApiError, isReadOnlyRefusal } from "../api/client";
import type { Entry, EntryDetails, EntryField, FieldKind, FieldSpec } from "../api/types";
import { useApp } from "../context";
import { detailsOf, FIELD_KINDS, fieldLabel, formatDateValue, isSecretKind, LIMITS, parseDateInput } from "../lib/entryModel";
import { Dialog } from "./Dialog";
import { FormError } from "./EntryDialogs";
import { TextField } from "./Field";
import { ArrowDownIcon, ArrowUpIcon, EditIcon, PlusIcon, TrashIcon } from "./Icons";
import { PassphraseInput } from "./PassphraseInput";
import { useReadOnlyControl, writeTitle } from "./ReadOnly";

type View = { kind: "list" } | { kind: "add" } | { kind: "edit"; field: EntryField } | { kind: "remove"; field: EntryField };

const KNOWN_ROLES = /^(note\.body|card\.(holder|number|expiry|cvv|pin|brand)|id\.(name|email|phone|address|company|birthdate|document))$/;

/**
 * The fields of an entry: add, change, reorder and remove (each a request of its own, answered with
 * the new details). Hidden and TOTP values are typed into uncontrolled inputs and leave in a secret
 * frame; an empty value keeps the current one when a field is changed.
 */
export function FieldsDialog({ entry, onClose, onChanged }: { entry: Entry; onClose: () => void; onChanged: (d: EntryDetails) => void }) {
  const { info, handleError, refreshInfo } = useApp();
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
    listRef.current?.querySelector<HTMLElement>(`[data-focus="${focusAfter}"]`)?.focus();
    setFocusAfter(null);
  }, [focusAfter, view, details]);

  /** Runs a change; true if it was saved. Errors of the input show inline, everything else globally. */
  const change = async (run: () => Promise<EntryDetails>): Promise<boolean> => {
    setBusy(true);
    setError(null);
    try {
      const next = await run();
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
                    <span className="muted small"> · {kindName(f.kind)}</span>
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
          busy={busy}
          error={error}
          setError={setError}
          onDirty={setDirty}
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

const kindName = (kind: string): string => FIELD_KINDS.find((k) => k.id === kind)?.label ?? "Field of a newer version";

/** Add or change one field. The hidden or TOTP value is read from its input on save and cleared then. */
function FieldForm({
  field,
  busy,
  error,
  setError,
  onDirty,
  onCancel,
  onSave,
}: {
  field: EntryField | null;
  busy: boolean;
  error: string | null;
  setError: (message: string | null) => void;
  onDirty: (dirty: boolean) => void;
  onCancel: () => void;
  onSave: (spec: FieldSpec, secret: string) => Promise<boolean>;
}) {
  const initialKind = (field?.kind ?? "text") as FieldKind;
  const [kind, setKind] = useState<FieldKind>(initialKind);
  const [label, setLabel] = useState(field?.label ?? "");
  const [value, setValue] = useState(field?.kind === "text" || field?.kind === "date" ? (field.value ?? "") : "");
  const [secretFilled, setSecretFilled] = useState(false);
  const secretRef = useRef<HTMLInputElement>(null);
  const kindId = useId();
  const role = field?.role ?? "";
  const roleBound = KNOWN_ROLES.test(role);
  const secret = isSecretKind(kind);
  const keepsSecret = field !== null && secret && field.kind === kind;

  useEffect(() => {
    onDirty(kind !== initialKind || label !== (field?.label ?? "") || value !== (field?.value ?? "") || secretFilled);
  }, [kind, label, value, secretFilled, field, initialKind, onDirty]);

  const onSubmit = async (e: FormEvent) => {
    e.preventDefault();
    let stored: string | null = null;
    if (kind === "date") {
      stored = parseDateInput(value);
      if (stored === null) return setError("Enter the date as YYYY-MM-DD, YYYY-MM or MM/YY.");
    } else if (kind === "text") stored = value;
    const typed = secret ? (secretRef.current?.value ?? "") : "";
    if (secret && typed === "" && !keepsSecret) {
      secretRef.current?.focus();
      return setError(kind === "totp" ? "Paste the key or the otpauth:// address of the one-time code." : "Enter the hidden value.");
    }
    const ok = await onSave({ kind, label: label.trim(), role, value: stored }, typed);
    if (ok && secretRef.current) secretRef.current.value = "";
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
      <TextField label="Label" value={label} onChange={setLabel} maxLength={LIMITS.label} autoFocus={field !== null} />
      {kind === "text" ? <TextField label="Value" value={value} onChange={setValue} maxLength={LIMITS.text} multiline /> : null}
      {kind === "date" ? <TextField label="Date" value={value} onChange={setValue} maxLength={10} required placeholder="YYYY-MM-DD" hint="YYYY-MM-DD, YYYY-MM or MM/YY" /> : null}
      {secret ? (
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
