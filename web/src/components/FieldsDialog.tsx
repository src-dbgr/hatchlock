import { useEffect, useId, useRef, useState, type FormEvent } from "react";
import { api, ApiError, isEntryChanged, isReadOnlyRefusal } from "../api/client";
import type { Entry, EntryDetails, EntryField, FieldKind, FieldSpec } from "../api/types";
import { useApp } from "../context";
import { detailsOf, FIELD_KINDS, fieldLabel, formatDateValue, isSecretKind, LIMITS, NOTE_BODY, NOTE_BODY_BYTES, parseDateInput, utf8Length } from "../lib/entryModel";
import { t, useI18n } from "../i18n";
import { canReadQrCodes, QrUnsupported, readQrCode } from "../lib/qr";
import { Dialog } from "./Dialog";
import { SubmitProblem } from "./EntryDialogs";
import { TextField } from "./Field";
import { AlertIcon, ArrowDownIcon, ArrowUpIcon, EditIcon, EyeIcon, PlusIcon, TrashIcon } from "./Icons";
import { PassphraseInput } from "./PassphraseInput";
import { type CopyField, useReadOnlyControl, writeTitle } from "./ReadOnly";
import { useReprompt } from "./Reprompt";

type View = { kind: "list" } | { kind: "add" } | { kind: "edit"; field: EntryField } | { kind: "remove"; field: EntryField };

const KNOWN_ROLES = /^(note\.body|card\.(holder|number|expiry|cvv|pin|brand)|id\.(name|email|phone|address|company|birthdate|document))$/;

/**
 * The fields of an entry: add, change, reorder and remove (each a request of its own, answered with
 * the new details). Hidden and TOTP values are typed into uncontrolled inputs and leave in a secret
 * frame; an empty value keeps the current one when a field is changed.
 *
 * A change of a field that was changed elsewhere is refused (409 ENTRY_CHANGED): the form keeps what was typed and the
 * field it began with (`view.field`), the list below it gets the entry as it is now.
 */
export function FieldsDialog({ entry, firstTotp, onClose, onChanged, onChangedElsewhere }: { entry: Entry; firstTotp: boolean; onClose: () => void; onChangedElsewhere: () => void; onChanged: (d: EntryDetails) => void }) {
  const { t, rich } = useI18n();
  const { info, handleError, refreshInfo } = useApp();
  const confirm = useReprompt();
  const ro = useReadOnlyControl();
  const readOnly = info.readOnly !== null;
  const [listed] = useState<EntryDetails>(() => detailsOf(entry));
  const [details, setDetails] = useState<EntryDetails>(listed);
  // The list has no `secretId`, without which a field cannot be changed safely: until the details are there, only adding is possible.
  const loading = details === listed;
  const [loadCount, setLoadCount] = useState(0);
  const [loadFailed, setLoadFailed] = useState(false);
  const [view, setView] = useState<View>({ kind: "list" });
  const [busy, setBusy] = useState(false);
  const [error, setErrorState] = useState<string | null>(null);
  const [refused, setRefused] = useState<string | null>(null);
  const setError = (message: string | null) => {
    setErrorState(message);
    if (message !== null) setRefused(null);
  };
  const [dirty, setDirty] = useState(false);
  const listRef = useRef<HTMLUListElement>(null);
  const [focusAfter, setFocusAfter] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    api.entryDetails(entry.id).then(
      (now) => {
        if (!cancelled) setDetails((d) => (d === listed ? now : d)); // unless a field was added first: its answer is newer
      },
      (err: unknown) => {
        if (cancelled) return;
        setLoadFailed(true); // shown in the dialog; what concerns the whole app (locked, stopped) also there
        if (!(err instanceof ApiError) || err.kind !== "invalid") handleError(err);
      },
    );
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps -- when the dialog opens, and again when that failed
  }, [loadCount]);

  useEffect(() => {
    if (focusAfter === null || view.kind !== "list") return;
    // a moved field at the top or the bottom has its arrow disabled: the other arrow, else its Edit button
    const [, id] = /^(?:up|down|edit)-(.+)$/.exec(focusAfter) ?? [];
    const candidates = id === undefined ? [focusAfter] : [focusAfter, focusAfter.startsWith("up-") ? `down-${id}` : `up-${id}`, `edit-${id}`, "add"];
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
    setRefused(null);
    try {
      const next = await confirm(run); // a hidden value that becomes text asks first (re-prompt)
      setDetails(next);
      onChanged(next);
      return true;
    } catch (err) {
      if (isReadOnlyRefusal(err)) {
        setError(err.message);
        void refreshInfo();
      } else if (isEntryChanged(err)) {
        setRefused(err.message);
        onChangedElsewhere();
        // only the list of this dialog: an open form keeps the field it began with, so that it is refused again
        await api.entryDetails(entry.id).then(setDetails, () => undefined);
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
    setRefused(null);
    setDirty(false);
    setFocusAfter(focus);
  };

  const move = async (index: number, by: -1 | 1) => {
    const was = details.fields.map((f) => f.id);
    const order = [...was];
    const [id] = order.splice(index, 1);
    order.splice(index + by, 0, id!);
    if (await change(() => api.reorderFields(entry.id, order, was))) setFocusAfter(`${by < 0 ? "up" : "down"}-${id}`);
  };

  const viewKey = view.kind === "list" ? "list" : `${view.kind}-${"field" in view ? view.field.id : ""}`;
  const fields = details.fields;

  return (
    <Dialog
      title={t("fields.dialog.title", { title: details.title })}
      onClose={onClose}
      busy={busy}
      dirty={dirty}
      viewKey={viewKey}
      description={view.kind === "list" ? t("fields.dialog.description") : undefined}
    >
      {view.kind === "list" ? (
        <>
          {fields.length === 0 ? (
            <p className="muted">{t("fields.dialog.none")}</p>
          ) : (
            <ul ref={listRef} className="field-list" aria-busy={loading && !loadFailed}>
              {fields.map((f, i) => (
                <li key={f.id} className="field-list-row">
                  <span className="field-list-name">
                    <strong>{fieldLabel(f)}</strong>
                    <span className="muted small"> · {f.role === NOTE_BODY ? t("fields.secretNote.label") : kindName(f.kind)}</span>
                    {f.kind === "text" && f.value ? <span className="field-list-value">{f.value}</span> : null}
                    {f.kind === "date" && f.value ? <span className="field-list-value">{formatDateValue(f.value)}</span> : null}
                  </span>
                  <span className="field-list-actions">
                    <button
                      type="button"
                      className="icon-button"
                      data-focus={`up-${f.id}`}
                      onClick={() => void move(i, -1)}
                      disabled={busy || loading || readOnly || i === 0}
                      aria-label={t("fields.dialog.moveUp", { label: fieldLabel(f) })}
                      title={t("fields.dialog.moveUpTitle")}
                    >
                      <ArrowUpIcon />
                    </button>
                    <button
                      type="button"
                      className="icon-button"
                      data-focus={`down-${f.id}`}
                      onClick={() => void move(i, 1)}
                      disabled={busy || loading || readOnly || i === fields.length - 1}
                      aria-label={t("fields.dialog.moveDown", { label: fieldLabel(f) })}
                      title={t("fields.dialog.moveDownTitle")}
                    >
                      <ArrowDownIcon />
                    </button>
                    <button
                      type="button"
                      className="icon-button"
                      data-focus={`edit-${f.id}`}
                      onClick={() => setView({ kind: "edit", field: f })}
                      disabled={busy || loading || readOnly || !f.known}
                      aria-label={t("fields.dialog.change", { label: fieldLabel(f) })}
                      title={f.known ? writeTitle(info, t("fields.dialog.changeTitle")) : t("fields.dialog.newerField")}
                    >
                      <EditIcon />
                    </button>
                    <button
                      type="button"
                      className="icon-button"
                      onClick={() => setView({ kind: "remove", field: f })}
                      disabled={busy || loading || readOnly}
                      aria-label={t("fields.dialog.remove", { label: fieldLabel(f) })}
                      title={writeTitle(info, t("common.remove"))}
                    >
                      <TrashIcon />
                    </button>
                  </span>
                </li>
              ))}
            </ul>
          )}
          {loading && loadFailed ? (
            <div role="alert">
              <p className="form-error">{t("fields.dialog.loadFailed")}</p>
              <button
                type="button"
                className="button button-sm"
                onClick={() => {
                  setLoadFailed(false);
                  setLoadCount((n) => n + 1);
                }}
              >
                {t("fields.dialog.loadAgain")}
              </button>
            </div>
          ) : null}
          <SubmitProblem error={error} refused={refused} copies={() => []} />
          <div className="dialog-actions">
            {ro.reason}
            <button type="button" className="button" onClick={onClose} disabled={busy}>
              {t("common.done")}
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
              <PlusIcon /> {t("fields.dialog.add")}
            </button>
          </div>
        </>
      ) : view.kind === "remove" ? (
        <>
          <p>
            {rich("fields.dialog.removeQuestion", { label: <strong>{fieldLabel(view.field)}</strong> })}{" "}
            {isSecretKind(view.field.kind) ? t("fields.dialog.removeHidden") : t("fields.dialog.removeFinal")}
          </p>
          <SubmitProblem error={error} refused={refused} copies={() => []} />
          <div className="dialog-actions">
            <button type="button" className="button" onClick={() => back(`edit-${view.field.id}`)} disabled={busy} data-autofocus>
              {t("common.cancel")}
            </button>
            <button
              type="button"
              className="button button-danger"
              disabled={busy}
              onClick={() => {
                void change(() => api.removeField(entry.id, view.field)).then((ok) => {
                  if (ok) back();
                });
              }}
            >
              {busy ? <span className="spinner" aria-hidden="true" /> : null}
              {t("fields.dialog.removeConfirm")}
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
          refused={refused}
          setError={setError}
          onDirty={setDirty}
          onReveal={(field) => confirm(() => api.fieldValue(entry.id, field.id))}
          onCancel={() => back(view.kind === "edit" ? `edit-${view.field.id}` : "add")}
          onSave={async (spec, secret) => {
            const ok = await change(() => (view.kind === "edit" ? api.updateField(entry.id, view.field, spec, secret) : api.addField(entry.id, spec, secret)));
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
  const { t, rich } = useI18n();
  return (
    <div className="warning small same-vault" role="note">
      <AlertIcon />
      <span>{rich("fields.sameVault.text", { newVault: <strong>{t("fields.sameVault.newVault")}</strong> })}</span>
    </div>
  );
}

const kindName = (kind: string): string => FIELD_KINDS.find((k) => k.id === kind)?.label ?? t("fields.fieldKind.newer");

/**
 * "Or read the QR code from an image" for the key of a one-time code, where the browser can read QR codes:
 * the text goes to `onRead` (for an uncontrolled input, never into state); the file input is cleared.
 */
export function QrImageInput({ disabled, onRead, onError }: { disabled: boolean; onRead: (text: string) => void; onError: (message: string | null) => void }) {
  const { t } = useI18n();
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
      if (text === null) return onError(t("fields.qr.notFound"));
      onRead(text);
    } catch (err) {
      onError(err instanceof QrUnsupported ? t("fields.qr.unsupported") : t("fields.qr.unreadable"));
    } finally {
      input.value = "";
      setReading(false);
    }
  };
  if (!supported) return null;
  return (
    <div className="field">
      <label htmlFor={qrId}>
        {t("fields.qr.label")}<span className="optional">{t("fields.optional")}</span>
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
        {t("fields.qr.hint")}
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
  refused,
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
  /** The field was changed elsewhere: why nothing was saved, with Copy buttons for what was typed. */
  refused: string | null;
  setError: (message: string | null) => void;
  onDirty: (dirty: boolean) => void;
  /** The current hidden or TOTP value of the field, on an explicit click. */
  onReveal: (field: EntryField) => Promise<string>;
  onCancel: () => void;
  onSave: (spec: FieldSpec, secret: string) => Promise<boolean>;
}) {
  const { t } = useI18n();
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
  /** A hidden value was put into the visible input: it is copied like a password from then on. */
  const [revealed, setRevealed] = useState(false);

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
        if (kind === "text" && old.length > LIMITS.text) return setError(t("fields.form.textTooLong", { max: String(LIMITS.text) }));
        setValue(old);
        setRevealed(true);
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
      return setError(t("fields.form.confirmDelete"));
    }
    let stored: string | null = null;
    if (kind === "date") {
      stored = parseDateInput(value);
      if (stored === null) return setError(t("fields.form.dateProblem"));
    } else if (kind === "text") stored = value;
    const typed = secret ? secretValue() : "";
    if (secret && typed === "" && !keepsSecret) {
      (noteBody ? bodyRef : secretRef).current?.focus();
      return setError(kind === "totp" ? t("fields.form.pasteKey") : t("fields.form.enterHidden"));
    }
    if (noteBody && utf8Length(typed) > NOTE_BODY_BYTES) {
      return setError(t("fields.secretNote.tooLong", { max: NOTE_BODY_BYTES }));
    }
    const ok = await onSave({ kind, label: label.trim(), role, value: stored }, typed);
    if (ok) clearSecret();
  };
  const copies = (): CopyField[] =>
    [
      { label: t("fields.form.label"), value: () => label },
      secret
        ? { label: noteBody ? t("fields.secretNote.label") : kind === "totp" ? t("fields.form.totpInput") : t("fields.form.hiddenInput"), value: secretValue, secret: true }
        : { label: kind === "date" ? t("fields.form.date") : t("fields.form.value"), value: () => value, secret: revealed },
    ].filter((c) => c.value() !== "");

  return (
    <form onSubmit={(e) => void onSubmit(e)} noValidate className="form">
      <div className="field">
        <label htmlFor={kindId}>{t("fields.form.kind")}</label>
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
        {roleBound ? <p className="field-hint">{t("fields.form.builtInKind")}</p> : null}
      </div>
      {losesSecret ? (
        <div className="warning small convert-warning" role="alert">
          <AlertIcon />
          <div>
            <p>{field?.kind === "totp" ? t("fields.form.losesKey") : t("fields.form.losesHidden")}</p>
            <div className="convert-actions">
              <button type="button" className="button button-sm" onClick={() => void revealInto()} disabled={busy || revealing || converted}>
                <EyeIcon /> {converted ? t("fields.form.shown") : t("fields.form.showAndConvert")}
              </button>
              {converted ? null : (
                <label htmlFor={ackId} className="check-label">
                  <input id={ackId} type="checkbox" checked={acknowledged} onChange={(e) => setAcknowledged(e.target.checked)} />
                  {field?.kind === "totp" ? t("fields.form.deleteKey") : t("fields.form.deleteHidden")}
                </label>
              )}
            </div>
          </div>
        </div>
      ) : null}
      <TextField label={t("fields.form.label")} value={label} onChange={setLabel} maxLength={LIMITS.label} autoFocus={field !== null} />
      {kind === "text" ? <TextField label={t("fields.form.value")} value={value} onChange={setValue} maxLength={LIMITS.text} multiline /> : null}
      {kind === "date" ? <TextField label={t("fields.form.date")} value={value} onChange={setValue} maxLength={10} required placeholder={t("fields.date.placeholder")} hint={t("fields.date.formats")} /> : null}
      {kind === "totp" && firstTotp && field?.kind !== "totp" ? <SameVaultNotice /> : null}
      {noteBody ? (
        <div className="field">
          <label htmlFor={bodyId}>
            {t("fields.secretNote.label")}
            {keepsSecret ? <span className="optional">{t("fields.optional")}</span> : null}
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
            {keepsSecret ? t("fields.secretNote.keepHint", { max: NOTE_BODY_BYTES }) : t("fields.secretNote.bodyHint", { max: NOTE_BODY_BYTES })}
          </p>
        </div>
      ) : secret ? (
        <>
          <PassphraseInput
            label={kind === "totp" ? t("fields.form.totpInput") : t("fields.form.hiddenInput")}
            inputRef={secretRef}
            disabled={busy}
            maxLength={kind === "totp" ? 2048 : LIMITS.hidden}
            optional={keepsSecret}
            onInput={() => setSecretFilled((secretRef.current?.value ?? "") !== "")}
          />
          {keepsSecret ? <p className="field-hint">{t("fields.form.keepValue")}</p> : null}
          {kind === "totp" ? (
            <p className="field-hint">{t("fields.form.totpHint")}</p>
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
      <SubmitProblem error={error} refused={refused} copies={copies} />
      <div className="dialog-actions">
        <button type="button" className="button" onClick={onCancel} disabled={busy}>
          {t("common.back")}
        </button>
        <button type="submit" className="button button-primary" disabled={busy}>
          {busy ? <span className="spinner" aria-hidden="true" /> : null}
          {field === null ? t("fields.dialog.add") : t("fields.form.save")}
        </button>
      </div>
    </form>
  );
}
