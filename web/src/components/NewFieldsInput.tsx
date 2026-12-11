import { createRef, useEffect, useId, useRef, useState, type RefObject } from "react";
import type { FieldKind, NewField } from "../api/types";
import { t, useI18n } from "../i18n";
import { FIELD_KINDS, isSecretKind, LIMITS, parseDateInput } from "../lib/entryModel";
import { TextField } from "./Field";
import { SameVaultNotice, QrImageInput } from "./FieldsDialog";
import { CloseIcon, PlusIcon } from "./Icons";
import { PassphraseInput } from "./PassphraseInput";
import type { CopyField } from "./ReadOnly";

/** Longest key or otpauth:// address of a one-time code that can be typed (as in the Fields dialog). */
const TOTP_INPUT_LENGTH = 2048;

/**
 * A field of an entry that is not saved yet. Text and date values are state; a hidden or TOTP value stays
 * in its uncontrolled input (`secretRef`), never in React state, and is read when the entry is saved.
 */
interface Row {
  key: number;
  kind: FieldKind;
  label: string;
  value: string;
  secretRef: RefObject<HTMLInputElement | null>;
  /** Whether the hidden or TOTP input holds anything (for "dirty"); not the value. */
  filled: boolean;
}

/**
 * The fields a new entry gets besides its built-in ones ("More fields" of the New entry dialog): rows to
 * add, change and remove before the entry is saved. `max` is the most rows the entry has room for.
 */
export function useNewFields(max: number = LIMITS.fields) {
  const [rows, setRows] = useState<Row[]>([]);
  const nextKey = useRef(0);
  const [focus, setFocus] = useState<{ key: number | null } | null>(null);

  const add = () => {
    const key = nextKey.current++;
    setRows((old) => [...old, { key, kind: "text", label: "", value: "", secretRef: createRef<HTMLInputElement>(), filled: false }]);
    setFocus({ key });
  };
  /** Removes a row; the focus moves to the row that takes its place, or to "Add field". */
  const remove = (key: number) => {
    const i = rows.findIndex((r) => r.key === key);
    const next = rows.filter((r) => r.key !== key);
    setRows(next);
    setFocus({ key: next.length === 0 ? null : next[Math.min(i, next.length - 1)]!.key });
  };
  const update = (key: number, patch: Partial<Omit<Row, "key" | "secretRef">>) =>
    setRows((old) => old.map((r) => (r.key === key ? { ...r, ...patch } : r)));

  const secretOf = (row: Row): string => row.secretRef.current?.value ?? "";
  /** A text row without label and value is left out: an "Add field" that was never filled in. */
  const blank = (row: Row): boolean => row.kind === "text" && row.label.trim() === "" && row.value.trim() === "";

  /** The first problem of a row, naming it; the secret input of a missing value gets the focus. */
  const problem = (): string | null => {
    for (const [i, row] of rows.entries()) {
      const name = row.label.trim() || t("fields.newFields.field", { n: String(i + 1) });
      if (row.kind === "date") {
        if (row.value.trim() === "") return t("fields.newFields.dateMissing", { name });
        if (parseDateInput(row.value) === null) return t("fields.date.problem", { label: name });
      }
      if (isSecretKind(row.kind) && secretOf(row) === "") {
        row.secretRef.current?.focus();
        return row.kind === "totp" ? t("fields.newFields.keyMissing", { name }) : t("fields.newFields.hiddenMissing", { name });
      }
    }
    return null;
  };

  /** The fields as they are sent, in their order; hidden and TOTP values read from their inputs now. */
  const build = (): NewField[] =>
    rows
      .filter((row) => !blank(row))
      .map((row) => {
        const label = row.label.trim();
        if (isSecretKind(row.kind)) return { spec: { kind: row.kind, label, role: "", value: null }, secret: secretOf(row) };
        const value = row.kind === "date" ? parseDateInput(row.value)! : row.value;
        return { spec: { kind: row.kind, label, role: "", value }, secret: null };
      });

  /** Empties every hidden and TOTP input (after the entry was saved). */
  const clear = () => {
    for (const row of rows) if (row.secretRef.current) row.secretRef.current.value = "";
  };

  /** Copy buttons for a save refused because the vault is read-only. */
  const copies = (): CopyField[] =>
    rows
      .filter((row) => !blank(row))
      .map((row, i): CopyField => {
        const label = row.label.trim() || t("fields.newFields.field", { n: String(i + 1) });
        return isSecretKind(row.kind) ? { label, value: () => secretOf(row), secret: true } : { label, value: () => row.value };
      })
      .filter((c) => c.value() !== "");

  const dirty = rows.some((row) => !blank(row) || row.filled);
  return { rows, add, remove, update, problem, build, clear, copies, dirty, max, focus, setFocus };
}

export type NewFields = ReturnType<typeof useNewFields>;

/**
 * "More fields": empty until "Add field" is pressed, so that a simple entry stays simple. Each row is a
 * group of its own (kind, label, value) with a remove button; a hidden value is masked with a show toggle.
 */
export function NewFieldsInput({ fields, disabled, firstTotp, onError }: { fields: NewFields; disabled: boolean; firstTotp: boolean; onError: (message: string | null) => void }) {
  const { t } = useI18n();
  const legendId = useId();
  const hintId = useId();
  const listRef = useRef<HTMLOListElement>(null);
  const addRef = useRef<HTMLButtonElement>(null);
  const { rows, focus, setFocus } = fields;

  useEffect(() => {
    if (focus === null) return;
    if (focus.key === null) addRef.current?.focus();
    else listRef.current?.querySelector<HTMLElement>(`[data-row="${focus.key}"] select`)?.focus();
    setFocus(null);
  }, [focus, setFocus, rows]);

  return (
    <fieldset className="field new-fields" aria-labelledby={legendId} aria-describedby={rows.length === 0 ? hintId : undefined} disabled={disabled}>
      <legend id={legendId}>
        {t("fields.newFields.legend")}<span className="optional">{t("fields.optional")}</span>
      </legend>
      {rows.length === 0 ? (
        <p id={hintId} className="field-hint">
          {t("fields.newFields.hint")}
        </p>
      ) : (
        <ol ref={listRef} className="new-field-list">
          {rows.map((row, i) => (
            <NewFieldRow
              key={row.key}
              row={row}
              number={i + 1}
              firstTotp={firstTotp && !rows.slice(0, i).some((r) => r.kind === "totp")}
              disabled={disabled}
              onChange={(patch) => {
                fields.update(row.key, patch);
                onError(null);
              }}
              onRemove={() => fields.remove(row.key)}
              onError={onError}
            />
          ))}
        </ol>
      )}
      <div className="websites-foot">
        <button ref={addRef} type="button" className="button button-sm" onClick={fields.add} disabled={disabled || rows.length >= fields.max}>
          <PlusIcon /> {t("fields.dialog.add")}
        </button>
        {rows.length >= fields.max ? <span className="field-hint">{t("fields.newFields.max", { max: LIMITS.fields })}</span> : null}
      </div>
    </fieldset>
  );
}

function NewFieldRow({
  row,
  number,
  firstTotp,
  disabled,
  onChange,
  onRemove,
  onError,
}: {
  row: Row;
  number: number;
  firstTotp: boolean;
  disabled: boolean;
  onChange: (patch: Partial<Omit<Row, "key" | "secretRef">>) => void;
  onRemove: () => void;
  onError: (message: string | null) => void;
}) {
  const { t } = useI18n();
  const legendId = useId();
  const kindId = useId();
  const label = row.label.trim();
  return (
    <li data-row={row.key}>
      <fieldset className="new-field" aria-labelledby={legendId}>
        <legend id={legendId}>{t("fields.newFields.field", { n: String(number) })}</legend>
        <button
          type="button"
          className="icon-button new-field-remove"
          onClick={onRemove}
          aria-label={label === "" ? t("fields.newFields.removeUnnamed", { n: String(number) }) : t("fields.dialog.remove", { label })}
          title={t("fields.newFields.removeTitle")}
        >
          <CloseIcon />
        </button>
        <div className="field">
          <label htmlFor={kindId}>{t("fields.form.kind")}</label>
          <select
            id={kindId}
            className="input"
            value={row.kind}
            onChange={(e) => {
              const kind = e.target.value as FieldKind;
              // a value typed for another kind is not carried over: a hidden value never becomes visible text
              onChange({ kind, value: "", filled: false });
            }}
          >
            {FIELD_KINDS.map((k) => (
              <option key={k.id} value={k.id}>
                {k.label}
              </option>
            ))}
          </select>
        </div>
        <TextField
          label={t("fields.form.label")}
          value={row.label}
          onChange={(label) => onChange({ label })}
          maxLength={LIMITS.label}
          placeholder={row.kind === "totp" ? t("fields.newFields.totpPlaceholder") : undefined}
        />
        {row.kind === "text" ? <TextField label={t("fields.form.value")} value={row.value} onChange={(value) => onChange({ value })} maxLength={LIMITS.text} multiline /> : null}
        {row.kind === "date" ? (
          <TextField
            label={t("fields.form.date")}
            value={row.value}
            onChange={(value) => onChange({ value })}
            maxLength={10}
            required
            placeholder={t("fields.date.placeholder")}
            hint={t("fields.date.formats")}
          />
        ) : null}
        {row.kind === "totp" && firstTotp ? <SameVaultNotice /> : null}
        {isSecretKind(row.kind) ? (
          <>
            <PassphraseInput
              key={row.kind}
              label={row.kind === "totp" ? t("fields.form.totpInput") : t("fields.form.hiddenInput")}
              inputRef={row.secretRef}
              disabled={disabled}
              maxLength={row.kind === "totp" ? TOTP_INPUT_LENGTH : LIMITS.hidden}
              onInput={() => onChange({ filled: (row.secretRef.current?.value ?? "") !== "" })}
            />
            {row.kind === "totp" ? (
              <>
                <p className="field-hint">{t("fields.form.totpHint")}</p>
                <QrImageInput
                  disabled={disabled}
                  onError={onError}
                  onRead={(text) => {
                    if (row.secretRef.current) row.secretRef.current.value = text;
                    onChange({ filled: true });
                  }}
                />
              </>
            ) : null}
          </>
        ) : null}
      </fieldset>
    </li>
  );
}
