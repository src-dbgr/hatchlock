import { useId, type ReactNode } from "react";
import { useI18n } from "../i18n";

interface TextFieldProps {
  label: string;
  value: string;
  onChange: (value: string) => void;
  maxLength: number;
  required?: boolean;
  multiline?: boolean;
  mono?: boolean;
  hint?: ReactNode | undefined;
  placeholder?: string | undefined;
  inputMode?: "text" | "url";
  autoFocus?: boolean;
  invalid?: boolean;
  /** Shows the remaining characters below the field. */
  counter?: boolean;
}

export function TextField({
  label,
  value,
  onChange,
  maxLength,
  required = false,
  multiline = false,
  mono = false,
  hint,
  placeholder,
  inputMode = "text",
  autoFocus = false,
  invalid = false,
  counter = false,
}: TextFieldProps) {
  const { t } = useI18n();
  const id = useId();
  const hintId = useId();
  const counterId = useId();
  // Same unit as the maxLength attribute (UTF-16 code units), so 0 left is exactly where typing stops.
  const remaining = maxLength - value.length;
  const describedBy = [hint ? hintId : null, counter ? counterId : null].filter((x) => x !== null).join(" ") || undefined;
  const common = {
    id,
    value,
    maxLength,
    required,
    placeholder,
    className: `input${mono ? " input-mono" : ""}`,
    "aria-describedby": describedBy,
    "aria-invalid": invalid || undefined,
    "data-autofocus": autoFocus || undefined,
    autoComplete: "off",
    spellCheck: false,
  };
  return (
    <div className="field">
      <label htmlFor={id}>
        {label}
        {required ? null : <span className="optional">{t("entries.field.optional")}</span>}
      </label>
      {multiline ? (
        <textarea {...common} rows={3} onChange={(e) => onChange(e.target.value)} />
      ) : (
        <input {...common} type="text" inputMode={inputMode} autoCapitalize="off" onChange={(e) => onChange(e.target.value)} />
      )}
      {hint ? (
        <p id={hintId} className="field-hint">
          {hint}
        </p>
      ) : null}
      {counter ? (
        <p id={counterId} className={`field-hint field-counter${remaining <= maxLength / 10 ? " is-low" : ""}`}>
          {t("entries.field.charactersLeft", { count: remaining })}
        </p>
      ) : null}
    </div>
  );
}
