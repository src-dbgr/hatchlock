import { useId, type ReactNode } from "react";

interface TextFieldProps {
  label: string;
  value: string;
  onChange: (value: string) => void;
  maxLength: number;
  required?: boolean;
  multiline?: boolean;
  mono?: boolean;
  hint?: ReactNode;
  placeholder?: string;
  inputMode?: "text" | "url";
  autoFocus?: boolean;
  invalid?: boolean;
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
}: TextFieldProps) {
  const id = useId();
  const hintId = useId();
  const common = {
    id,
    value,
    maxLength,
    required,
    placeholder,
    className: `input${mono ? " input-mono" : ""}`,
    "aria-describedby": hint ? hintId : undefined,
    "aria-invalid": invalid || undefined,
    "data-autofocus": autoFocus || undefined,
    autoComplete: "off",
    spellCheck: false,
  };
  return (
    <div className="field">
      <label htmlFor={id}>
        {label}
        {required ? null : <span className="optional"> optional</span>}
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
    </div>
  );
}
