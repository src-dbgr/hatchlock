import { useId, useState, type FormEvent, type RefObject } from "react";
import { EyeIcon, EyeOffIcon } from "./Icons";

interface PassphraseInputProps {
  label: string;
  inputRef: RefObject<HTMLInputElement | null>;
  disabled?: boolean;
  autoFocus?: boolean;
  describedBy?: string | undefined;
  invalid?: boolean;
  onInput?: (e: FormEvent<HTMLInputElement>) => void;
  maxLength?: number | undefined;
}

/**
 * Uncontrolled password input: the passphrase never enters React state. The parent
 * reads `inputRef.current.value` on submit and clears it right away.
 */
export function PassphraseInput({ label, inputRef, disabled, autoFocus, describedBy, invalid, onInput, maxLength }: PassphraseInputProps) {
  const id = useId();
  const [visible, setVisible] = useState(false);
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      <div className="input-with-button">
        <input
          ref={inputRef}
          id={id}
          className="input input-mono"
          type={visible ? "text" : "password"}
          autoComplete="off"
          autoCapitalize="off"
          autoCorrect="off"
          spellCheck={false}
          disabled={disabled}
          autoFocus={autoFocus}
          data-autofocus={autoFocus || undefined}
          aria-describedby={describedBy}
          aria-invalid={invalid || undefined}
          onInput={onInput}
          maxLength={maxLength}
          required
        />
        <button
          type="button"
          className="icon-button input-addon"
          onClick={() => setVisible((v) => !v)}
          aria-label={visible ? `Hide ${label.toLowerCase()}` : `Show ${label.toLowerCase()}`}
          aria-pressed={visible}
          disabled={disabled}
        >
          {visible ? <EyeOffIcon /> : <EyeIcon />}
        </button>
      </div>
    </div>
  );
}
