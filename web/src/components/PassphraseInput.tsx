import { useId, useState, type FormEvent, type RefObject } from "react";
import { useI18n } from "../i18n";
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
  /** Shown in plain text, if the parent controls it (e.g. a suggested passphrase); else the input's own toggle. */
  visible?: boolean | undefined;
  onVisibleChange?: ((visible: boolean) => void) | undefined;
  /** Marks the label "optional" (a hidden field that may stay empty). */
  optional?: boolean;
}

/**
 * Uncontrolled password input: the passphrase never enters React state. The parent
 * reads `inputRef.current.value` on submit and clears it right away.
 */
export function PassphraseInput({
  label,
  inputRef,
  disabled,
  autoFocus,
  describedBy,
  invalid,
  onInput,
  maxLength,
  visible: controlledVisible,
  onVisibleChange,
  optional = false,
}: PassphraseInputProps) {
  const { t, language } = useI18n();
  const id = useId();
  // "Show master passphrase": English lowercases the label inside the sentence; German keeps its nouns capitalised.
  const labelInSentence = language === "en" ? label.toLowerCase() : label;
  const [ownVisible, setOwnVisible] = useState(false);
  const visible = controlledVisible ?? ownVisible;
  const setVisible = (update: (v: boolean) => boolean) => {
    if (onVisibleChange) onVisibleChange(update(visible));
    else setOwnVisible(update);
  };
  return (
    <div className="field">
      <label htmlFor={id}>
        {label}
        {optional ? <span className="optional">{t("auth.passphrase.optional")}</span> : null}
      </label>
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
          required={!optional}
        />
        <button
          type="button"
          className="icon-button input-addon"
          onClick={() => setVisible((v) => !v)}
          aria-label={visible ? t("auth.passphrase.hide", { label: labelInSentence }) : t("auth.passphrase.show", { label: labelInSentence })}
          aria-pressed={visible}
          disabled={disabled}
        >
          {visible ? <EyeOffIcon /> : <EyeIcon />}
        </button>
      </div>
    </div>
  );
}
