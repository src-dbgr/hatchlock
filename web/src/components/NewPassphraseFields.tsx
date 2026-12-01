import { useId, type RefObject } from "react";
import { RECOMMENDED_WORDS, type PassphraseStats } from "../lib/passphrase";
import { PassphraseInput } from "./PassphraseInput";

interface NewPassphraseFieldsProps {
  first: RefObject<HTMLInputElement | null>;
  second: RefObject<HTMLInputElement | null>;
  stats: PassphraseStats;
  min: number;
  onInput: () => void;
  disabled?: boolean;
  autoFocus?: boolean;
  firstLabel?: string;
  secondLabel?: string;
  /** id of an error message shown below, for aria-describedby on the repeat field. */
  errorId?: string | undefined;
}

/** New passphrase twice with the strength checklist (create screen and "Change master passphrase"). */
export function NewPassphraseFields({
  first,
  second,
  stats,
  min,
  onInput,
  disabled = false,
  autoFocus = false,
  firstLabel = "Master passphrase",
  secondLabel = "Repeat master passphrase",
  errorId,
}: NewPassphraseFieldsProps) {
  const hintId = useId();
  const lengthOk = stats.length >= min;
  const wordsOk = stats.words >= RECOMMENDED_WORDS;
  return (
    <>
      <PassphraseInput label={firstLabel} inputRef={first} disabled={disabled} autoFocus={autoFocus} describedBy={hintId} onInput={onInput} />
      <ul id={hintId} className="checklist" aria-live="polite">
        <li className={lengthOk ? "ok" : ""}>
          At least {min} characters <span className="muted">({stats.length}/{min})</span>
        </li>
        <li className={wordsOk ? "ok" : ""}>
          Several random words – {RECOMMENDED_WORDS} or more, e.g. picked with dice{" "}
          <span className="muted">
            ({stats.words} {stats.words === 1 ? "word" : "words"})
          </span>
        </li>
      </ul>
      <PassphraseInput
        label={secondLabel}
        inputRef={second}
        disabled={disabled}
        onInput={onInput}
        invalid={stats.confirmTouched && !stats.matches}
        describedBy={errorId}
      />
      <p className="field-hint" aria-live="polite">
        {stats.confirmTouched ? (stats.matches ? "Passphrases match." : "Passphrases do not match yet.") : " "}
      </p>
    </>
  );
}
