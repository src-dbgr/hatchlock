import { useEffect, useId, useLayoutEffect, useRef, useState, type RefObject } from "react";
import { api } from "../api/client";
import { useApp } from "../context";
import { EMPTY_STATS, newPassphraseProblem, passphraseStats, RECOMMENDED_WORDS, type PassphraseProblem, type PassphraseStats } from "../lib/passphrase";
import {
  estimateStrength,
  loadEstimator,
  MIN_ACCEPTED_SCORE,
  SCORE_LABELS,
  strengthProblem,
  type StrengthEstimate,
} from "../lib/strength";
import { AlertIcon } from "./Icons";
import { PassphraseInput } from "./PassphraseInput";

/** Strength of a suggested passphrase: exact, from the server's word count. */
interface Suggested {
  words: number;
  bits: number;
}

/**
 * State of a new master passphrase entered twice: counts, the zxcvbn estimate (computed in
 * the browser) and a suggestion from POST /api/passphrase. Only derived numbers and texts are
 * kept in React state; the passphrase itself lives in the two uncontrolled inputs.
 */
export interface NewPassphrase {
  first: RefObject<HTMLInputElement | null>;
  second: RefObject<HTMLInputElement | null>;
  stats: PassphraseStats;
  estimate: StrengthEstimate | null;
  suggested: Suggested | null;
  visible: boolean;
  setVisible: (visible: boolean) => void;
  suggesting: boolean;
  /** After input in the first field (re-estimates) or the repeat field. */
  changed: (field: "first" | "second") => void;
  /** Fills both fields with a suggestion and shows it; throws an ApiError if the request fails. */
  suggest: () => Promise<void>;
  /** Length, match and (unless suggested) zxcvbn score; on a mismatch the repeat field is cleared. */
  check: (min: number) => Promise<PassphraseProblem | null>;
  clear: () => void;
}

export function useNewPassphrase(): NewPassphrase {
  const first = useRef<HTMLInputElement>(null);
  const second = useRef<HTMLInputElement>(null);
  const [stats, setStats] = useState<PassphraseStats>(EMPTY_STATS);
  const [estimate, setEstimate] = useState<StrengthEstimate | null>(null);
  const [suggested, setSuggested] = useState<Suggested | null>(null);
  const [visible, setVisible] = useState(false);
  const [suggesting, setSuggesting] = useState(false);
  /** Counts changes of the first field, so a late estimate of an older value is dropped. */
  const generation = useRef(0);

  // zxcvbn is loaded only on the screens that ask for a new passphrase, as soon as they open.
  useEffect(() => {
    void loadEstimator();
  }, []);

  const value = (ref: RefObject<HTMLInputElement | null>) => ref.current?.value ?? "";
  const recount = () => setStats(passphraseStats(value(first), value(second)));

  const changed = (field: "first" | "second") => {
    recount();
    if (field === "second") return;
    setSuggested(null); // edited: no longer exactly the suggestion
    const current = ++generation.current;
    const text = value(first);
    if (text === "") {
      setEstimate(null);
      return;
    }
    void estimateStrength(text).then((result) => {
      if (generation.current === current) setEstimate(result);
    });
  };

  const suggest = async () => {
    setSuggesting(true);
    try {
      const suggestion = await api.suggestPassphrase();
      if (first.current) first.current.value = suggestion.passphrase;
      if (second.current) second.current.value = suggestion.passphrase;
      generation.current++;
      recount();
      setEstimate(null);
      setSuggested({ words: suggestion.words, bits: suggestion.bits });
      setVisible(true);
    } finally {
      setSuggesting(false);
    }
  };

  const check = async (min: number): Promise<PassphraseProblem | null> => {
    const a = value(first);
    const problem = newPassphraseProblem(a, value(second), min);
    if (problem !== null) {
      if (problem.kind === "mismatch" && second.current) {
        second.current.value = "";
        setStats(passphraseStats(a, ""));
      }
      return problem;
    }
    if (suggested !== null) return null;
    const message = strengthProblem(await estimateStrength(a));
    return message === null ? null : { kind: "weak", message };
  };

  const clear = () => {
    if (first.current) first.current.value = "";
    if (second.current) second.current.value = "";
    generation.current++;
    setStats(EMPTY_STATS);
    setEstimate(null);
    setSuggested(null);
    setVisible(false);
  };

  return { first, second, stats, estimate, suggested, visible, setVisible, suggesting, changed, suggest, check, clear };
}

interface NewPassphraseFieldsProps {
  model: NewPassphrase;
  min: number;
  /** Called after every input, besides updating the model (e.g. to clear an error). */
  onInput?: () => void;
  disabled?: boolean;
  autoFocus?: boolean;
  firstLabel?: string;
  secondLabel?: string;
  /** id of an error message shown below, for aria-describedby on the repeat field. */
  errorId?: string | undefined;
  /** Create screen: mention that a key file protects the vault file even with a weaker passphrase. */
  keyFileNote?: boolean;
}

/** New passphrase twice with the strength checklist and meter (create screen and "Change master passphrase"). */
export function NewPassphraseFields({
  model,
  min,
  onInput,
  disabled = false,
  autoFocus = false,
  firstLabel = "Master passphrase",
  secondLabel = "Repeat master passphrase",
  errorId,
  keyFileNote = false,
}: NewPassphraseFieldsProps) {
  const { handleError } = useApp();
  const hintId = useId();
  const strengthId = useId();
  const { stats } = model;
  const lengthOk = stats.length >= min;
  const wordsOk = stats.words >= RECOMMENDED_WORDS;

  const suggest = () => {
    model.suggest().then(() => onInput?.(), handleError);
  };

  return (
    <>
      <PassphraseInput
        label={firstLabel}
        inputRef={model.first}
        disabled={disabled}
        autoFocus={autoFocus}
        describedBy={`${hintId} ${strengthId}`}
        visible={model.visible}
        onVisibleChange={model.setVisible}
        onInput={() => {
          model.changed("first");
          onInput?.();
        }}
      />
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
      <StrengthMeter model={model} id={strengthId} />
      <div className="suggest-row">
        <button type="button" className="button button-sm" onClick={suggest} disabled={disabled || model.suggesting}>
          {model.suggesting ? <span className="spinner" aria-hidden="true" /> : null}
          Suggest a passphrase
        </button>
        <span className="muted small">random words, made on this computer</span>
      </div>
      <p className="field-hint passphrase-note">
        Nobody can recover your master passphrase if you forget it.
        {keyFileNote
          ? " With a key file (below), the vault file alone is not enough to test guesses, so a weaker passphrase is less of a risk."
          : null}
      </p>
      <PassphraseInput
        label={secondLabel}
        inputRef={model.second}
        disabled={disabled}
        onInput={() => {
          model.changed("second");
          onInput?.();
        }}
        invalid={stats.confirmTouched && !stats.matches}
        describedBy={errorId}
      />
      <p className="field-hint" aria-live="polite">
        {stats.confirmTouched ? (stats.matches ? "Passphrases match." : "Passphrases do not match yet.") : " "}
      </p>
    </>
  );
}

/** The meter: an exact value for a suggestion, else zxcvbn's estimate. */
function StrengthMeter({ model, id }: { model: NewPassphrase; id: string }) {
  const { info } = useApp();
  const { suggested, estimate, stats } = model;
  const level = suggested !== null ? 4 : estimate === null ? 0 : Math.max(1, estimate.score);
  // The suggestion in full, to be written down (the input may be too narrow). Copied from the
  // input into the DOM directly, so it never enters React state either; gone once edited.
  const shown = useRef<HTMLElement>(null);
  useLayoutEffect(() => {
    if (suggested !== null && shown.current) shown.current.textContent = model.first.current?.value ?? "";
  }, [suggested, model.first]);
  return (
    <div className="strength passphrase-strength">
      <div className={`meter level-${level}`} aria-hidden="true">
        <span />
        <span />
        <span />
        <span />
      </div>
      <div id={id} aria-live="polite">
        {suggested !== null ? (
          <>
            <p className="small">
              <strong>Strength: {SCORE_LABELS[4]}</strong>{" "}
              <span className="muted">
                · {suggested.words} random words, {suggested.bits} bits – exact, not an estimate
              </span>
            </p>
            <div className="warning small suggestion-note">
              <AlertIcon />
              <div>
                <p>Write this passphrase down now and keep it somewhere safe:</p>
                <code ref={shown} className="suggestion-text" />
                <p>You can change words or replace it before you continue.</p>
              </div>
            </div>
          </>
        ) : stats.length === 0 ? (
          <p className="small muted">Strength: type a passphrase, or let the app suggest one.</p>
        ) : estimate === null ? (
          <p className="small muted">Estimating strength…</p>
        ) : (
          <>
            <p className="small">
              <strong>Strength: {SCORE_LABELS[estimate.score]}</strong>
              {estimate.score < MIN_ACCEPTED_SCORE ? (
                <span className="strength-too-weak"> – too easy to guess, the app will not accept it</span>
              ) : null}
            </p>
            {estimate.score === MIN_ACCEPTED_SCORE ? (
              <p className="warning small">
                <AlertIcon /> Fair is the minimum. Someone with a copy of the vault file might still guess it: add a
                few more random words.
              </p>
            ) : null}
            {estimate.warning !== null ? <p className="small strength-feedback">{estimate.warning}</p> : null}
            {estimate.suggestions.length > 0 ? (
              <ul className="small muted strength-suggestions">
                {estimate.suggestions.map((s) => (
                  <li key={s}>{s}</li>
                ))}
              </ul>
            ) : null}
          </>
        )}
      </div>
      {suggested === null && estimate !== null ? (
        <p className="small muted">
          Estimated guesses to find it: about 10<sup>{Math.max(0, Math.floor(estimate.guessesLog10))}</sup> (zxcvbn
          estimate; every guess costs an attacker one Argon2id run with {info.kdf.memoryMiB} MiB)
        </p>
      ) : null}
    </div>
  );
}
