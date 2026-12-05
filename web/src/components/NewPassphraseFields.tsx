import { useEffect, useId, useLayoutEffect, useRef, useState, type RefObject } from "react";
import { api } from "../api/client";
import { useApp } from "../context";
import { EMPTY_STATS, newPassphraseProblem, passphraseStats, RECOMMENDED_WORDS, type PassphraseProblem, type PassphraseStats } from "../lib/passphrase";
import {
  bitsToGuessesLog10,
  crackTimeSentence,
  estimateStrength,
  loadEstimator,
  strengthProblem,
  VERDICT_LABELS,
  verdictFor,
  type StrengthEstimate,
  type Verdict,
} from "../lib/strength";
import { AlertIcon } from "./Icons";
import { PassphraseInput } from "./PassphraseInput";

/** Strength of a suggested passphrase: exact, from the server's word count. */
interface Suggested {
  words: number;
  bits: number;
}

/** The zxcvbn rating of the first field. */
export type Rating =
  | { kind: "none" } // empty, or a suggestion (rated by its exact strength instead)
  | { kind: "pending" }
  | { kind: "failed" } // zxcvbn could not be loaded
  | { kind: "done"; estimate: StrengthEstimate };

/** Result of {@link NewPassphrase.check}: the exact value that was checked, to be sent as it is. */
export type CheckResult = { ok: true; passphrase: string } | { ok: false; problem: PassphraseProblem };

/**
 * State of a new master passphrase entered twice: counts, the zxcvbn rating (computed in the
 * browser) and a suggestion from POST /api/passphrase. Only derived numbers and texts are
 * kept in React state; the passphrase itself lives in the two uncontrolled inputs.
 */
export interface NewPassphrase {
  first: RefObject<HTMLInputElement | null>;
  second: RefObject<HTMLInputElement | null>;
  stats: PassphraseStats;
  rating: Rating;
  suggested: Suggested | null;
  visible: boolean;
  setVisible: (visible: boolean) => void;
  suggesting: boolean;
  /** After input in the first field (re-rates) or the repeat field. */
  changed: (field: "first" | "second") => void;
  /**
   * Fills both fields with a suggestion and shows it; throws an ApiError if the request fails.
   * The fields are disabled meanwhile, and an answer that arrives after any change is dropped.
   */
  suggest: () => Promise<void>;
  /**
   * Length, match and (unless suggested) the strength verdict of the current value; on a mismatch the
   * repeat field is cleared. Without zxcvbn only length and match are checked. `what` names
   * the passphrase in messages (default "master passphrase").
   */
  check: (min: number, what?: string) => Promise<CheckResult>;
  clear: () => void;
}

export function useNewPassphrase(): NewPassphrase {
  const first = useRef<HTMLInputElement>(null);
  const second = useRef<HTMLInputElement>(null);
  const [stats, setStats] = useState<PassphraseStats>(EMPTY_STATS);
  const [rating, setRating] = useState<Rating>({ kind: "none" });
  const [suggested, setSuggested] = useState<Suggested | null>(null);
  const [visible, setVisible] = useState(false);
  const [suggesting, setSuggesting] = useState(false);
  /** Counts changes of the first field, so a late rating of an older value is dropped. */
  const generation = useRef(0);
  /** Counts changes of either field, so a late suggestion never overwrites what was typed meanwhile. */
  const edits = useRef(0);

  // zxcvbn is loaded only on the screens that ask for a new passphrase, as soon as they open.
  useEffect(() => {
    void loadEstimator();
  }, []);

  const value = (ref: RefObject<HTMLInputElement | null>) => ref.current?.value ?? "";
  const recount = () => setStats(passphraseStats(value(first), value(second)));

  const rate = (text: string, current: number): Promise<StrengthEstimate | null> =>
    estimateStrength(text).then((estimate) => {
      if (generation.current === current) setRating(estimate === null ? { kind: "failed" } : { kind: "done", estimate });
      return estimate;
    });

  const changed = (field: "first" | "second") => {
    edits.current++;
    recount();
    if (field === "second") return;
    const current = ++generation.current;
    setSuggested(null); // edited: no longer exactly the suggestion
    const text = value(first);
    if (text === "") {
      setRating({ kind: "none" });
      return;
    }
    setRating((r) => (r.kind === "done" || r.kind === "failed" ? r : { kind: "pending" }));
    void rate(text, current);
  };

  const suggest = async () => {
    const started = edits.current;
    setSuggesting(true);
    try {
      const suggestion = await api.suggestPassphrase();
      if (edits.current !== started) return; // something changed meanwhile: keep it
      edits.current++;
      generation.current++;
      if (first.current) first.current.value = suggestion.passphrase;
      if (second.current) second.current.value = suggestion.passphrase;
      recount();
      setRating({ kind: "none" });
      setSuggested({ words: suggestion.words, bits: suggestion.bits });
      setVisible(true);
    } finally {
      setSuggesting(false);
    }
  };

  const check = async (min: number, what?: string): Promise<CheckResult> => {
    const passphrase = value(first);
    const problem = newPassphraseProblem(passphrase, value(second), min, what);
    if (problem !== null) {
      if (problem.kind === "mismatch" && second.current) {
        second.current.value = "";
        edits.current++;
        setStats(passphraseStats(passphrase, ""));
      }
      return { ok: false, problem };
    }
    if (suggested === null) {
      const message = strengthProblem(await rate(passphrase, generation.current));
      if (message !== null) return { ok: false, problem: { kind: "weak", message } };
    }
    return { ok: true, passphrase };
  };

  const clear = () => {
    if (first.current) first.current.value = "";
    if (second.current) second.current.value = "";
    generation.current++;
    edits.current++;
    setStats(EMPTY_STATS);
    setRating({ kind: "none" });
    setSuggested(null);
    setVisible(false);
  };

  return { first, second, stats, rating, suggested, visible, setVisible, suggesting, changed, suggest, check, clear };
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
  /** Replaces the note about the master passphrase (e.g. for the export passphrase). */
  note?: string;
  /** What the passphrase protects, for the time to crack: "If someone stole your vault file, …". */
  fileNoun?: string;
  /**
   * What one guess costs, for the assumptions under the time to crack; default: one Argon2id
   * run with the vault's memory (e.g. "one scrypt run with 1 GiB of memory" for an export).
   */
  guessCost?: string;
}

/** New passphrase twice with the strength checklist and meter (create screen, "Change master passphrase", export dialog). */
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
  note,
  fileNoun = "vault file",
  guessCost,
}: NewPassphraseFieldsProps) {
  const { handleError } = useApp();
  const hintId = useId();
  const strengthId = useId();
  const { stats, suggested } = model;
  const words = suggested?.words ?? stats.words;
  const lengthOk = stats.length >= min;
  const locked = disabled || model.suggesting;

  const suggest = () => {
    model.suggest().then(() => onInput?.(), handleError);
  };

  return (
    <>
      <PassphraseInput
        label={firstLabel}
        inputRef={model.first}
        disabled={locked}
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
        {/* A tip, not a requirement: never shown as unmet next to a Strong verdict. */}
        <li className="tip">
          Tip: {RECOMMENDED_WORDS} or more random words, e.g. picked with dice{" "}
          <span className="muted">
            ({words} {words === 1 ? "word" : "words"})
          </span>
        </li>
      </ul>
      <StrengthMeter model={model} id={strengthId} fileNoun={fileNoun} guessCost={guessCost} />
      {suggested !== null ? <SuggestionNote model={model} /> : null}
      <div className="suggest-row">
        <button type="button" className="button button-sm" onClick={suggest} disabled={locked}>
          {model.suggesting ? <span className="spinner" aria-hidden="true" /> : null}
          Suggest a passphrase
        </button>
        <span className="muted small">random words, made on this computer</span>
      </div>
      <p className="field-hint passphrase-note">
        {note ?? "Nobody can recover your master passphrase if you forget it."}
        {keyFileNote
          ? " With a key file (below), the vault file alone is not enough to test guesses, so a weaker passphrase is less of a risk."
          : null}
      </p>
      <PassphraseInput
        label={secondLabel}
        inputRef={model.second}
        disabled={locked}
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

const METER_LEVELS: Record<Verdict, number> = { tooWeak: 1, fair: 2, strong: 3, veryStrong: 4 };

/** Pause after the last change before screen readers hear the new rating. */
const ANNOUNCE_DELAY_MS = 600;

/**
 * The meter: the verdict and the time to crack, from the exact strength of a suggestion or
 * else from zxcvbn's guess estimate (bands in lib/strength.ts). The visible text describes the
 * first field; a hidden live region repeats verdict and time once typing pauses, so the time,
 * which changes with almost every key, is not read out on every key. Neither contains the
 * passphrase.
 */
function StrengthMeter({
  model,
  id,
  fileNoun,
  guessCost,
}: {
  model: NewPassphrase;
  id: string;
  fileNoun: string;
  guessCost: string | undefined;
}) {
  const { info } = useApp();
  const { suggested, rating, stats } = model;
  const estimate = suggested === null && stats.length > 0 && rating.kind === "done" ? rating.estimate : null;
  const guessesLog10 = suggested !== null ? bitsToGuessesLog10(suggested.bits) : (estimate?.guessesLog10 ?? null);
  const verdict = guessesLog10 === null ? null : verdictFor(guessesLog10);
  const time = guessesLog10 === null ? null : crackTimeSentence(guessesLog10, fileNoun);
  const memoryMiB = info.kdf.memoryMiB;
  const memory = memoryMiB % 1024 === 0 ? `${memoryMiB / 1024} GiB` : `${memoryMiB} MiB`;

  let announcement = "";
  if (suggested !== null) {
    announcement = `Strength: ${VERDICT_LABELS.veryStrong}, exact. ${time} Suggestion filled in; shown below.`;
  } else if (stats.length > 0 && rating.kind === "failed") {
    announcement = "Strength could not be estimated. Only the minimum length is checked.";
  } else if (estimate !== null && verdict !== null) {
    announcement = [
      `Strength: ${VERDICT_LABELS[verdict]}.`,
      verdict === "tooWeak" ? "Too easy to guess, the app will not accept it." : null,
      time,
      estimate.warning,
    ]
      .filter((part) => part !== null)
      .join(" ");
  }
  const [announced, setAnnounced] = useState("");
  useEffect(() => {
    const timer = setTimeout(() => setAnnounced(announcement), ANNOUNCE_DELAY_MS);
    return () => clearTimeout(timer);
  }, [announcement]);

  return (
    <div className="strength passphrase-strength">
      <div className={`meter level-${verdict === null ? 0 : METER_LEVELS[verdict]}`} aria-hidden="true">
        <span />
        <span />
        <span />
        <span />
      </div>
      <div id={id}>
        {suggested !== null ? (
          <p className="small">
            <strong>Strength: {VERDICT_LABELS.veryStrong}</strong>{" "}
            <span className="muted">
              · {suggested.words} random words, {suggested.bits} bits – exact, not an estimate. Suggestion filled in;
              shown below.
            </span>
          </p>
        ) : stats.length === 0 ? (
          <p className="small muted">Strength: type a passphrase, or let the app suggest one.</p>
        ) : rating.kind === "failed" ? (
          <p className="small muted">
            Strength could not be estimated (the strength checker did not load). Only the minimum length is checked.
          </p>
        ) : estimate === null || verdict === null ? (
          <p className="small muted">Estimating strength…</p>
        ) : (
          <>
            <p className="small">
              <strong>Strength: {VERDICT_LABELS[verdict]}</strong>
              {verdict === "tooWeak" ? (
                <span className="strength-too-weak"> – too easy to guess, the app will not accept it</span>
              ) : null}
            </p>
            {verdict === "fair" ? (
              <p className="warning small">
                <AlertIcon /> Fair is accepted, but an attacker with many computers and a copy of your {fileNoun} could
                find it. {RECOMMENDED_WORDS} random words are far safer: try “Suggest a passphrase”.
              </p>
            ) : null}
          </>
        )}
        {time !== null ? <p className="small strength-time">{time}</p> : null}
        {estimate !== null && estimate.warning !== null ? (
          <p className="small strength-feedback">{estimate.warning}</p>
        ) : null}
        {estimate !== null && estimate.suggestions.length > 0 ? (
          <ul className="small muted strength-suggestions">
            {estimate.suggestions.map((s) => (
              <li key={s}>{s}</li>
            ))}
          </ul>
        ) : null}
        {time !== null ? (
          <p className="small muted">
            Assumes every guess costs {guessCost ?? `one Argon2id run with ${memory} of memory`}, about 1 second on a fast computer, and
            that half of all possibilities are tried on average.{" "}
            {suggested !== null ? "Possibilities counted exactly." : "Possibilities estimated by zxcvbn."}
          </p>
        ) : null}
      </div>
      <p className="visually-hidden" aria-live="polite">
        {announced}
      </p>
    </div>
  );
}

/**
 * The suggestion in full, to be written down (the input may be too narrow). Outside every live
 * region and description, and only while the field is shown: "Hide" hides it here too. Copied
 * from the input into the DOM directly, so it never enters React state; gone once edited.
 */
function SuggestionNote({ model }: { model: NewPassphrase }) {
  const shown = useRef<HTMLElement>(null);
  const { suggested, visible, first } = model;
  useLayoutEffect(() => {
    if (shown.current) shown.current.textContent = first.current?.value ?? "";
  }, [suggested, visible, first]);
  return (
    <div className="warning small suggestion-note">
      <AlertIcon />
      {visible ? (
        <div>
          <p>Write this passphrase down now and keep it somewhere safe:</p>
          <code ref={shown} className="suggestion-text" />
          <p>You can change words or replace it before you continue.</p>
        </div>
      ) : (
        <div>
          <p>The suggestion is hidden. Show it with the eye button of the field to write it down.</p>
        </div>
      )}
    </div>
  );
}
