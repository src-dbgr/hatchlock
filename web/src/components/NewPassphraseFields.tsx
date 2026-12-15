import { useEffect, useId, useLayoutEffect, useRef, useState, type RefObject } from "react";
import { api } from "../api/client";
import { useApp } from "../context";
import { t, useI18n } from "../i18n";
import {
  EMPTY_STATS,
  newPassphraseProblem,
  passphraseStats,
  RECOMMENDED_WORDS,
  type PassphraseProblem,
  type PassphraseStats,
  type PassphraseWhat,
} from "../lib/passphrase";
import {
  bitsToGuessesLog10,
  estimateStrength,
  hintText,
  loadEstimator,
  strengthProblem,
  VERDICT_LABELS,
  verdictFor,
  type StrengthEstimate,
  type Verdict,
} from "../lib/strength";
import { fileName, rememberedBreachFile } from "../lib/breachFile";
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
   * the passphrase in messages (default "master").
   */
  check: (min: number, what?: PassphraseWhat) => Promise<CheckResult>;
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

  const check = async (min: number, what?: PassphraseWhat): Promise<CheckResult> => {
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
  /**
   * The leak check note: "always" (default), or "ifChanged" where the form can keep the current master (a key
   * file removal), which the server does not check.
   */
  leakCheck?: "always" | "ifChanged";
  /**
   * What the passphrase protects, for the Fair warning: "vault file" (default) or "export file"
   * ("vault" and "export" work too); any other text is put into the warning as it is.
   */
  fileNoun?: "vault" | "export";
}

/** New passphrase twice with the strength checklist and meter (create screen, "Change master passphrase", export dialog). */
export function NewPassphraseFields({
  model,
  min,
  onInput,
  disabled = false,
  autoFocus = false,
  firstLabel,
  secondLabel,
  errorId,
  keyFileNote = false,
  note,
  fileNoun = "vault",
  leakCheck = "always",
}: NewPassphraseFieldsProps) {
  const { handleError } = useApp();
  const { t } = useI18n();
  const hintId = useId();
  const strengthId = useId();
  const leakId = useId();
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
        label={firstLabel ?? t("auth.master.label")}
        inputRef={model.first}
        disabled={locked}
        autoFocus={autoFocus}
        describedBy={`${hintId} ${strengthId} ${leakId}`}
        visible={model.visible}
        onVisibleChange={model.setVisible}
        onInput={() => {
          model.changed("first");
          onInput?.();
        }}
      />
      <ul id={hintId} className="checklist" aria-live="polite">
        <li className={lengthOk ? "ok" : ""}>
          {t("auth.newPassphrase.atLeast", { count: min })} <span className="muted">({stats.length}/{min})</span>
        </li>
        {/* A tip, not a requirement: never shown as unmet next to a Strong verdict. */}
        <li className="tip">
          {t("auth.newPassphrase.tip", { count: RECOMMENDED_WORDS })}{" "}
          <span className="muted">({t("auth.newPassphrase.words", { count: words })})</span>
        </li>
      </ul>
      <StrengthMeter model={model} id={strengthId} fileNoun={fileNoun} />
      {suggested !== null ? <SuggestionNote model={model} /> : null}
      <div className="suggest-row">
        <button type="button" className="button button-sm" onClick={suggest} disabled={locked}>
          {model.suggesting ? <span className="spinner" aria-hidden="true" /> : null}
          {t("auth.newPassphrase.suggest")}
        </button>
        <span className="muted small">{t("auth.newPassphrase.suggestHint")}</span>
      </div>
      <p className="field-hint passphrase-note">
        {note ?? t("auth.newPassphrase.note")}
        {keyFileNote ? t("auth.newPassphrase.keyFileNote") : null}
      </p>
      <LeakCheckNote id={leakId} ifChanged={leakCheck === "ifChanged"} />
      <PassphraseInput
        label={secondLabel ?? t("auth.master.repeatLabel")}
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
        {stats.confirmTouched ? (stats.matches ? t("auth.newPassphrase.match") : t("auth.newPassphrase.noMatchYet")) : " "}
      </p>
    </>
  );
}

/**
 * Whether the server will check the passphrase against the Pwned Passwords file remembered by "Check
 * passwords" (DESIGN.md §6.2): the client sends that file's path with the request that sets the passphrase.
 */
function LeakCheckNote({ id, ifChanged }: { id: string; ifChanged: boolean }) {
  const { t } = useI18n();
  // read on every render, and again when the window gets the focus or another tab changes it
  const [, refresh] = useState(0);
  useEffect(() => {
    const again = () => refresh((n) => n + 1);
    window.addEventListener("focus", again);
    window.addEventListener("storage", again);
    return () => {
      window.removeEventListener("focus", again);
      window.removeEventListener("storage", again);
    };
  }, []);
  const file = rememberedBreachFile();
  return (
    <p id={id} className="field-hint leak-check-note">
      {file === ""
        ? t("auth.leakCheck.off")
        : t(ifChanged ? "auth.leakCheck.onIfChanged" : "auth.leakCheck.on", { file: fileName(file) })}
    </p>
  );
}

const METER_LEVELS: Record<Verdict, number> = { tooWeak: 1, fair: 2, strong: 3, veryStrong: 4 };

/** The Fair warning for what the passphrase protects. */
function fairWarning(fileNoun: "vault" | "export"): string {
  return fileNoun === "export" ? t("auth.strength.fairWarning.export") : t("auth.strength.fairWarning.vault");
}

/** Pause after the last change before screen readers hear the new rating. */
const ANNOUNCE_DELAY_MS = 600;

/**
 * The meter: only the verdict, from the exact strength of a suggestion or else from zxcvbn's
 * guess estimate (bands in lib/strength.ts), plus zxcvbn's own warning and suggestions. The
 * visible text describes the first field; a hidden live region repeats verdict and warning once
 * typing pauses, not on every key. Neither contains the passphrase.
 */
function StrengthMeter({ model, id, fileNoun }: { model: NewPassphrase; id: string; fileNoun: "vault" | "export" }) {
  const { t } = useI18n();
  const { suggested, rating, stats } = model;
  const estimate = suggested === null && stats.length > 0 && rating.kind === "done" ? rating.estimate : null;
  const guessesLog10 = suggested !== null ? bitsToGuessesLog10(suggested.bits) : (estimate?.guessesLog10 ?? null);
  const verdict = guessesLog10 === null ? null : verdictFor(guessesLog10);

  let announcement = "";
  if (suggested !== null && verdict !== null) {
    announcement = t("auth.strength.suggestedAnnouncement", { verdict: VERDICT_LABELS[verdict] });
  } else if (stats.length > 0 && rating.kind === "failed") {
    announcement = t("auth.strength.failedAnnouncement");
  } else if (estimate !== null && verdict !== null) {
    announcement = [
      t("auth.strength.labelSentence", { verdict: VERDICT_LABELS[verdict] }),
      verdict === "tooWeak" ? t("auth.strength.tooWeakAnnouncement") : null,
      estimate.warning === null ? null : hintText("warning", estimate.warning),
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
        {suggested !== null && verdict !== null ? (
          <p className="small">
            <strong>{t("auth.strength.label", { verdict: VERDICT_LABELS[verdict] })}</strong>{" "}
            <span className="muted">{t("auth.strength.suggestedDetail", { count: suggested.words })}</span>
          </p>
        ) : stats.length === 0 ? (
          <p className="small muted">{t("auth.strength.empty")}</p>
        ) : rating.kind === "failed" ? (
          <p className="small muted">{t("auth.strength.failed")}</p>
        ) : estimate === null || verdict === null ? (
          <p className="small muted">{t("auth.strength.estimating")}</p>
        ) : (
          <>
            <p className="small">
              <strong>{t("auth.strength.label", { verdict: VERDICT_LABELS[verdict] })}</strong>
              {verdict === "tooWeak" ? <span className="strength-too-weak">{t("auth.strength.tooWeakInline")}</span> : null}
            </p>
            {verdict === "fair" ? (
              <p className="warning small">
                <AlertIcon /> {fairWarning(fileNoun)}
              </p>
            ) : null}
          </>
        )}
        {estimate !== null && estimate.warning !== null ? (
          <p className="small strength-feedback">{hintText("warning", estimate.warning)}</p>
        ) : null}
        {estimate !== null && estimate.suggestions.length > 0 ? (
          <ul className="small muted strength-suggestions">
            {estimate.suggestions.map((s) => (
              <li key={s}>{hintText("suggestion", s)}</li>
            ))}
          </ul>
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
  const { t } = useI18n();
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
          <p>{t("auth.newPassphrase.writeDown")}</p>
          <code ref={shown} className="suggestion-text" />
          <p>{t("auth.newPassphrase.canChange")}</p>
        </div>
      ) : (
        <div>
          <p>{t("auth.newPassphrase.hidden")}</p>
        </div>
      )}
    </div>
  );
}
