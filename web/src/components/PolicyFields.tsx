import { useEffect, useId, useState } from "react";
import { api, ApiError } from "../api/client";
import type { Policy, PolicyStrength } from "../api/types";
import { useApp } from "../context";
import { t as translate, useI18n } from "../i18n";
import { CLASS_INFO, normaliseClasses } from "../lib/format";
import { AlertIcon } from "./Icons";

export const MIN_LENGTH = 8;
export const MAX_LENGTH = 128;
export const DEFAULT_POLICY: Policy = { length: 32, classes: "luds" };

export function policyError(policy: Policy): string | null {
  if (!Number.isInteger(policy.length) || policy.length < MIN_LENGTH || policy.length > MAX_LENGTH) {
    return translate("entries.policy.lengthRange", { min: String(MIN_LENGTH), max: String(MAX_LENGTH) });
  }
  if (policy.classes === "") return translate("entries.policy.noClass");
  return null;
}

type StrengthState =
  | { kind: "idle" }
  | { kind: "loading"; last: PolicyStrength | null }
  | { kind: "ok"; value: PolicyStrength }
  | { kind: "error"; message: string };

const DEBOUNCE_MS = 250;

/** Length + character classes with a live strength display from POST /api/policy. */
export function PolicyFields({ policy, onChange, disabled }: { policy: Policy; onChange: (p: Policy) => void; disabled?: boolean }) {
  const { handleError } = useApp();
  const { t } = useI18n();
  const lengthId = useId();
  const classesHintId = useId();
  const [lengthText, setLengthText] = useState(String(policy.length));
  const [strength, setStrength] = useState<StrengthState>({ kind: "idle" });
  const localError = policyError(policy);

  useEffect(() => {
    if (localError !== null) {
      setStrength({ kind: "error", message: localError });
      return;
    }
    let cancelled = false;
    setStrength((s) => ({ kind: "loading", last: s.kind === "ok" ? s.value : s.kind === "loading" ? s.last : null }));
    const timer = window.setTimeout(() => {
      api.policyStrength(policy).then(
        (value) => {
          if (!cancelled) setStrength({ kind: "ok", value });
        },
        (err: unknown) => {
          if (cancelled) return;
          if (err instanceof ApiError && err.kind === "invalid") setStrength({ kind: "error", message: err.message });
          else {
            setStrength({ kind: "idle" });
            handleError(err);
          }
        },
      );
    }, DEBOUNCE_MS);
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [policy.length, policy.classes, localError, handleError]);

  const setLength = (text: string) => {
    setLengthText(text);
    const n = Number(text);
    if (text.trim() !== "" && Number.isFinite(n)) onChange({ ...policy, length: Math.trunc(n) });
  };

  const toggle = (id: string, checked: boolean) => {
    const set = new Set(policy.classes);
    if (checked) set.add(id);
    else set.delete(id);
    onChange({ ...policy, classes: normaliseClasses(set) });
  };

  return (
    <fieldset className="policy" disabled={disabled}>
      <legend>{t("entries.policy.legend")}</legend>
      <div className="field">
        <label htmlFor={lengthId}>{t("entries.policy.length")}</label>
        <div className="length-row">
          <input
            type="range"
            className="range"
            min={MIN_LENGTH}
            max={MAX_LENGTH}
            value={Math.min(Math.max(policy.length, MIN_LENGTH), MAX_LENGTH)}
            onChange={(e) => setLength(e.target.value)}
            aria-label={t("entries.policy.lengthSlider")}
            tabIndex={-1}
          />
          <input
            id={lengthId}
            className="input length-input"
            type="number"
            inputMode="numeric"
            min={MIN_LENGTH}
            max={MAX_LENGTH}
            value={lengthText}
            onChange={(e) => setLength(e.target.value)}
            onBlur={() => setLengthText(String(policy.length))}
          />
        </div>
      </div>
      <div className="field">
        <span className="label" id={classesHintId}>
          {t("entries.policy.characters")}
        </span>
        <div className="class-grid" role="group" aria-labelledby={classesHintId}>
          {CLASS_INFO.map((c) => (
            <label key={c.id} className="check">
              <input type="checkbox" checked={policy.classes.includes(c.id)} onChange={(e) => toggle(c.id, e.target.checked)} />
              <span>
                {c.label} <span className="muted mono">{c.sample}</span>
              </span>
            </label>
          ))}
        </div>
      </div>
      <StrengthView state={strength} />
    </fieldset>
  );
}

function level(bits: number): number {
  if (bits < 96) return 1;
  if (bits < 128) return 2;
  if (bits < 192) return 3;
  return 4;
}

function StrengthView({ state }: { state: StrengthState }) {
  const { t } = useI18n();
  if (state.kind === "error") {
    return (
      <p className="strength strength-error" role="alert">
        <AlertIcon /> {state.message}
      </p>
    );
  }
  const value = state.kind === "ok" ? state.value : state.kind === "loading" ? state.last : null;
  if (value === null) {
    return (
      <div className="strength" aria-live="polite">
        <div className="meter level-0" aria-hidden="true">
          <span />
          <span />
          <span />
          <span />
        </div>
        <p className="muted small">{t("entries.policy.calculating")}</p>
      </div>
    );
  }
  return (
    <div className={`strength${state.kind === "loading" ? " is-stale" : ""}`} aria-live="polite">
      <div className={`meter level-${level(value.entropyBits)}`} aria-hidden="true">
        <span />
        <span />
        <span />
        <span />
      </div>
      <p className="small">
        <strong>{t("entries.policy.bits", { bits: Math.round(value.entropyBits) })}</strong>{" "}
        <span className="muted">{t("entries.policy.quantumBits", { bits: Math.round(value.groverBits) })}</span>
      </p>
      {!value.recommended ? (
        <p className="warning small">
          <AlertIcon /> {t("entries.policy.weak")}
        </p>
      ) : null}
    </div>
  );
}
