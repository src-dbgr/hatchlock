import { useId, useRef, useState, type FormEvent } from "react";
import { api, ApiError } from "../api/client";
import { Brand } from "../components/Brand";
import { PassphraseInput } from "../components/PassphraseInput";
import { useApp } from "../context";
import { countCodePoints, countWords } from "../lib/text";

const RECOMMENDED_WORDS = 6;

interface Stats {
  length: number;
  words: number;
  matches: boolean;
  confirmTouched: boolean;
}

const EMPTY: Stats = { length: 0, words: 0, matches: false, confirmTouched: false };

export function CreateVault({ onCreated }: { onCreated: () => void }) {
  const { info, handleError } = useApp();
  const first = useRef<HTMLInputElement>(null);
  const second = useRef<HTMLInputElement>(null);
  // Only derived numbers live in state, never the passphrase itself.
  const [stats, setStats] = useState<Stats>(EMPTY);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const hintId = useId();
  const errorId = useId();
  const min = info.minMasterLength;

  const update = () => {
    const a = first.current?.value ?? "";
    const b = second.current?.value ?? "";
    setStats({ length: countCodePoints(a), words: countWords(a), matches: a === b && a !== "", confirmTouched: b !== "" });
    setError(null);
  };

  const clearInputs = () => {
    if (first.current) first.current.value = "";
    if (second.current) second.current.value = "";
    setStats(EMPTY);
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const a = first.current?.value ?? "";
    const b = second.current?.value ?? "";
    if (countCodePoints(a) < min) {
      setError(`The master passphrase needs at least ${min} characters.`);
      return;
    }
    if (a !== b) {
      setError("The two passphrases do not match.");
      if (second.current) second.current.value = "";
      second.current?.focus();
      setStats((s) => ({ ...s, matches: false, confirmTouched: false }));
      return;
    }
    setBusy(true);
    const sending = api.createVault(a);
    clearInputs();
    try {
      await sending;
      onCreated();
    } catch (err) {
      setBusy(false);
      if (err instanceof ApiError && (err.kind === "invalid" || err.kind === "other")) {
        setError(err.message);
        first.current?.focus();
      } else {
        handleError(err);
      }
    }
  };

  const lengthOk = stats.length >= min;
  const wordsOk = stats.words >= RECOMMENDED_WORDS;

  return (
    <main className="auth-page">
      <div className="auth-brand">
        <Brand />
      </div>
      <section className="card auth-card" aria-labelledby="create-title">
        <h1 id="create-title">Create vault</h1>
        <p className="muted">
          Choose one master passphrase. It derives every password together with each entry's token – nobody can
          recover it for you, so pick something you will remember.
        </p>
        <form onSubmit={submit} noValidate aria-busy={busy}>
          <PassphraseInput
            label="Master passphrase"
            inputRef={first}
            disabled={busy}
            autoFocus
            describedBy={hintId}
            onInput={update}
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
          <PassphraseInput
            label="Repeat master passphrase"
            inputRef={second}
            disabled={busy}
            onInput={update}
            invalid={stats.confirmTouched && !stats.matches}
            describedBy={error ? errorId : undefined}
          />
          <p className="field-hint" aria-live="polite">
            {stats.confirmTouched ? (stats.matches ? "Passphrases match." : "Passphrases do not match yet.") : " "}
          </p>
          {error ? (
            <p id={errorId} className="form-error" role="alert">
              {error}
            </p>
          ) : null}
          <button type="submit" className="button button-primary button-block" disabled={busy}>
            {busy ? <span className="spinner" aria-hidden="true" /> : null}
            {busy ? "Creating vault…" : "Create vault"}
          </button>
          {busy ? (
            <p className="muted small center" role="status">
              Deriving the key with Argon2id ({info.kdf.memoryMiB} MiB) – this takes a moment.
            </p>
          ) : null}
        </form>
      </section>
    </main>
  );
}
