import { useCallback, useEffect, useRef, useState } from "react";
import { api, ApiError, needsReprompt } from "../api/client";
import type { OneTimeCode as Code } from "../api/types";
import { useApp } from "../context";
import { useI18n } from "../i18n";
import { CopyIcon, EyeIcon } from "./Icons";

/** Extra wait after a period ends, so that the next request falls into the new period. */
const PERIOD_MARGIN_MS = 300;

/** "123456" → "123 456", "12345678" → "1234 5678" */
export function groupCode(code: string): string {
  const half = Math.ceil(code.length / 2);
  return code.length >= 6 ? `${code.slice(0, half)} ${code.slice(half)}` : code;
}

type Ask = <T>(run: () => Promise<T>) => Promise<T>;
const direct: Ask = (run) => run();
const tabHidden = (): boolean => document.visibilityState === "hidden";

/**
 * The current one-time code of a TOTP field with the seconds left. It asks the server at most once
 * per period, only while it is shown and the tab is visible (these requests do not count as
 * activity, so an open code never keeps the vault unlocked), and drops the code when the tab is
 * hidden or the entry closes. The key itself never reaches the page. `confirm` wraps a request in
 * the re-prompt of an entry that asks for the master passphrase first.
 */
export function OneTimeCode({ entryId, fieldId, label, title, confirm = direct }: { entryId: string; fieldId: string; label: string; title: string; confirm?: Ask }) {
  const { t } = useI18n();
  const { clipboard, notify, handleError } = useApp();
  const [code, setCode] = useState<Code | null>(null);
  const [left, setLeft] = useState(0);
  const [problem, setProblem] = useState<string | null>(null);
  // The entry asks for the master passphrase first: wait for an explicit click.
  const [held, setHeld] = useState(false);
  const heldRef = useRef(held);
  heldRef.current = held;
  const next = useRef<number | undefined>(undefined);
  const tick = useRef<number | undefined>(undefined);
  // Every load and every stop starts a new generation: an answer of an older one is dropped, so
  // that at most one request is pending and one timer is set (also under StrictMode).
  const generation = useRef(0);

  const stop = useCallback(() => {
    generation.current++;
    window.clearTimeout(next.current);
    window.clearInterval(tick.current);
    next.current = undefined;
    tick.current = undefined;
  }, []);

  // The code of the current period and when the period ends: shown again without a request when the
  // tab comes back within the period. Dropped with the component (the entry closes, the vault locks).
  const last = useRef<{ code: Code; ends: number } | null>(null);

  const load = useCallback(
    async (ask: Ask) => {
      stop();
      const mine = generation.current;
      if (tabHidden()) return;
      const display = (answer: Code, ends: number) => {
        setCode(answer);
        setProblem(null);
        setHeld(false);
        setLeft(Math.max(0, Math.ceil((ends - Date.now()) / 1000)));
        tick.current = window.setInterval(() => setLeft(Math.max(0, Math.ceil((ends - Date.now()) / 1000))), 1000);
        next.current = window.setTimeout(() => void load(direct), Math.max(0, ends - Date.now()) + PERIOD_MARGIN_MS);
      };
      const cached = last.current;
      if (cached !== null && Date.now() < cached.ends) return display(cached.code, cached.ends); // at most once per period
      try {
        const answer = await ask(() => api.oneTimeCode(entryId, fieldId));
        if (mine !== generation.current || tabHidden()) return;
        const ends = Date.now() + answer.remaining * 1000;
        last.current = { code: answer, ends };
        display(answer, ends);
      } catch (err) {
        if (mine !== generation.current) return;
        setCode(null);
        if (needsReprompt(err)) setHeld(true);
        else if (err instanceof ApiError && err.kind === "invalid") setProblem(err.message);
        else handleError(err);
      }
    },
    [entryId, fieldId, handleError, stop],
  );

  useEffect(() => {
    // Started from a timer that the cleanup cancels: a mount that is undone at once (StrictMode)
    // sends no request.
    next.current = window.setTimeout(() => void load(direct), 0);
    const onVisibility = () => {
      if (tabHidden()) {
        stop();
        setCode(null);
      } else if (!heldRef.current) void load(direct);
    };
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      stop();
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [load, stop]);

  const copy = async () => {
    if (code === null) return;
    try {
      await clipboard.copySecret(code.code);
      notify(t("fields.totp.copied", { label }), "success");
    } catch {
      notify(t("fields.totp.copyFailed"), "error");
    }
  };

  if (problem !== null) return <span className="detail-value field-hint-error">{problem}</span>;
  if (held) {
    return (
      <>
        <span className="detail-value masked">••• •••</span>
        <div className="detail-actions">
          <button type="button" className="button button-sm" onClick={() => void load(confirm)} aria-label={t("fields.totp.show", { label, title })}>
            <EyeIcon /> {t("common.show")}
          </button>
        </div>
      </>
    );
  }
  return (
    <>
      <span className="detail-value totp">
        <code className="totp-code" aria-live="polite" aria-atomic="true">
          {code === null ? "••• •••" : groupCode(code.code)}
        </code>
        {code !== null ? (
          <span className="totp-left" title={t("fields.totp.secondsTitle")}>
            <span className="sr-only">{t("fields.totp.nextIn")}</span>
            {t("fields.totp.seconds", { seconds: left })}
          </span>
        ) : null}
      </span>
      <div className="detail-actions">
        <button type="button" className="button button-sm" onClick={() => void copy()} disabled={code === null} aria-label={t("fields.totp.copy", { label, title })}>
          <CopyIcon /> {t("common.copy")}
        </button>
      </div>
    </>
  );
}
