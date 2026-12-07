import { useEffect, useId, useRef, useState } from "react";
import { api } from "../api/client";
import type { Entry } from "../api/types";
import { useApp } from "../context";
import { entryPolicySummary, formatDate, KIND_INFO, KIND_TOOLTIP, safeHttpUrl } from "../lib/format";
import { cardHint, detailsOf, kindLabel } from "../lib/entryModel";
import { useReveal } from "../lib/useReveal";
import { KindIcon } from "./KindIcon";
import { useReadOnlyControl, writeTitle } from "./ReadOnly";
import {
  ChevronIcon,
  CopyIcon,
  EditIcon,
  ExternalIcon,
  EyeIcon,
  EyeOffIcon,
  HistoryIcon,
  KeyIcon,
  RotateIcon,
  TrashIcon,
  UserIcon,
} from "./Icons";

export type EntryAction = "edit" | "rotate" | "changePassword" | "delete";

interface EntryCardProps {
  entry: Entry;
  expanded: boolean;
  onToggle: () => void;
  onAction: (action: EntryAction, entry: Entry) => void;
}

/** "current" or "h0", "h1", … for previous passwords. */
type PasswordKey = string;

const keyFor = (history?: number): PasswordKey => (history === undefined ? "current" : `h${history}`);

export function EntryCard({ entry, expanded, onToggle, onAction }: EntryCardProps) {
  const { info, clipboard, notify, handleError } = useApp();
  const { revealed, show, hide } = useReveal();
  // A read-only vault: reading and copying stay, every change is disabled up front.
  const readOnly = info.readOnly !== null;
  const readOnlyTitle = writeTitle(info);
  const ro = useReadOnlyControl();
  const [pending, setPending] = useState<PasswordKey | null>(null);
  const detailsId = useId();
  const url = safeHttpUrl(entry.url);
  const stored = entry.kind === "STORED";
  const details = detailsOf(entry);
  const isLogin = details.kind === "login";
  const hint = cardHint(details);
  const summary = entryPolicySummary(entry);
  const maskLength = entry.policy?.length ?? 12;

  // A rotation or password change replaces the current password and shifts the history
  // (h0 becomes h1, …): a value shown before belongs to the old state. Hide it, and
  // ignore a reveal that was requested before the change but answers after it.
  const version = `${entry.updated}|${entry.kind}|${entry.token ?? ""}|${entry.historyCount}`;
  const versionRef = useRef(version);
  versionRef.current = version;
  useEffect(() => hide(), [version, hide]);

  const copyPassword = async (history?: number) => {
    const key = keyFor(history);
    setPending(key);
    const password = api.password(entry.id, history);
    password.catch(() => undefined); // handled below
    try {
      await clipboard.copySecret(password);
      notify(
        history === undefined
          ? "Password copied. The clipboard clears in 20 s."
          : `Previous password ${history + 1} copied. The clipboard clears in 20 s.`,
        "success",
      );
    } catch {
      const apiError = await password.then(
        () => null,
        (e: unknown) => e,
      );
      if (apiError !== null) handleError(apiError);
      else notify("Could not copy to the clipboard.", "error");
    } finally {
      setPending(null);
    }
  };

  const togglePassword = async (history?: number) => {
    const key = keyFor(history);
    if (revealed?.key === `${version}#${key}`) return hide();
    setPending(key);
    try {
      const value = await api.password(entry.id, history);
      if (versionRef.current === version) show(`${version}#${key}`, value);
    } catch (err) {
      handleError(err);
    } finally {
      setPending(null);
    }
  };

  const copyPlain = async (text: string, what: string) => {
    try {
      await clipboard.copyText(text);
      notify(`${what} copied.`, "success");
    } catch {
      notify("Could not copy to the clipboard.", "error");
    }
  };

  const shown = (key: PasswordKey) => (revealed?.key === `${version}#${key}` ? revealed.value : null);

  // Notes moved by the update to format 7: a secret record, fetched on request, dropped when the card closes.
  const [movedNotes, setMovedNotes] = useState<string | null>(null);
  const [notesPending, setNotesPending] = useState(false);
  useEffect(() => {
    if (!expanded) setMovedNotes(null);
  }, [expanded]);
  const toggleMovedNotes = async () => {
    if (movedNotes !== null) return setMovedNotes(null);
    setNotesPending(true);
    try {
      setMovedNotes(await api.movedNotes(entry.id));
    } catch (err) {
      handleError(err);
    } finally {
      setNotesPending(false);
    }
  };

  return (
    <li id={`entry-${entry.id}`} className={`entry${expanded ? " is-expanded" : ""}`}>
      <div className="entry-row">
        <div className={`entry-avatar${isLogin ? "" : ` entry-avatar-kind kind-${details.kind}`}`} aria-hidden="true">
          {isLogin ? initial(entry.site) : <KindIcon kind={details.kind} />}
        </div>
        <button type="button" className="entry-main" aria-expanded={expanded} aria-controls={detailsId} onClick={onToggle}>
          <span className="entry-site">{entry.site}</span>
          <span className="entry-meta">
            {isLogin ? null : <span className="kind-label">{kindLabel(details.kind)}</span>}
            {entry.username ? <span className="entry-user">{entry.username}</span> : null}
            {hint !== null ? (
              <span className="card-hint" aria-label={`Card number ending in ${hint}`}>
                •••• {hint}
              </span>
            ) : null}
            {details.hasPassword ? (
              <span className={`kind-badge kind-${stored ? "stored" : "generated"}`} title={KIND_TOOLTIP}>
                {KIND_INFO[entry.kind].label}
                <span className="sr-only">. {KIND_INFO[entry.kind].explanation}</span>
              </span>
            ) : null}
            {summary !== null ? <span className="entry-policy">{summary}</span> : null}
            <span className="entry-date">Updated {formatDate(entry.updated)}</span>
          </span>
        </button>
        <div className="entry-quick">
          {details.hasPassword ? (
            <button
              type="button"
              className="icon-button"
              onClick={() => void copyPassword()}
              disabled={pending === "current"}
              aria-label={`Copy password for ${entry.site}`}
              title="Copy password"
            >
              {pending === "current" ? <span className="spinner" aria-hidden="true" /> : <KeyIcon />}
            </button>
          ) : null}
          {entry.username ? (
            <button
              type="button"
              className="icon-button hide-narrow"
              onClick={() => void copyPlain(entry.username, "Username")}
              aria-label={`Copy username for ${entry.site}`}
              title="Copy username"
            >
              <UserIcon />
            </button>
          ) : null}
          {url ? (
            <a
              className="icon-button hide-narrow"
              href={url}
              target="_blank"
              rel="noopener noreferrer"
              aria-label={`Open ${entry.site} in a new tab`}
              title="Open website"
            >
              <ExternalIcon />
            </a>
          ) : null}
          <button
            type="button"
            className="icon-button chevron"
            onClick={onToggle}
            aria-expanded={expanded}
            aria-controls={detailsId}
            aria-label={expanded ? `Hide details for ${entry.site}` : `Show details for ${entry.site}`}
          >
            <ChevronIcon />
          </button>
        </div>
      </div>

      <div id={detailsId} className="entry-details" hidden={!expanded}>
        {expanded ? (
          <>
            <dl className="details">
              {details.hasPassword ? (
                <div className="detail">
                  <dt>Password</dt>
                  <dd>
                    <PasswordValue value={shown("current")} length={maskLength} />
                    <div className="detail-actions">
                      <RevealButton shown={shown("current") !== null} busy={pending === "current"} onClick={() => void togglePassword()} />
                      <button type="button" className="button button-sm" onClick={() => void copyPassword()} disabled={pending === "current"}>
                        <CopyIcon /> Copy
                      </button>
                    </div>
                  </dd>
                </div>
              ) : null}
              {entry.username ? (
                <div className="detail">
                  <dt>Username</dt>
                  <dd>
                    <span className="detail-value">{entry.username}</span>
                    <div className="detail-actions">
                      <button type="button" className="button button-sm" onClick={() => void copyPlain(entry.username, "Username")}>
                        <CopyIcon /> Copy
                      </button>
                    </div>
                  </dd>
                </div>
              ) : null}
              {entry.url ? (
                <div className="detail">
                  <dt>URL</dt>
                  <dd>
                    {url ? (
                      <a className="detail-value link" href={url} target="_blank" rel="noopener noreferrer">
                        {entry.url} <ExternalIcon className="icon-inline" />
                      </a>
                    ) : (
                      <span className="detail-value">{entry.url}</span>
                    )}
                  </dd>
                </div>
              ) : null}
              {entry.notes ? (
                <div className="detail">
                  <dt>Notes</dt>
                  <dd>
                    <span className="detail-value notes">{entry.notes}</span>
                  </dd>
                </div>
              ) : null}
              {entry.movedNotes ? (
                <div className="detail">
                  <dt>{entry.notes ? "Earlier notes" : "Notes"}</dt>
                  <dd>
                    {movedNotes === null ? (
                      <span className="detail-value muted">
                        Moved into a hidden field by the update to format 7. They are not shown in the list or searched.
                      </span>
                    ) : (
                      <span className="detail-value notes">{movedNotes}</span>
                    )}
                    <div className="detail-actions">
                      <button
                        type="button"
                        className="button button-sm"
                        onClick={() => void toggleMovedNotes()}
                        disabled={notesPending}
                        aria-label={movedNotes === null ? `Show notes of ${entry.site}` : `Hide notes of ${entry.site}`}
                      >
                        {movedNotes === null ? <EyeIcon /> : <EyeOffIcon />} {movedNotes === null ? "Show" : "Hide"}
                      </button>
                    </div>
                  </dd>
                </div>
              ) : null}
              {details.hasPassword ? (
                <div className="detail">
                  <dt>Type</dt>
                  <dd>
                    <span className="detail-value kind-explanation">{KIND_INFO[entry.kind].explanation}</span>
                  </dd>
                </div>
              ) : null}
              {entry.token !== null ? (
                <div className="detail">
                  <dt>Token</dt>
                  <dd>
                    <code className="detail-value token">{entry.token}</code>
                    <div className="detail-actions">
                      <button type="button" className="button button-sm" onClick={() => void copyPlain(entry.token ?? "", "Token")}>
                        <CopyIcon /> Copy
                      </button>
                    </div>
                  </dd>
                </div>
              ) : null}
              {entry.historyCount > 0 ? (
                <div className="detail">
                  <dt>
                    <HistoryIcon className="icon-inline" /> Previous passwords
                    <span className="sr-only"> (1 = most recent)</span>
                  </dt>
                  <dd>
                    <ol className="history">
                      {Array.from({ length: entry.historyCount }, (_, i) => {
                        const key = keyFor(i);
                        return (
                          <li key={key}>
                            <span className="history-label">
                              Previous password {i + 1}
                              {i === 0 ? <span className="muted"> (most recent)</span> : null}
                            </span>
                            <PasswordValue value={shown(key)} length={12} />
                            <div className="detail-actions">
                              <RevealButton shown={shown(key) !== null} busy={pending === key} onClick={() => void togglePassword(i)} />
                              <button type="button" className="button button-sm" onClick={() => void copyPassword(i)} disabled={pending === key}>
                                <CopyIcon /> Copy
                              </button>
                            </div>
                          </li>
                        );
                      })}
                    </ol>
                  </dd>
                </div>
              ) : null}
            </dl>
            <div className="entry-footer">
              <span className="muted small">Created {formatDate(entry.created)}</span>
              <div className="entry-footer-actions">
                {ro.reason}
                <button type="button" className="button button-sm" onClick={() => onAction("edit", entry)} disabled={readOnly} {...ro.a11y} title={readOnlyTitle}>
                  <EditIcon /> Edit
                </button>
                {stored && details.hasPassword ? (
                  <button type="button" className="button button-sm" onClick={() => onAction("changePassword", entry)} disabled={readOnly} {...ro.a11y} title={readOnlyTitle}>
                    <KeyIcon /> Change password
                  </button>
                ) : null}
                {details.hasPassword ? (
                  <button
                    type="button"
                    className="button button-sm"
                    onClick={() => onAction("rotate", entry)}
                    disabled={readOnly} {...ro.a11y}
                    title={writeTitle(info, stored ? "Replace the saved password with a generated one" : undefined)}
                  >
                    <RotateIcon /> New password
                  </button>
                ) : null}
                <button type="button" className="button button-sm button-danger-ghost" onClick={() => onAction("delete", entry)} disabled={readOnly} {...ro.a11y} title={readOnlyTitle}>
                  <TrashIcon /> Delete
                </button>
              </div>
            </div>
          </>
        ) : null}
      </div>
    </li>
  );
}

function initial(site: string): string {
  const ch = [...site.replace(/^(https?:\/\/)?(www\.)?/i, "").trim()][0];
  return ch ? ch.toLocaleUpperCase() : "?";
}

function PasswordValue({ value, length }: { value: string | null; length: number }) {
  if (value === null) {
    return (
      <span className="detail-value masked" aria-label="Hidden password">
        {"•".repeat(Math.min(length, 16))}
      </span>
    );
  }
  return (
    <span className="detail-value revealed">
      <code className="password">{value}</code>
      <span className="reveal-timer" aria-hidden="true" />
      <span className="sr-only">Hides again in 10 seconds.</span>
    </span>
  );
}

function RevealButton({ shown, busy, onClick }: { shown: boolean; busy: boolean; onClick: () => void }) {
  return (
    <button type="button" className="button button-sm" onClick={onClick} disabled={busy} aria-pressed={shown}>
      {busy ? <span className="spinner" aria-hidden="true" /> : shown ? <EyeOffIcon /> : <EyeIcon />}
      {shown ? "Hide" : "Show"}
    </button>
  );
}
