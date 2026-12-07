import { useEffect, useId, useRef, useState } from "react";
import { api } from "../api/client";
import type { Entry } from "../api/types";
import { useApp } from "../context";
import { entryPolicySummary, formatDate, KIND_INFO, KIND_TOOLTIP, safeHttpUrl } from "../lib/format";
import type { EntryField } from "../api/types";
import { cardHint, detailsOf, ENTRY_READ_ONLY_HINT, expiryState, fieldLabel, formatDateValue, kindLabel, NOTE_BODY } from "../lib/entryModel";
import { REVEAL_TEXT_MS, useReveal } from "../lib/useReveal";
import { Attachments } from "./Attachments";
import { KindIcon } from "./KindIcon";
import { OneTimeCode } from "./OneTimeCode";
import { useReprompt } from "./Reprompt";
import { useReadOnlyControl, writeTitle } from "./ReadOnly";
import {
  ChevronIcon,
  ClockIcon,
  CopyIcon,
  EditIcon,
  ExternalIcon,
  EyeIcon,
  EyeOffIcon,
  HistoryIcon,
  KeyIcon,
  ListIcon,
  LockIcon,
  RotateIcon,
  StarIcon,
  TagIcon,
  TrashIcon,
  UserIcon,
} from "./Icons";

export type EntryAction = "edit" | "fields" | "rotate" | "changePassword" | "delete";

interface EntryCardProps {
  entry: Entry;
  expanded: boolean;
  onToggle: () => void;
  onAction: (action: EntryAction, entry: Entry) => void;
  /** Marks the entry as favourite or not (format 7). */
  onToggleFavorite?: () => void;
  /** Shows only the entries with this tag. */
  onFilterTag?: (tag: string) => void;
}

/** "current" or "h0", "h1", … for previous passwords. */
type PasswordKey = string;
/** A password key, or "f:<field id>" for a hidden value. */
type SecretKey = string;

const keyFor = (history?: number): PasswordKey => (history === undefined ? "current" : `h${history}`);

export function EntryCard({ entry, expanded, onToggle, onAction, onToggleFavorite, onFilterTag }: EntryCardProps) {
  const { info, clipboard, notify, handleError } = useApp();
  const { revealed, show, hide } = useReveal();
  const confirm = useReprompt();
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
  // An entry written by a newer Hatchlock is shown and copied, never changed: its change buttons are
  // disabled with the same explanation as the star and the attachments.
  const entryReadOnlyId = useId();
  const changeProps = details.readOnly
    ? { disabled: true, title: ENTRY_READ_ONLY_HINT, "aria-describedby": entryReadOnlyId }
    : { disabled: readOnly, title: readOnlyTitle, ...ro.a11y };
  const expiry = expiryState(details.expires);
  const expiryText = expiry === "expired" ? "Expired" : expiry === "soon" ? "Expires soon" : null;
  const summary = entryPolicySummary(entry);
  const maskLength = entry.policy?.length ?? 12;

  // A rotation or password change replaces the current password and shifts the history
  // (h0 becomes h1, …): a value shown before belongs to the old state. Hide it, and
  // ignore a reveal that was requested before the change but answers after it.
  // The same for a changed field (rev): its hidden value may be another one now.
  const version = `${entry.updated}|${entry.kind}|${entry.token ?? ""}|${entry.historyCount}|${details.rev}`;
  const versionRef = useRef(version);
  versionRef.current = version;
  useEffect(() => hide(), [version, hide]);

  /** A password ("current", "h0", …) or a hidden field value ("f:<id>"), fetched on an explicit click only. */
  const fetchSecret = (key: SecretKey): Promise<string> =>
    key.startsWith("f:") ? api.fieldValue(entry.id, key.slice(2)) : api.password(entry.id, key === "current" ? undefined : Number(key.slice(1)));

  // The buttons of a pending request stay enabled (aria-disabled), so that they keep the focus,
  // also when a re-prompt dialog returns it to them; a second click while pending does nothing.
  const busyKey = useRef<SecretKey | null>(null);
  const begin = (key: SecretKey): boolean => {
    if (busyKey.current !== null) return false;
    busyKey.current = key;
    setPending(key);
    return true;
  };
  const end = () => {
    busyKey.current = null;
    setPending(null);
  };

  const copySecret = async (key: SecretKey, what: string) => {
    if (!begin(key)) return;
    const secret = confirm(() => fetchSecret(key));
    secret.catch(() => undefined); // handled below
    try {
      await clipboard.copySecret(secret);
      notify(`${what} copied. The clipboard clears in 20 s.`, "success");
    } catch {
      const apiError = await secret.then(
        () => null,
        (e: unknown) => e,
      );
      if (apiError !== null) handleError(apiError);
      else notify("Could not copy to the clipboard.", "error");
    } finally {
      end();
    }
  };

  const copyPassword = (history?: number) => copySecret(keyFor(history), history === undefined ? "Password" : `Previous password ${history + 1}`);

  const toggleSecret = async (key: SecretKey, ms?: number) => {
    if (revealed?.key === `${version}#${key}`) return hide();
    if (!begin(key)) return;
    try {
      const value = await confirm(() => fetchSecret(key));
      if (versionRef.current === version) show(`${version}#${key}`, value, ms);
    } catch (err) {
      handleError(err);
    } finally {
      end();
    }
  };

  const togglePassword = (history?: number) => toggleSecret(keyFor(history));

  const copyPlain = async (text: string, what: string) => {
    try {
      await clipboard.copyText(text);
      notify(`${what} copied.`, "success");
    } catch {
      notify("Could not copy to the clipboard.", "error");
    }
  };

  const shown = (key: PasswordKey) => (revealed?.key === `${version}#${key}` ? revealed.value : null);

  // Notes moved by the update to format 7: a secret record, fetched on request, and dropped like any
  // revealed value: when the tab is hidden, after REVEAL_TEXT_MS (a minute: long text), when the card
  // closes and on unmount (lock).
  const notes = useReveal();
  const hideNotes = notes.hide;
  const movedNotes = notes.revealed?.value ?? null;
  const [notesPending, setNotesPending] = useState(false);
  useEffect(() => {
    if (!expanded) hideNotes();
  }, [expanded, hideNotes]);
  const toggleMovedNotes = async () => {
    if (notesPending) return;
    if (movedNotes !== null) return hideNotes();
    setNotesPending(true);
    try {
      notes.show("moved", await confirm(() => api.movedNotes(entry.id)), REVEAL_TEXT_MS);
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
            {details.reprompt ? (
              <span className="reprompt-mark" title="Asks for the master passphrase before showing secrets">
                <LockIcon className="icon-inline" />
                <span className="sr-only">Asks for the master passphrase</span>
              </span>
            ) : null}
            {entry.username ? <span className="entry-user">{entry.username}</span> : null}
            {hint !== null ? (
              <span className="card-hint" aria-label={`Card number ending in ${hint}`}>
                •••• {hint}
              </span>
            ) : null}
            {expiryText !== null && details.expires !== null ? (
              <span className={`expiry-badge expiry-${expiry}`} title={`Expires ${formatDateValue(details.expires)}`}>
                <ClockIcon className="icon-inline" /> {expiryText}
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
              aria-disabled={pending === "current" || undefined}
              aria-label={`Copy password for ${entry.site}`}
              title="Copy password"
            >
              {pending === "current" ? <span className="spinner" aria-hidden="true" /> : <KeyIcon />}
            </button>
          ) : null}
          {entry.details !== null && onToggleFavorite ? (
            <button
              type="button"
              className={`icon-button favorite-toggle${details.favorite ? " is-favorite" : ""}`}
              onClick={onToggleFavorite}
              aria-pressed={details.favorite}
              disabled={readOnly || details.readOnly}
              aria-label={`Favourite: ${entry.site}`}
              title={details.readOnly ? ENTRY_READ_ONLY_HINT : writeTitle(info, details.favorite ? "Remove from favourites" : "Add to favourites")}
            >
              <StarIcon />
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
                      <button type="button" className="button button-sm" onClick={() => void copyPassword()} aria-disabled={pending === "current" || undefined}>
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
              {details.urls.length === 1 ? (
                <div className="detail">
                  <dt>{isLogin ? "URL" : "Website"}</dt>
                  <dd>
                    <WebsiteLink url={details.urls[0]!} className="detail-value" />
                  </dd>
                </div>
              ) : details.urls.length > 1 ? (
                <div className="detail">
                  <dt>Websites</dt>
                  <dd>
                    <ul className="url-list">
                      {details.urls.map((u, i) => (
                        <li key={i}>
                          <WebsiteLink url={u} />
                          {i === 0 ? <span className="url-main">main</span> : null}
                        </li>
                      ))}
                    </ul>
                  </dd>
                </div>
              ) : null}
              {details.fields.map((f) => (
                <FieldDetail
                  key={f.id}
                  entryId={entry.id}
                  field={f}
                  title={entry.site}
                  shown={shown(`f:${f.id}`)}
                  busy={pending === `f:${f.id}`}
                  onToggle={() => void toggleSecret(`f:${f.id}`, f.role === NOTE_BODY ? REVEAL_TEXT_MS : undefined)}
                  onCopySecret={() => void copySecret(`f:${f.id}`, fieldLabel(f))}
                  onCopyText={(value) => void copyPlain(value, fieldLabel(f))}
                />
              ))}
              {details.expires !== null ? (
                <div className="detail">
                  <dt>Expires</dt>
                  <dd>
                    <span className="detail-value">
                      {formatDateValue(details.expires)}
                      {expiryText !== null ? <span className={`expiry-badge expiry-${expiry}`}>{expiryText}</span> : null}
                    </span>
                  </dd>
                </div>
              ) : null}
              {details.tags.length > 0 ? (
                <div className="detail">
                  <dt>Tags</dt>
                  <dd>
                    <ul className="tag-list">
                      {details.tags.map((tag) => (
                        <li key={tag}>
                          {onFilterTag ? (
                            <button type="button" className="tag" onClick={() => onFilterTag(tag)} aria-label={`Show entries tagged ${tag}`}>
                              <TagIcon className="icon-inline" /> {tag}
                            </button>
                          ) : (
                            <span className="tag">{tag}</span>
                          )}
                        </li>
                      ))}
                    </ul>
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
                        aria-disabled={notesPending || undefined}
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
                              <button type="button" className="button button-sm" onClick={() => void copyPassword(i)} aria-disabled={pending === key || undefined}>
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
            {details.readOnly ? (
              <p id={entryReadOnlyId} className="muted small entry-read-only">
                {ENTRY_READ_ONLY_HINT}
              </p>
            ) : null}
            {entry.details !== null ? <Attachments entryId={entry.id} title={entry.site} writable={!details.readOnly} blockedReason={details.readOnly ? ENTRY_READ_ONLY_HINT : undefined} /> : null}
            <div className="entry-footer">
              <span className="muted small">Created {formatDate(entry.created)}</span>
              <div className="entry-footer-actions">
                {ro.reason}
                <button type="button" className="button button-sm" onClick={() => onAction("edit", entry)} {...changeProps}>
                  <EditIcon /> Edit
                </button>
                {entry.details !== null ? (
                  <button type="button" className="button button-sm" onClick={() => onAction("fields", entry)} {...changeProps}>
                    <ListIcon /> Fields
                  </button>
                ) : null}
                {stored && details.hasPassword ? (
                  <button type="button" className="button button-sm" onClick={() => onAction("changePassword", entry)} {...changeProps}>
                    <KeyIcon /> Change password
                  </button>
                ) : null}
                {details.hasPassword ? (
                  <button
                    type="button"
                    className="button button-sm"
                    onClick={() => onAction("rotate", entry)}
                    {...changeProps}
                    {...(details.readOnly ? {} : { title: writeTitle(info, stored ? "Replace the saved password with a generated one" : undefined) })}
                  >
                    <RotateIcon /> New password
                  </button>
                ) : null}
                <button type="button" className="button button-sm button-danger-ghost" onClick={() => onAction("delete", entry)} {...changeProps}>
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

/** A website: a link for http(s), plain text otherwise. */
function WebsiteLink({ url, className = "" }: { url: string; className?: string }) {
  const href = safeHttpUrl(url);
  return href ? (
    <a className={`${className} link`.trim()} href={href} target="_blank" rel="noopener noreferrer">
      {url} <ExternalIcon className="icon-inline" />
    </a>
  ) : (
    <span className={className}>{url}</span>
  );
}

/**
 * One field of an entry. Text and dates are shown and copied as they are; a hidden value only after
 * an explicit Show (hidden again after 10 s) or Copy (cleared from the clipboard after 20 s).
 */
function FieldDetail({
  entryId,
  field,
  title,
  shown,
  busy,
  onToggle,
  onCopySecret,
  onCopyText,
}: {
  entryId: string;
  field: EntryField;
  title: string;
  shown: string | null;
  busy: boolean;
  onToggle: () => void;
  onCopySecret: () => void;
  onCopyText: (value: string) => void;
}) {
  const confirm = useReprompt();
  const label = fieldLabel(field);
  if (!field.known) {
    return (
      <div className="detail">
        <dt>{label}</dt>
        <dd>
          <span className="detail-value muted">A field of a newer Hatchlock version; it cannot be shown here.</span>
        </dd>
      </div>
    );
  }
  if (field.kind === "hidden") {
    return (
      <div className="detail">
        <dt>{label}</dt>
        <dd>
          {shown === null ? (
            <span className="detail-value masked" aria-label={field.hint ? `${label}, hidden, ending in ${field.hint}` : `${label}, hidden`}>
              {field.hint ? `•••• ${field.hint}` : "••••••••"}
            </span>
          ) : (
            <span className="detail-value revealed">
              {field.role === NOTE_BODY ? <span className="notes secret-note">{shown}</span> : <code className="password">{shown}</code>}
              <span className={`reveal-timer${field.role === NOTE_BODY ? " reveal-timer-long" : ""}`} aria-hidden="true" />
              <span className="sr-only">{field.role === NOTE_BODY ? "Hides again in a minute." : "Hides again in 10 seconds."}</span>
            </span>
          )}
          <div className="detail-actions">
            <button type="button" className="button button-sm" onClick={onToggle} aria-disabled={busy || undefined} aria-pressed={shown !== null} aria-label={`${shown === null ? "Show" : "Hide"} ${label} of ${title}`}>
              {busy ? <span className="spinner" aria-hidden="true" /> : shown === null ? <EyeIcon /> : <EyeOffIcon />}
              {shown === null ? "Show" : "Hide"}
            </button>
            <button type="button" className="button button-sm" onClick={onCopySecret} aria-disabled={busy || undefined} aria-label={`Copy ${label} of ${title}`}>
              <CopyIcon /> Copy
            </button>
          </div>
        </dd>
      </div>
    );
  }
  if (field.kind === "totp") {
    return (
      <div className="detail">
        <dt>{label}</dt>
        <dd>
          <OneTimeCode entryId={entryId} fieldId={field.id} label={label} title={title} confirm={confirm} />
        </dd>
      </div>
    );
  }
  const value = field.value ?? "";
  return (
    <div className="detail">
      <dt>{label}</dt>
      <dd>
        <span className="detail-value notes">{field.kind === "date" ? formatDateValue(value) : value}</span>
        {value !== "" ? (
          <div className="detail-actions">
            <button type="button" className="button button-sm" onClick={() => onCopyText(value)} aria-label={`Copy ${label} of ${title}`}>
              <CopyIcon /> Copy
            </button>
          </div>
        ) : null}
      </dd>
    </div>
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
    <button type="button" className="button button-sm" onClick={onClick} aria-disabled={busy || undefined} aria-pressed={shown}>
      {busy ? <span className="spinner" aria-hidden="true" /> : shown ? <EyeOffIcon /> : <EyeIcon />}
      {shown ? "Hide" : "Show"}
    </button>
  );
}
