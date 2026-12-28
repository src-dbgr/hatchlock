import { useEffect, useId, useRef, useState } from "react";
import { api } from "../api/client";
import type { Entry } from "../api/types";
import { useApp } from "../context";
import { formatDateTime, t, useI18n } from "../i18n";
import { entryPolicySummary, formatDate, KIND_INFO, kindTooltip, safeHttpUrl } from "../lib/format";
import type { EntryField } from "../api/types";
import { cardHint, detailsOf, entryReadOnlyHint, expiryState, fieldLabel, formatDateValue, kindLabel, NOTE_BODY } from "../lib/entryModel";
import { REVEAL_TEXT_MS, useReveal } from "../lib/useReveal";
import { Attachments } from "./Attachments";
import { KindIcon } from "./KindIcon";
import { OneTimeCode } from "./OneTimeCode";
import { useReprompt } from "./Reprompt";
import { useReadOnlyControl, writeTitle } from "./ReadOnly";
import {
  AlertIcon,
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

/** What a second version says about the entry it was split from (concept folder-sync 9.2). */
export interface SecondVersion {
  why: string;
  /** The other version: in the list (with its title and last change), in the trash, or deleted for good. */
  main: { at: "entry"; title: string; updated: string } | { at: "trash" } | { at: "gone" };
  mainAttachments: boolean;
}

/** Which of the two versions is where, in one sentence. */
function conflictText({ why, main }: SecondVersion, rich: ReturnType<typeof useI18n>["rich"]) {
  if (why === "purge") return t("vault.conflict.purge");
  if (why === "rekey") return t("vault.conflict.rekey");
  if (main.at === "gone") return t("vault.conflict.gone");
  if (main.at === "trash") return t("vault.conflict.trash");
  return rich("vault.conflict.edit", { title: <strong>{main.title}</strong> });
}

function versionTimes(entry: Entry, { main }: SecondVersion): string {
  const when = (iso: string) => formatDateTime(new Date(iso), { dateStyle: "medium", timeStyle: "short" });
  return main.at === "entry"
    ? t("vault.conflict.times", { when: when(entry.updated), other: when(main.updated) })
    : t("vault.conflict.time", { when: when(entry.updated) });
}

interface EntryCardProps {
  entry: Entry;
  expanded: boolean;
  onToggle: () => void;
  onAction: (action: EntryAction, entry: Entry) => void;
  /** Marks the entry as favourite or not (format 7). */
  onToggleFavorite?: () => void;
  /** Shows only the entries with this tag. */
  onFilterTag?: (tag: string) => void;
  /** In the selection mode of the list (export of chosen entries): whether this entry is ticked. */
  selection?: { selected: boolean; onChange: (selected: boolean) => void };
  /**
   * A second version kept by a merge (a conflict copy), and the two ways to resolve it.
   */
  conflict?: SecondVersion & { onKeep: () => void; onDelete: () => void };
}

/** "current" or "h0", "h1", … for previous passwords. */
type PasswordKey = string;
/** A password key, or "f:<field id>" for a hidden value. */
type SecretKey = string;

const keyFor = (history?: number): PasswordKey => (history === undefined ? "current" : `h${history}`);

export function EntryCard({ entry, expanded, onToggle, onAction, onToggleFavorite, onFilterTag, selection, conflict }: EntryCardProps) {
  const { info, clipboard, notify, handleError } = useApp();
  const { t, rich } = useI18n();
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
    ? { disabled: true, title: entryReadOnlyHint(), "aria-describedby": entryReadOnlyId }
    : { disabled: readOnly, title: readOnlyTitle, ...ro.a11y };
  const expiry = expiryState(details.expires);
  const expiryText = expiry === "expired" ? t("vault.entry.expired") : expiry === "soon" ? t("vault.entry.expiresSoon") : null;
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
      notify(t("vault.entry.copiedSecret", { what }), "success");
    } catch {
      const apiError = await secret.then(
        () => null,
        (e: unknown) => e,
      );
      if (apiError !== null) handleError(apiError);
      else notify(t("vault.entry.copyFailed"), "error");
    } finally {
      end();
    }
  };

  const copyPassword = (history?: number) => copySecret(keyFor(history), history === undefined ? t("vault.entry.password") : t("vault.entry.previousPassword", { number: history + 1 }));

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
      notify(t("vault.entry.copied", { what }), "success");
    } catch {
      notify(t("vault.entry.copyFailed"), "error");
    }
  };

  const shown = (key: PasswordKey) => (revealed?.key === `${version}#${key}` ? revealed.value : null);

  return (
    <li id={`entry-${entry.id}`} className={`entry${expanded ? " is-expanded" : ""}${selection?.selected ? " is-selected" : ""}`}>
      <div className="entry-row">
        {selection ? (
          <label className="entry-select">
            <input
              type="checkbox"
              className="entry-select-box"
              checked={selection.selected}
              onChange={(e) => selection.onChange(e.target.checked)}
              aria-label={t("vault.select.entry", { site: entry.site })}
            />
          </label>
        ) : null}
        <div className={`entry-avatar${isLogin ? "" : ` entry-avatar-kind kind-${details.kind}`}`} aria-hidden="true">
          {isLogin ? initial(entry.site) : <KindIcon kind={details.kind} />}
        </div>
        <button type="button" className="entry-main" aria-expanded={expanded} aria-controls={detailsId} onClick={onToggle}>
          <span className="entry-site">{entry.site}</span>
          <span className="entry-meta">
            {conflict ? <span className="conflict-badge">{t("vault.conflict.badge")}</span> : null}
            {isLogin ? null : <span className="kind-label">{kindLabel(details.kind)}</span>}
            {details.reprompt ? (
              <span className="reprompt-mark" title={t("vault.entry.repromptTitle")}>
                <LockIcon className="icon-inline" />
                <span className="sr-only">{t("vault.entry.reprompt")}</span>
              </span>
            ) : null}
            {entry.username ? <span className="entry-user">{entry.username}</span> : null}
            {hint !== null ? (
              <span className="card-hint" aria-label={t("vault.entry.cardEnding", { hint })}>
                •••• {hint}
              </span>
            ) : null}
            {expiryText !== null && details.expires !== null ? (
              <span className={`expiry-badge expiry-${expiry}`} title={t("vault.entry.expiresOn", { date: formatDateValue(details.expires) })}>
                <ClockIcon className="icon-inline" /> {expiryText}
              </span>
            ) : null}
            {details.hasPassword ? (
              <span className={`kind-badge kind-${stored ? "stored" : "generated"}`} title={kindTooltip()}>
                {KIND_INFO[entry.kind].label}
                <span className="sr-only">. {KIND_INFO[entry.kind].explanation}</span>
              </span>
            ) : null}
            {summary !== null ? <span className="entry-policy">{summary}</span> : null}
            <span className="entry-date">{t("vault.entry.updated", { date: formatDate(entry.updated) })}</span>
          </span>
        </button>
        <div className="entry-quick">
          {details.hasPassword ? (
            <button
              type="button"
              className="icon-button"
              onClick={() => void copyPassword()}
              aria-disabled={pending === "current" || undefined}
              aria-label={t("vault.entry.copyPasswordFor", { site: entry.site })}
              title={t("vault.entry.copyPassword")}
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
              aria-label={t("vault.entry.favoriteFor", { site: entry.site })}
              title={details.readOnly ? entryReadOnlyHint() : writeTitle(info, details.favorite ? t("vault.entry.removeFavorite") : t("vault.entry.addFavorite"))}
            >
              <StarIcon />
            </button>
          ) : null}
          {entry.username ? (
            <button
              type="button"
              className="icon-button hide-narrow"
              onClick={() => void copyPlain(entry.username, t("vault.entry.username"))}
              aria-label={t("vault.entry.copyUsernameFor", { site: entry.site })}
              title={t("vault.entry.copyUsername")}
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
              aria-label={t("vault.entry.openSiteNewTab", { site: entry.site })}
              title={t("vault.entry.openWebsite")}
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
            aria-label={expanded ? t("vault.entry.hideDetails", { site: entry.site }) : t("vault.entry.showDetails", { site: entry.site })}
          >
            <ChevronIcon />
          </button>
        </div>
      </div>

      <div id={detailsId} className="entry-details" hidden={!expanded}>
        {expanded ? (
          <>
            {conflict ? (
              <div className="conflict-note warning small">
                <AlertIcon />
                <div>
                  <p>
                    {conflictText(conflict, rich)} {versionTimes(entry, conflict)}
                  </p>
                  {conflict.main.at !== "gone" && conflict.mainAttachments && conflict.why !== "purge" && !details.readOnly ? <p>{t("vault.conflict.attachments")}</p> : null}
                  {details.readOnly ? (
                    <p className="muted">{t("vault.conflict.newer")}</p>
                  ) : (
                    <div className="detail-actions">
                      <button
                        type="button"
                        className="button button-sm"
                        onClick={conflict.onKeep}
                        disabled={readOnly}
                        title={readOnlyTitle}
                        {...ro.a11y}
                        aria-label={t("vault.conflict.keepName", { site: entry.site })}
                      >
                        {t("vault.conflict.keep")}
                      </button>
                      <button
                        type="button"
                        className="button button-sm button-danger-ghost"
                        onClick={conflict.onDelete}
                        disabled={readOnly}
                        title={readOnlyTitle}
                        {...ro.a11y}
                        aria-label={t("vault.conflict.deleteName", { site: entry.site })}
                      >
                        <TrashIcon /> {t("vault.conflict.delete")}
                      </button>
                    </div>
                  )}
                </div>
              </div>
            ) : null}
            <dl className="details">
              {details.hasPassword ? (
                <div className="detail">
                  <dt>{t("vault.entry.password")}</dt>
                  <dd>
                    <PasswordValue value={shown("current")} length={maskLength} />
                    <div className="detail-actions">
                      <RevealButton shown={shown("current") !== null} busy={pending === "current"} onClick={() => void togglePassword()} />
                      <button type="button" className="button button-sm" onClick={() => void copyPassword()} aria-disabled={pending === "current" || undefined}>
                        <CopyIcon /> {t("common.copy")}
                      </button>
                    </div>
                  </dd>
                </div>
              ) : null}
              {entry.username ? (
                <div className="detail">
                  <dt>{t("vault.entry.username")}</dt>
                  <dd>
                    <span className="detail-value">{entry.username}</span>
                    <div className="detail-actions">
                      <button type="button" className="button button-sm" onClick={() => void copyPlain(entry.username, t("vault.entry.username"))}>
                        <CopyIcon /> {t("common.copy")}
                      </button>
                    </div>
                  </dd>
                </div>
              ) : null}
              {details.urls.length === 1 ? (
                <div className="detail">
                  <dt>{isLogin ? t("vault.entry.url") : t("vault.entry.website")}</dt>
                  <dd>
                    <WebsiteLink url={details.urls[0]!} className="detail-value" />
                  </dd>
                </div>
              ) : details.urls.length > 1 ? (
                <div className="detail">
                  <dt>{t("vault.entry.websites")}</dt>
                  <dd>
                    <ul className="url-list">
                      {details.urls.map((u, i) => (
                        <li key={i}>
                          <WebsiteLink url={u} />
                          {i === 0 ? <span className="url-main">{t("vault.entry.mainUrl")}</span> : null}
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
                  <dt>{t("vault.entry.expires")}</dt>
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
                  <dt>{t("vault.entry.tags")}</dt>
                  <dd>
                    <ul className="tag-list">
                      {details.tags.map((tag) => (
                        <li key={tag}>
                          {onFilterTag ? (
                            <button type="button" className="tag" onClick={() => onFilterTag(tag)} aria-label={t("vault.entry.showTagged", { tag })}>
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
                  <dt>{t("vault.entry.notes")}</dt>
                  <dd>
                    <span className="detail-value notes">{entry.notes}</span>
                  </dd>
                </div>
              ) : null}
              {details.hasPassword ? (
                <div className="detail">
                  <dt>{t("vault.entry.type")}</dt>
                  <dd>
                    <span className="detail-value kind-explanation">{KIND_INFO[entry.kind].explanation}</span>
                  </dd>
                </div>
              ) : null}
              {entry.token !== null ? (
                <div className="detail">
                  <dt>{t("vault.entry.token")}</dt>
                  <dd>
                    <code className="detail-value token">{entry.token}</code>
                    <div className="detail-actions">
                      <button type="button" className="button button-sm" onClick={() => void copyPlain(entry.token ?? "", t("vault.entry.token"))}>
                        <CopyIcon /> {t("common.copy")}
                      </button>
                    </div>
                  </dd>
                </div>
              ) : null}
              {entry.historyCount > 0 ? (
                <div className="detail">
                  <dt>
                    <HistoryIcon className="icon-inline" /> {t("vault.entry.previousPasswords")}
                    <span className="sr-only">{t("vault.entry.previousOrder")}</span>
                  </dt>
                  <dd>
                    <ol className="history">
                      {Array.from({ length: entry.historyCount }, (_, i) => {
                        const key = keyFor(i);
                        return (
                          <li key={key}>
                            <span className="history-label">
                              {t("vault.entry.previousPassword", { number: i + 1 })}
                              {i === 0 ? <span className="muted">{t("vault.entry.mostRecent")}</span> : null}
                            </span>
                            <PasswordValue value={shown(key)} length={12} />
                            <div className="detail-actions">
                              <RevealButton shown={shown(key) !== null} busy={pending === key} onClick={() => void togglePassword(i)} />
                              <button type="button" className="button button-sm" onClick={() => void copyPassword(i)} aria-disabled={pending === key || undefined}>
                                <CopyIcon /> {t("common.copy")}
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
                {entryReadOnlyHint()}
              </p>
            ) : null}
            {entry.details !== null ? <Attachments entryId={entry.id} title={entry.site} writable={!details.readOnly} blockedReason={details.readOnly ? entryReadOnlyHint() : undefined} /> : null}
            <div className="entry-footer">
              <span className="muted small">{t("vault.entry.created", { date: formatDate(entry.created) })}</span>
              <div className="entry-footer-actions">
                {ro.reason}
                <button type="button" className="button button-sm" onClick={() => onAction("edit", entry)} {...changeProps}>
                  <EditIcon /> {t("common.edit")}
                </button>
                {entry.details !== null ? (
                  <button type="button" className="button button-sm" onClick={() => onAction("fields", entry)} {...changeProps}>
                    <ListIcon /> {t("vault.entry.fields")}
                  </button>
                ) : null}
                {stored && details.hasPassword ? (
                  <button type="button" className="button button-sm" onClick={() => onAction("changePassword", entry)} {...changeProps}>
                    <KeyIcon /> {t("vault.entry.changePassword")}
                  </button>
                ) : null}
                {details.hasPassword ? (
                  <button
                    type="button"
                    className="button button-sm"
                    onClick={() => onAction("rotate", entry)}
                    {...changeProps}
                    {...(details.readOnly ? {} : { title: writeTitle(info, stored ? t("vault.entry.rotateStoredTitle") : undefined) })}
                  >
                    <RotateIcon /> {t("vault.entry.newPassword")}
                  </button>
                ) : null}
                <button type="button" className="button button-sm button-danger-ghost" onClick={() => onAction("delete", entry)} {...changeProps}>
                  <TrashIcon /> {t("common.delete")}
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
  const { t } = useI18n();
  const confirm = useReprompt();
  const label = fieldLabel(field);
  if (!field.known) {
    return (
      <div className="detail">
        <dt>{label}</dt>
        <dd>
          <span className="detail-value muted">{t("vault.entry.newerField")}</span>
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
            <span className="detail-value masked" aria-label={field.hint ? t("vault.entry.hiddenEnding", { label, hint: field.hint }) : t("vault.entry.hidden", { label })}>
              {field.hint ? `•••• ${field.hint}` : "••••••••"}
            </span>
          ) : (
            <span className="detail-value revealed">
              {field.role === NOTE_BODY ? <span className="notes secret-note">{shown}</span> : <code className="password">{shown}</code>}
              <span className={`reveal-timer${field.role === NOTE_BODY ? " reveal-timer-long" : ""}`} aria-hidden="true" />
              <span className="sr-only">{field.role === NOTE_BODY ? t("vault.entry.hidesMinute") : t("vault.entry.hidesSeconds")}</span>
            </span>
          )}
          <div className="detail-actions">
            <button type="button" className="button button-sm" onClick={onToggle} aria-disabled={busy || undefined} aria-pressed={shown !== null} aria-label={shown === null ? t("vault.entry.showField", { label, title }) : t("vault.entry.hideField", { label, title })}>
              {busy ? <span className="spinner" aria-hidden="true" /> : shown === null ? <EyeIcon /> : <EyeOffIcon />}
              {shown === null ? t("common.show") : t("common.hide")}
            </button>
            <button type="button" className="button button-sm" onClick={onCopySecret} aria-disabled={busy || undefined} aria-label={t("vault.entry.copyField", { label, title })}>
              <CopyIcon /> {t("common.copy")}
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
            <button type="button" className="button button-sm" onClick={() => onCopyText(value)} aria-label={t("vault.entry.copyField", { label, title })}>
              <CopyIcon /> {t("common.copy")}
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
  const { t } = useI18n();
  if (value === null) {
    return (
      <span className="detail-value masked" aria-label={t("vault.entry.hiddenPassword")}>
        {"•".repeat(Math.min(length, 16))}
      </span>
    );
  }
  return (
    <span className="detail-value revealed">
      <code className="password">{value}</code>
      <span className="reveal-timer" aria-hidden="true" />
      <span className="sr-only">{t("vault.entry.hidesSeconds")}</span>
    </span>
  );
}

function RevealButton({ shown, busy, onClick }: { shown: boolean; busy: boolean; onClick: () => void }) {
  const { t } = useI18n();
  return (
    <button type="button" className="button button-sm" onClick={onClick} aria-disabled={busy || undefined} aria-pressed={shown}>
      {busy ? <span className="spinner" aria-hidden="true" /> : shown ? <EyeOffIcon /> : <EyeIcon />}
      {shown ? t("common.hide") : t("common.show")}
    </button>
  );
}
