import { useEffect, useRef, useState, useSyncExternalStore } from "react";
import { ApiError, api, isReadOnlyRefusal } from "../api/client";
import type { DuplicateEntry, HealthIssue, PasswordHealth } from "../api/types";
import { useApp } from "../context";
import { formatDateTime, useI18n } from "../i18n";
import { rememberedBreachFile, subscribeBreachFile } from "../lib/breachFile";
import { formatDate } from "../lib/format";
import { ConfirmDialog, Dialog } from "./Dialog";
import { TrashIcon } from "./Icons";
import { useReadOnlyControl } from "./ReadOnly";
import { PURGE_DAYS } from "./TrashView";

/**
 * The password report: weak passwords, passwords several entries share and, with a downloaded Pwned Passwords
 * file, leaked ones; and logins that are possibly duplicates, of which one can be moved to the trash here. The
 * server opens each password once in memory and answers only with titles, strengths, groups and counts; nothing
 * is stored or sent elsewhere.
 */
export function HealthDialog({
  focus,
  onClose,
  onShow,
  onTrashed,
}: {
  /**
   * The id of an entry to point at ("Open in Hatchlock" in the browser extension): its rows are marked as the
   * current ones, and the first one's button gets the focus once the report is there.
   */
  focus?: string | undefined;
  onClose: () => void;
  onShow: (id: string) => void;
  /** An entry of the report was moved to the trash. */
  onTrashed?: (entry: DuplicateEntry) => void;
}) {
  const { handleError, notify, refreshInfo } = useApp();
  const { t } = useI18n();
  // A read-only vault (a backup copy, a read-only folder) lists duplicates but cannot move one to the trash.
  const ro = useReadOnlyControl();
  const [confirmTrash, setConfirmTrash] = useState<DuplicateEntry | null>(null);
  const duplicatesHeading = useRef<HTMLHeadingElement>(null);
  const [health, setHealth] = useState<PasswordHealth | null>(null);
  const [breachFile, setBreachFile] = useState(rememberedBreachFile);
  const remembered = useSyncExternalStore(subscribeBreachFile, rememberedBreachFile);
  const [checkingFile, setCheckingFile] = useState(false);
  const [fileError, setFileError] = useState<string | null>(null);
  const closeRef = useRef(onClose);
  closeRef.current = onClose;
  const listsRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    let cancelled = false;
    api.passwordHealth().then(
      (h) => {
        if (!cancelled) setHealth(h);
      },
      (err: unknown) => {
        if (cancelled) return;
        closeRef.current();
        handleError(err);
      },
    );
    return () => {
      cancelled = true;
    };
  }, [handleError]); // once per opening

  useEffect(() => {
    if (health === null || focus === undefined) return;
    const row = listsRef.current?.querySelector<HTMLElement>('.health-item[aria-current="true"]');
    row?.scrollIntoView?.({ block: "nearest" });
    row?.querySelector<HTMLButtonElement>("button")?.focus();
  }, [health, focus]);

  const checkFile = async (event: React.FormEvent) => {
    event.preventDefault();
    const path = breachFile.trim();
    if (path === "" || checkingFile) return;
    setCheckingFile(true);
    setFileError(null);
    try {
      setHealth(await api.passwordHealth(path));
    } catch (err) {
      if (err instanceof ApiError && err.status === 400) setFileError(err.message);
      else handleError(err);
    } finally {
      setCheckingFile(false);
    }
  };

  const fileInput = useRef<HTMLInputElement>(null);
  const forgetFile = async () => {
    if (checkingFile) return;
    setCheckingFile(true);
    setFileError(null);
    try {
      await api.forgetBreachFile();
      setBreachFile("");
      setHealth((h) => (h === null ? h : { ...h, breachFileRemembered: null }));
      notify(t("io.health.fileForgotten"), "success");
      fileInput.current?.focus(); // the button, which had the focus, is gone
    } catch (err) {
      if (err instanceof ApiError && err.reason === "SETTING_NOT_CHANGED") setFileError(err.message);
      else handleError(err);
    } finally {
      setCheckingFile(false);
    }
  };

  const moveToTrash = async (entry: DuplicateEntry) => {
    try {
      await api.trashEntry(entry.id);
    } catch (err) {
      setConfirmTrash(null);
      handleError(err);
      if (isReadOnlyRefusal(err)) void refreshInfo();
      return;
    }
    // the group without it; a group of one is no longer a duplicate
    setHealth((h) =>
      h === null
        ? h
        : {
            ...h,
            issues: h.issues.filter((i) => i.id !== entry.id),
            duplicates: h.duplicates
              .map((g) => ({ ...g, entries: g.entries.filter((e) => e.id !== entry.id) }))
              .filter((g) => g.entries.length > 1),
          },
    );
    setConfirmTrash(null);
    onTrashed?.(entry);
    notify(t("io.health.movedToTrash", { title: entry.title }), "success");
    window.setTimeout(() => duplicatesHeading.current?.focus(), 0); // its button, which had the focus, is gone
  };

  const leaked = health?.issues.filter((i) => i.breached > 0 || i.breachedEarlier === true) ?? [];
  const old = (health?.issues.filter((i) => i.old) ?? []).sort((a, b) => (a.setAt ?? "").localeCompare(b.setAt ?? ""));
  const weak = health?.issues.filter((i) => i.weak) ?? [];
  const groups = new Map<number, HealthIssue[]>();
  for (const issue of health?.issues ?? []) {
    if (issue.reuseGroup > 0) groups.set(issue.reuseGroup, [...(groups.get(issue.reuseGroup) ?? []), issue]);
  }
  const reused = [...groups.values()];
  const duplicates = health?.duplicates ?? [];
  const row = (issue: HealthIssue, detail: string | null) => (
    <li key={issue.id} className="health-item" aria-current={issue.id === focus ? "true" : undefined}>
      <span className="health-entry">
        <span className="health-title">{issue.title}</span>
        {issue.username ? <span className="muted"> {issue.username}</span> : null}
        {detail ? <span className="health-detail">{detail}</span> : null}
      </span>
      <button type="button" className="button button-ghost button-sm" onClick={() => onShow(issue.id)} aria-label={t("io.health.showEntry", { title: issue.title })}>
        {t("common.show")}
      </button>
    </li>
  );

  const duplicateRow = (entry: DuplicateEntry) => (
    <li key={entry.id} className="health-item">
      <span className="health-entry">
        <span className="health-title">{entry.title}</span>
        <span className="muted"> {entry.username}</span>
        <span className="health-detail">
          {t("io.health.changed", { kind: entry.kind === "GENERATED" ? t("io.health.generated") : t("io.health.saved"), date: formatDate(entry.updated) })}
          {entry.url ? ` · ${entry.url}` : ""}
        </span>
      </span>
      <span className="health-actions">
        <button type="button" className="button button-ghost button-sm" onClick={() => onShow(entry.id)} aria-label={t("io.health.showEntry", { title: entry.title })}>
          {t("common.show")}
        </button>
        <button
          type="button"
          className="button button-ghost button-sm"
          onClick={() => {
            if (!ro.readOnly) setConfirmTrash(entry);
          }}
          aria-label={t("io.health.moveEntryToTrash", { title: entry.title })}
          {...ro.a11y}
        >
          <TrashIcon /> {t("io.health.moveToTrash")}
        </button>
      </span>
    </li>
  );

  return (
    <>
      <Dialog title={t("io.health.title")} onClose={onClose} description={t("io.health.description")}>
        {ro.reason}
        {/* One status region from the start: a region that appears together with its text is
            not announced by every screen reader (WCAG 4.1.3). */}
        <div role="status">
          {health === null ? (
            <p className="muted">
              <span className="spinner" aria-hidden="true" /> {t("io.health.checking")}
            </p>
          ) : (
            <p>
              {t(health.breachChecked ? "io.health.checkedWithFile" : "io.health.checked", { count: health.checked })}
              {leaked.length === 0 && weak.length === 0 && reused.length === 0
                ? health.breachChecked
                  ? t("io.health.noneFoundWithFile")
                  : t("io.health.noneFound")
                : null}
            </p>
          )}
        </div>
        {health === null ? null : (
          <div className="health" ref={listsRef}>
            {leaked.length > 0 ? (
              <section aria-labelledby="health-leaked">
                <h3 id="health-leaked">{t("io.health.leaked", { count: leaked.length })}</h3>
                <p className="field-hint">{t("io.health.leakedHint")}</p>
                <ul className="health-list">{leaked.map((i) => row(i, i.breached > 0 ? t("io.health.seen", { count: i.breached }) : t("io.health.seenEarlier")))}</ul>
              </section>
            ) : null}
            {weak.length > 0 ? (
              <section aria-labelledby="health-weak">
                <h3 id="health-weak">{t("io.health.weak", { count: weak.length })}</h3>
                <p className="field-hint">{t("io.health.weakHint")}</p>
                <ul className="health-list">{weak.map((i) => row(i, t(i.generated ? "io.health.bits" : "io.health.aboutBits", { bits: i.bits })))}</ul>
              </section>
            ) : null}
            {reused.length > 0 ? (
              <section aria-labelledby="health-reused">
                <h3 id="health-reused">{t("io.health.reused", { count: reused.length })}</h3>
                <p className="field-hint">{t("io.health.reusedHint")}</p>
                {reused.map((group) => (
                  <ul key={group[0]!.reuseGroup} className="health-list health-group" aria-label={t("io.health.sharedBy", { count: group.length })}>
                    {group.map((i) => row(i, null))}
                  </ul>
                ))}
              </section>
            ) : null}
            {old.length > 0 ? (
              <section aria-labelledby="health-old">
                <h3 id="health-old">{t("io.health.old", { count: old.length })}</h3>
                <p className="field-hint">{t("io.health.oldHint")}</p>
                <ul className="health-list">{old.map((i) => row(i, i.setAt ? t("io.health.setAt", { date: formatDateTime(new Date(i.setAt), { year: "numeric", month: "numeric", day: "numeric" }) }) : null))}</ul>
              </section>
            ) : null}
            {leaked.length > 0 || weak.length > 0 || reused.length > 0 || old.length > 0 ? <p className="field-hint">{t("io.health.changeAdvice")}</p> : null}
            {duplicates.length > 0 ? (
              <section aria-labelledby="health-duplicates">
                <h3 id="health-duplicates" ref={duplicatesHeading} tabIndex={-1}>
                  {t("io.health.duplicates", { count: duplicates.length })}
                </h3>
                <p className="field-hint">
                  {t("io.health.duplicatesHint")}
                </p>
                {duplicates.map((group) => (
                  <div key={group.entries[0]!.id} className="health-group">
                    <p className="health-group-note">{group.samePassword ? t("io.health.samePassword") : t("io.health.differentPasswords")}</p>
                    <ul className="health-list" aria-label={t("io.health.duplicatesLabel", { title: group.entries[0]!.title })}>
                      {group.entries.map(duplicateRow)}
                    </ul>
                  </div>
                ))}
              </section>
            ) : null}
            {health.skipped.length > 0 ? <p className="field-hint">{t("io.health.skipped", { names: health.skipped.join(", ") })}</p> : null}
            <form className="health-breach" onSubmit={checkFile}>
              <label htmlFor="health-breach-file">{t("io.health.breachFile")}</label>
              <p className="field-hint" id="health-breach-hint">
                {t("io.health.breachHint")}
              </p>
              <div className="health-breach-row">
                <input
                  id="health-breach-file"
                  ref={fileInput}
                  className="input"
                  value={breachFile}
                  onChange={(e) => setBreachFile(e.target.value)}
                  placeholder="/path/to/pwnedpasswords.txt"
                  spellCheck={false}
                  autoComplete="off"
                  aria-describedby={fileError ? "health-breach-hint health-breach-error" : "health-breach-hint"}
                  aria-invalid={fileError ? true : undefined}
                />
                <button type="submit" className="button button-sm" disabled={breachFile.trim() === "" || checkingFile}>
                  {checkingFile ? t("io.health.checkingFile") : t("io.health.checkFile")}
                </button>
              </div>
              {remembered !== "" ? (
                <p className="field-hint">
                  {t("io.health.fileRemembered", { file: remembered })}{" "}
                  <button type="button" className="button button-ghost button-sm" onClick={() => void forgetFile()} aria-disabled={checkingFile}>
                    {t("io.health.forgetFile")}
                  </button>
                </p>
              ) : null}
              {/* always there, so that its text is announced (as above) */}
              <p className="field-hint" role="status">
                {health.breachFileRemembered === "untilStop"
                  ? t("io.health.fileUntilStop")
                  : health.breachFileRemembered === "no"
                    ? t("io.health.fileNotRemembered")
                    : null}
              </p>
              {fileError ? (
                <p className="form-error" id="health-breach-error" role="alert">
                  {fileError}
                </p>
              ) : null}
            </form>
          </div>
        )}
        <div className="dialog-actions">
          <button type="button" className="button" onClick={onClose} data-autofocus>
            {t("common.close")}
          </button>
        </div>
      </Dialog>
      {confirmTrash !== null ? (
        <ConfirmDialog
          title={t("io.health.confirmTitle", { title: confirmTrash.title })}
          confirmLabel={t("io.health.moveToTrash")}
          onClose={() => setConfirmTrash(null)}
          onConfirm={() => moveToTrash(confirmTrash)}
        >
          <p>
            {t("io.health.confirmBody", {
              title: confirmTrash.title,
              username: confirmTrash.username,
              url: confirmTrash.url ? `, ${confirmTrash.url}` : "",
              date: formatDate(confirmTrash.updated),
              count: PURGE_DAYS,
            })}
          </p>
        </ConfirmDialog>
      ) : null}
    </>
  );
}
