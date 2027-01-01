import { useEffect, useRef, useState } from "react";
import { api, ApiError, isReadOnlyRefusal } from "../api/client";
import type { Entry } from "../api/types";
import { useApp } from "../context";
import { useI18n } from "../i18n";
import { detailsOf, kindLabel } from "../lib/entryModel";
import { formatDate } from "../lib/format";
import { ConfirmDialog } from "./Dialog";
import { RestoreIcon, TrashIcon } from "./Icons";
import { KindIcon } from "./KindIcon";
import { useReadOnlyControl, writeTitle } from "./ReadOnly";

/** Days an entry stays in the trash before an unlock deletes it for good (concept 5). */
export const PURGE_DAYS = 30;

/**
 * The entries in the trash (GET /api/trash): restore, or delete for good after a confirmation. An
 * unlock deletes entries 30 days after they were moved here.
 */
export function TrashView({ onBack, onRestored }: { onBack: () => void; onRestored: (entry: Entry) => void }) {
  const { info, notify, handleError, refreshInfo } = useApp();
  const { t } = useI18n();
  const ro = useReadOnlyControl();
  const readOnly = info.readOnly !== null;
  const [entries, setEntries] = useState<Entry[] | null>(null);
  const [confirm, setConfirm] = useState<Entry | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const headingRef = useRef<HTMLHeadingElement>(null);

  useEffect(() => headingRef.current?.focus(), []);

  const [loadCount, setLoadCount] = useState(0);
  const loading = useRef(false);

  // info.merges: the folder sync merged another computer's change in the background
  useEffect(() => {
    let cancelled = false;
    loading.current = true;
    api.listTrash().then(
      (list) => {
        if (cancelled) return;
        loading.current = false;
        setEntries(list);
      },
      (err: unknown) => {
        if (cancelled) return;
        loading.current = false;
        if (err instanceof ApiError && err.superseded) setLoadCount((n) => n + 1); // the app that runs now was not asked yet
        else handleError(err);
      },
    );
    return () => {
      cancelled = true;
    };
  }, [handleError, loadCount, info.merges]);

  const failed = (err: unknown) => {
    handleError(err);
    if (isReadOnlyRefusal(err)) void refreshInfo();
  };

  const removeFromList = (id: string) => {
    setEntries((list) => (list ?? []).filter((e) => e.id !== id));
    if (loading.current) setLoadCount((n) => n + 1); // that list may be from before
    headingRef.current?.focus();
  };

  const restore = async (entry: Entry) => {
    setBusyId(entry.id);
    try {
      const restored = await api.restoreEntry(entry.id);
      removeFromList(entry.id);
      onRestored(restored);
      notify(t("vault.toast.restored", { site: entry.site }), "success");
    } catch (err) {
      failed(err);
    } finally {
      setBusyId(null);
    }
  };

  const deleteForGood = async (entry: Entry) => {
    try {
      await api.deleteEntry(entry.id);
      setConfirm(null);
      removeFromList(entry.id);
      notify(t("vault.trash.deletedForGood", { site: entry.site }), "success");
    } catch (err) {
      setConfirm(null);
      failed(err);
    }
  };

  return (
    <section className="trash" aria-labelledby="trash-title" aria-busy={entries === null}>
      <div className="vault-head">
        <h1 id="trash-title" ref={headingRef} tabIndex={-1}>
          {t("vault.trash.title")} {entries !== null ? <span className="count">{entries.length}</span> : null}
        </h1>
        <div className="vault-head-actions">
          <button type="button" className="button" onClick={onBack}>
            {t("vault.trash.back")}
          </button>
        </div>
      </div>
      <p className="muted trash-note">
        {t("vault.trash.note", { days: PURGE_DAYS })}
      </p>
      {entries === null ? (
        <ul className="entries" aria-label={t("vault.trash.loading")}>
          <li className="entry skeleton" aria-hidden="true" />
        </ul>
      ) : entries.length === 0 ? (
        <p className="no-results" role="status">
          {t("vault.trash.empty")}
        </p>
      ) : (
        <ul className="entries">
          {entries.map((entry) => {
            const d = detailsOf(entry);
            return (
              <li key={entry.id} className="entry">
                <div className="entry-row">
                  <div className={`entry-avatar entry-avatar-kind kind-${d.kind}`} aria-hidden="true">
                    <KindIcon kind={d.kind} />
                  </div>
                  <div className="entry-main trash-main">
                    <span className="entry-site">{entry.site}</span>
                    <span className="entry-meta">
                      <span className="kind-label">{kindLabel(d.kind)}</span>
                      {entry.username ? <span className="entry-user">{entry.username}</span> : null}
                      {d.trashed !== null ? <span className="entry-date">{t("vault.trash.deletedOn", { date: formatDate(d.trashed) })}</span> : null}
                    </span>
                  </div>
                  <div className="entry-footer-actions">
                    {ro.reason}
                    <button
                      type="button"
                      className="button button-sm"
                      onClick={() => void restore(entry)}
                      disabled={readOnly || busyId === entry.id}
                      title={writeTitle(info)}
                      aria-label={t("vault.trash.restoreSite", { site: entry.site })}
                      {...ro.a11y}
                    >
                      <RestoreIcon /> {t("vault.trash.restore")}
                    </button>
                    <button
                      type="button"
                      className="button button-sm button-danger-ghost"
                      onClick={() => setConfirm(entry)}
                      disabled={readOnly || busyId === entry.id}
                      title={writeTitle(info)}
                      aria-label={t("vault.trash.deleteSite", { site: entry.site })}
                      {...ro.a11y}
                    >
                      <TrashIcon /> {t("vault.trash.deleteForGood")}
                    </button>
                  </div>
                </div>
              </li>
            );
          })}
        </ul>
      )}
      {confirm !== null ? (
        <ConfirmDialog title={t("vault.trash.confirmTitle", { site: confirm.site })} confirmLabel={t("vault.trash.deleteForGood")} tone="danger" onClose={() => setConfirm(null)} onConfirm={() => deleteForGood(confirm)}>
          <p>{confirm.token !== null ? t("vault.trash.confirmTextToken") : t("vault.trash.confirmText")}</p>
        </ConfirmDialog>
      ) : null}
    </section>
  );
}
