import { useEffect, useRef, useState } from "react";
import { api, isReadOnlyRefusal } from "../api/client";
import type { Entry } from "../api/types";
import { useApp } from "../context";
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
  const ro = useReadOnlyControl();
  const readOnly = info.readOnly !== null;
  const [entries, setEntries] = useState<Entry[] | null>(null);
  const [confirm, setConfirm] = useState<Entry | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const headingRef = useRef<HTMLHeadingElement>(null);

  useEffect(() => {
    headingRef.current?.focus();
    let cancelled = false;
    api.listTrash().then(
      (list) => {
        if (!cancelled) setEntries(list);
      },
      (err: unknown) => {
        if (!cancelled) handleError(err);
      },
    );
    return () => {
      cancelled = true;
    };
  }, [handleError]);

  const failed = (err: unknown) => {
    handleError(err);
    if (isReadOnlyRefusal(err)) void refreshInfo();
  };

  const removeFromList = (id: string) => {
    setEntries((list) => (list ?? []).filter((e) => e.id !== id));
    headingRef.current?.focus();
  };

  const restore = async (entry: Entry) => {
    setBusyId(entry.id);
    try {
      const restored = await api.restoreEntry(entry.id);
      removeFromList(entry.id);
      onRestored(restored);
      notify(`${entry.site} restored.`, "success");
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
      notify(`${entry.site} deleted for good.`, "success");
    } catch (err) {
      setConfirm(null);
      failed(err);
    }
  };

  return (
    <section className="trash" aria-labelledby="trash-title" aria-busy={entries === null}>
      <div className="vault-head">
        <h1 id="trash-title" ref={headingRef} tabIndex={-1}>
          Trash {entries !== null ? <span className="count">{entries.length}</span> : null}
        </h1>
        <div className="vault-head-actions">
          <button type="button" className="button" onClick={onBack}>
            Back to entries
          </button>
        </div>
      </div>
      <p className="muted trash-note">
        Deleted entries stay here for {PURGE_DAYS} days with their passwords, fields and attachments. After that, the next
        unlock deletes them for good.
      </p>
      {entries === null ? (
        <ul className="entries" aria-label="Loading the trash">
          <li className="entry skeleton" aria-hidden="true" />
        </ul>
      ) : entries.length === 0 ? (
        <p className="no-results" role="status">
          The trash is empty.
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
                      {d.trashed !== null ? <span className="entry-date">Deleted {formatDate(d.trashed)}</span> : null}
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
                      aria-label={`Restore ${entry.site}`}
                      {...ro.a11y}
                    >
                      <RestoreIcon /> Restore
                    </button>
                    <button
                      type="button"
                      className="button button-sm button-danger-ghost"
                      onClick={() => setConfirm(entry)}
                      disabled={readOnly || busyId === entry.id}
                      title={writeTitle(info)}
                      aria-label={`Delete ${entry.site} for good`}
                      {...ro.a11y}
                    >
                      <TrashIcon /> Delete for good
                    </button>
                  </div>
                </div>
              </li>
            );
          })}
        </ul>
      )}
      {confirm !== null ? (
        <ConfirmDialog title={`Delete ${confirm.site} for good?`} confirmLabel="Delete for good" tone="danger" onClose={() => setConfirm(null)} onConfirm={() => deleteForGood(confirm)}>
          <p>
            The entry is removed from the vault with its passwords, hidden values and attachments. This cannot be undone.
            {confirm.token !== null ? " Without its token the generated password cannot be created again." : ""}
          </p>
        </ConfirmDialog>
      ) : null}
    </section>
  );
}
