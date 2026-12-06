import { useCallback, useEffect, useId, useRef, useState } from "react";
import { api, ApiError } from "../api/client";
import { useApp } from "../context";
import { AlertIcon, TrashIcon } from "./Icons";

export const OLD_COPIES_TEXT =
  "Each copy opens with the master passphrase (and key file) the vault had when it was made, and gives everything in the vault.";

export const LEAKED_MASTER_TEXT =
  "If you changed it because it may have leaked, moving the copies away is not enough: other copies (sync history, other backups) may exist; only a new vault with new passwords closes that.";

/**
 * The copies of the open vault that still open with an earlier master passphrase and key file
 * (GET /api/vault/backups), each with a checkbox (all ticked at first), and "Move to trash"
 * (POST /api/vault/backups/trash). Shows nothing while there are none. Moving copies does not
 * write the vault, so it stays available on a read-only vault. `afterChange`: shown right after
 * a change of the master passphrase or key file, with the warning about a leaked master.
 */
export function OldCopies({ initial, afterChange = false }: { initial?: readonly string[]; afterChange?: boolean }) {
  const { notify, handleError } = useApp();
  const [files, setFiles] = useState<readonly string[] | null>(initial ?? null);
  const [selected, setSelected] = useState<ReadonlySet<string>>(() => new Set(initial ?? []));
  const [busy, setBusy] = useState(false);
  const titleId = useId();

  const show = (list: readonly string[]) => {
    setFiles(list);
    setSelected(new Set(list));
  };

  const load = useCallback(async () => {
    try {
      const list = await api.oldCopies();
      setFiles(list);
      setSelected(new Set(list)); // all ticked
    } catch (err) {
      handleError(err);
    }
  }, [handleError]);

  // `initial` is only the first list (already read by the caller); later lists come from load().
  const loadFirst = useRef(initial === undefined);
  useEffect(() => {
    if (loadFirst.current) void load();
  }, [load]);

  if (files === null || files.length === 0) return null;

  const toggle = (file: string, on: boolean) => {
    const next = new Set(selected);
    if (on) next.add(file);
    else next.delete(file);
    setSelected(next);
  };

  const trash = async () => {
    const chosen = files.filter((f) => selected.has(f));
    if (chosen.length === 0) return;
    setBusy(true);
    try {
      const moved = await api.trashOldCopies(chosen);
      notify(`Moved ${moved.length} ${moved.length === 1 ? "copy" : "copies"} to the trash folder.`, "success");
      show(await api.oldCopies());
    } catch (err) {
      if (err instanceof ApiError && err.kind === "invalid") {
        notify(err.message, "error");
        await load();
      } else handleError(err);
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="security-section old-copies" aria-labelledby={titleId}>
      <h3 id={titleId}>Copies that open with an earlier master passphrase</h3>
      <p className="small muted">{OLD_COPIES_TEXT}</p>
      {afterChange ? (
        <p className="warning small">
          <AlertIcon /> {LEAKED_MASTER_TEXT}
        </p>
      ) : null}
      <ul className="old-copies-list" aria-label="Copies">
        {files.map((file) => (
          <li key={file}>
            <label className="check">
              <input type="checkbox" checked={selected.has(file)} disabled={busy} onChange={(e) => toggle(file, e.target.checked)} />
              <span className="mono small">{file}</span>
            </label>
          </li>
        ))}
      </ul>
      <div className="dialog-actions">
        <button type="button" className="button button-danger-ghost" onClick={() => void trash()} disabled={busy || selected.size === 0}>
          {busy ? <span className="spinner" aria-hidden="true" /> : <TrashIcon />} Move to trash
        </button>
      </div>
    </section>
  );
}
