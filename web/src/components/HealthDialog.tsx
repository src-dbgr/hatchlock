import { useEffect, useRef, useState } from "react";
import { ApiError, api, isReadOnlyRefusal } from "../api/client";
import type { DuplicateEntry, HealthIssue, PasswordHealth } from "../api/types";
import { useApp } from "../context";
import { formatDate } from "../lib/format";
import { ConfirmDialog, Dialog } from "./Dialog";
import { TrashIcon } from "./Icons";
import { useReadOnlyControl } from "./ReadOnly";
import { PURGE_DAYS } from "./TrashView";

/** Where the path of the Pwned Passwords file is remembered: only the path, on this computer. */
const BREACH_FILE_KEY = "hatchlock.breachFile";

function rememberedBreachFile(): string {
  try {
    return localStorage.getItem(BREACH_FILE_KEY) ?? "";
  } catch {
    return "";
  }
}

/**
 * The password report: weak passwords, passwords several entries share and, with a downloaded Pwned Passwords
 * file, leaked ones; and logins that are possibly duplicates, of which one can be moved to the trash here. The
 * server opens each password once in memory and answers only with titles, strengths, groups and counts; nothing
 * is stored or sent elsewhere.
 */
export function HealthDialog({
  onClose,
  onShow,
  onTrashed,
}: {
  onClose: () => void;
  onShow: (id: string) => void;
  /** An entry of the report was moved to the trash. */
  onTrashed?: (entry: DuplicateEntry) => void;
}) {
  const { handleError, notify, refreshInfo } = useApp();
  // A read-only vault (a backup copy, a read-only folder) lists duplicates but cannot move one to the trash.
  const ro = useReadOnlyControl();
  const [confirmTrash, setConfirmTrash] = useState<DuplicateEntry | null>(null);
  const duplicatesHeading = useRef<HTMLHeadingElement>(null);
  const [health, setHealth] = useState<PasswordHealth | null>(null);
  const [breachFile, setBreachFile] = useState(rememberedBreachFile);
  const [checkingFile, setCheckingFile] = useState(false);
  const [fileError, setFileError] = useState<string | null>(null);
  const closeRef = useRef(onClose);
  closeRef.current = onClose;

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

  const checkFile = async (event: React.FormEvent) => {
    event.preventDefault();
    const path = breachFile.trim();
    if (path === "" || checkingFile) return;
    setCheckingFile(true);
    setFileError(null);
    try {
      setHealth(await api.passwordHealth(path));
      try {
        localStorage.setItem(BREACH_FILE_KEY, path);
      } catch {
        // storage refused: the path is typed again next time
      }
    } catch (err) {
      if (err instanceof ApiError && err.status === 400) setFileError(err.message);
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
    notify(`${entry.title} moved to the trash.`, "success");
    window.setTimeout(() => duplicatesHeading.current?.focus(), 0); // its button, which had the focus, is gone
  };

  const leaked = health?.issues.filter((i) => i.breached > 0) ?? [];
  const old = (health?.issues.filter((i) => i.old) ?? []).sort((a, b) => (a.setAt ?? "").localeCompare(b.setAt ?? ""));
  const weak = health?.issues.filter((i) => i.weak) ?? [];
  const groups = new Map<number, HealthIssue[]>();
  for (const issue of health?.issues ?? []) {
    if (issue.reuseGroup > 0) groups.set(issue.reuseGroup, [...(groups.get(issue.reuseGroup) ?? []), issue]);
  }
  const reused = [...groups.values()];
  const duplicates = health?.duplicates ?? [];
  const row = (issue: HealthIssue, detail: string | null) => (
    <li key={issue.id} className="health-item">
      <span className="health-entry">
        <span className="health-title">{issue.title}</span>
        {issue.username ? <span className="muted"> {issue.username}</span> : null}
        {detail ? <span className="health-detail">{detail}</span> : null}
      </span>
      <button type="button" className="button button-ghost button-sm" onClick={() => onShow(issue.id)} aria-label={`Show ${issue.title}`}>
        Show
      </button>
    </li>
  );

  const duplicateRow = (entry: DuplicateEntry) => (
    <li key={entry.id} className="health-item">
      <span className="health-entry">
        <span className="health-title">{entry.title}</span>
        <span className="muted"> {entry.username}</span>
        <span className="health-detail">
          {entry.kind === "GENERATED" ? "generated" : "saved"} · changed {formatDate(entry.updated)}
          {entry.url ? ` · ${entry.url}` : ""}
        </span>
      </span>
      <span className="health-actions">
        <button type="button" className="button button-ghost button-sm" onClick={() => onShow(entry.id)} aria-label={`Show ${entry.title}`}>
          Show
        </button>
        <button
          type="button"
          className="button button-ghost button-sm"
          onClick={() => {
            if (!ro.readOnly) setConfirmTrash(entry);
          }}
          aria-label={`Move ${entry.title} to the trash`}
          {...ro.a11y}
        >
          <TrashIcon /> Move to trash
        </button>
      </span>
    </li>
  );

  return (
    <>
      <Dialog title="Password health" onClose={onClose} description="Checked on this computer only: nothing is sent anywhere or stored.">
        {ro.reason}
        {health === null ? (
          <p className="muted" role="status">
            <span className="spinner" aria-hidden="true" /> Checking passwords…
          </p>
        ) : (
          <div className="health">
            <p role="status">
              Checked {health.checked} {health.checked === 1 ? "password" : "passwords"}
              {health.breachChecked ? ", also against the Pwned Passwords file." : "."}
              {leaked.length === 0 && weak.length === 0 && reused.length === 0
                ? health.breachChecked
                  ? " No leaked, weak or reused password found."
                  : " No weak or reused password found."
                : null}
            </p>
            {leaked.length > 0 ? (
              <section aria-labelledby="health-leaked">
                <h3 id="health-leaked">Leaked ({leaked.length})</h3>
                <p className="field-hint">Found in known data leaks: attackers try these first, however strong they look.</p>
                <ul className="health-list">{leaked.map((i) => row(i, `seen ${i.breached.toLocaleString("en")} ${i.breached === 1 ? "time" : "times"}`))}</ul>
              </section>
            ) : null}
            {weak.length > 0 ? (
              <section aria-labelledby="health-weak">
                <h3 id="health-weak">Weak ({weak.length})</h3>
                <p className="field-hint">Guessable with ordinary hardware: a common password, a pattern, or too few characters.</p>
                <ul className="health-list">{weak.map((i) => row(i, i.generated ? `${i.bits} bits` : `about ${i.bits} bits`))}</ul>
              </section>
            ) : null}
            {reused.length > 0 ? (
              <section aria-labelledby="health-reused">
                <h3 id="health-reused">Reused ({reused.length})</h3>
                <p className="field-hint">If one of these sites leaks the password, the others are open too.</p>
                {reused.map((group) => (
                  <ul key={group[0]!.reuseGroup} className="health-list health-group" aria-label={`Shared by ${group.length} entries`}>
                    {group.map((i) => row(i, null))}
                  </ul>
                ))}
              </section>
            ) : null}
            {old.length > 0 ? (
              <section aria-labelledby="health-old">
                <h3 id="health-old">Not changed for over a year ({old.length})</h3>
                <p className="field-hint">Not a weakness by itself, but older than the leaks of the last year: worth a look on sites that matter.</p>
                <ul className="health-list">{old.map((i) => row(i, i.setAt ? `set ${new Date(i.setAt).toLocaleDateString()}` : null))}</ul>
              </section>
            ) : null}
            {leaked.length > 0 || weak.length > 0 || reused.length > 0 || old.length > 0 ? <p className="field-hint">Change the password on the website first, then in the entry.</p> : null}
            {duplicates.length > 0 ? (
              <section aria-labelledby="health-duplicates">
                <h3 id="health-duplicates" ref={duplicatesHeading} tabIndex={-1}>
                  Possible duplicates ({duplicates.length})
                </h3>
                <p className="field-hint">
                  The same username for the same site, by name or web address: often left by an import from several password managers. Keep the
                  one you use and move the others to the trash.
                </p>
                {duplicates.map((group) => (
                  <div key={group.entries[0]!.id} className="health-group">
                    <p className="health-group-note">{group.samePassword ? "Same password" : "Different passwords"}</p>
                    <ul className="health-list" aria-label={`Possible duplicates: ${group.entries[0]!.title}`}>
                      {group.entries.map(duplicateRow)}
                    </ul>
                  </div>
                ))}
              </section>
            ) : null}
            {health.skipped.length > 0 ? <p className="field-hint">Not checked, the password could not be opened: {health.skipped.join(", ")}.</p> : null}
            <form className="health-breach" onSubmit={checkFile}>
              <label htmlFor="health-breach-file">Pwned Passwords file</label>
              <p className="field-hint" id="health-breach-hint">
                Also look up every password in a copy of Have I Been Pwned&rsquo;s Pwned Passwords (SHA-1, ordered by hash) on this computer. The
                file is searched in place; nothing is sent.
              </p>
              <div className="health-breach-row">
                <input
                  id="health-breach-file"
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
                  {checkingFile ? "Checking…" : "Check against file"}
                </button>
              </div>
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
            Close
          </button>
        </div>
      </Dialog>
      {confirmTrash !== null ? (
        <ConfirmDialog
          title={`Move ${confirmTrash.title} to the trash?`}
          confirmLabel="Move to trash"
          onClose={() => setConfirmTrash(null)}
          onConfirm={() => moveToTrash(confirmTrash)}
        >
          <p>
            {confirmTrash.title} ({confirmTrash.username}
            {confirmTrash.url ? `, ${confirmTrash.url}` : ""}, changed {formatDate(confirmTrash.updated)}) is moved to the trash. You can restore it
            from there for {PURGE_DAYS} days; after that it is deleted for good.
          </p>
        </ConfirmDialog>
      ) : null}
    </>
  );
}
