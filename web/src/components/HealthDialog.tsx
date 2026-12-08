import { useEffect, useRef, useState } from "react";
import { ApiError, api } from "../api/client";
import type { HealthIssue, PasswordHealth } from "../api/types";
import { useApp } from "../context";
import { Dialog } from "./Dialog";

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
 * file, leaked ones. The server opens each password once in memory and answers only with titles, strengths,
 * groups and counts; nothing is stored or sent elsewhere.
 */
export function HealthDialog({ onClose, onShow }: { onClose: () => void; onShow: (id: string) => void }) {
  const { handleError } = useApp();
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

  const leaked = health?.issues.filter((i) => i.breached > 0) ?? [];
  const old = (health?.issues.filter((i) => i.old) ?? []).sort((a, b) => (a.setAt ?? "").localeCompare(b.setAt ?? ""));
  const weak = health?.issues.filter((i) => i.weak) ?? [];
  const groups = new Map<number, HealthIssue[]>();
  for (const issue of health?.issues ?? []) {
    if (issue.reuseGroup > 0) groups.set(issue.reuseGroup, [...(groups.get(issue.reuseGroup) ?? []), issue]);
  }
  const reused = [...groups.values()];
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

  return (
    <Dialog title="Password health" onClose={onClose} description="Checked on this computer only: nothing is sent anywhere or stored.">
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
  );
}
