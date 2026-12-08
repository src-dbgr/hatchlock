import { useEffect, useRef, useState } from "react";
import { api } from "../api/client";
import type { HealthIssue, PasswordHealth } from "../api/types";
import { useApp } from "../context";
import { Dialog } from "./Dialog";

/**
 * The password report: weak passwords and passwords several entries share. The server opens each password once
 * in memory and answers only with titles, strengths and groups; nothing is stored or sent elsewhere.
 */
export function HealthDialog({ onClose, onShow }: { onClose: () => void; onShow: (id: string) => void }) {
  const { handleError } = useApp();
  const [health, setHealth] = useState<PasswordHealth | null>(null);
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
            Checked {health.checked} {health.checked === 1 ? "password" : "passwords"}.
            {weak.length === 0 && reused.length === 0 ? " No weak or reused password found." : null}
          </p>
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
          {weak.length > 0 || reused.length > 0 ? <p className="field-hint">Change the password on the website first, then in the entry.</p> : null}
          {health.skipped.length > 0 ? <p className="field-hint">Not checked, the password could not be opened: {health.skipped.join(", ")}.</p> : null}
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
