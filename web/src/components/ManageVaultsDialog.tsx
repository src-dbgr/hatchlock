import { useCallback, useEffect, useId, useRef, useState, type FormEvent } from "react";
import { api, ApiError, isFatal, vaultFailure, vaultFailureMessage } from "../api/client";
import type { MergeResult, VaultList } from "../api/types";
import { useApp } from "../context";
import { useI18n } from "../i18n";
import { vaultNameProblem, vaultNameRule } from "../lib/vaultName";
import { Dialog } from "./Dialog";
import { AlertIcon, CopyIcon, EditIcon, ImportIcon, TrashIcon, VaultIcon } from "./Icons";
import { useReadOnlyControl, writeTitle } from "./ReadOnly";

type View =
  | { kind: "list" }
  | { kind: "rename"; name: string }
  | { kind: "delete"; name: string }
  | { kind: "backedUp"; name: string; file: string }
  | { kind: "deleted"; name: string; trashedTo: string }
  | { kind: "merged"; file: string; result: MergeResult; trashedTo?: string };

/**
 * Rename, back up and delete vaults. The current vault cannot be deleted. A possible sync conflict copy of the
 * folder can be merged into the open vault when it is unlocked (concept folder-sync 8.4).
 */
export function ManageVaultsDialog({ unlocked, onClose, onMerged }: { unlocked: boolean; onClose: () => void; onMerged?: () => void }) {
  const { info, clipboard, notify, handleError, reload } = useApp();
  const { t, rich } = useI18n();
  const current = info.vault.name;
  const ro = useReadOnlyControl();
  const [list, setList] = useState<VaultList | null>(null);
  const [view, setView] = useState<View>({ kind: "list" });
  const [busy, setBusy] = useState<string | null>(null);
  const [loadCount, setLoadCount] = useState(0);
  const load = useCallback(async () => {
    try {
      setList(await api.listVaults());
    } catch (err) {
      if (err instanceof ApiError && err.superseded) setLoadCount((n) => n + 1); // the app that runs now was not asked yet
      else handleError(err);
    }
  }, [handleError]);

  useEffect(() => {
    void load();
  }, [load, loadCount]);

  /**
   * Vault errors as a toast. The server may have changed something before it failed
   * (e.g. locked the current vault for a rename), so the state and the list are
   * re-read after every failure.
   */
  const failed = async (err: unknown, name: string) => {
    const failure = vaultFailure(err);
    if (failure === null) handleError(err);
    // UNFINISHED_TRANSACTION: the server's message says what to do ("open it once first").
    else if (failure === "unfinished" && err instanceof ApiError) notify(err.message, "error");
    else notify(vaultFailureMessage(failure, name), "error");
    if (isFatal(err)) return;
    await Promise.all([load(), reload()]);
  };

  const backup = async (name: string) => {
    setBusy(`backup:${name}`);
    try {
      const file = await api.backupVault(name);
      setView({ kind: "backedUp", name, file });
    } catch (err) {
      void failed(err, name);
    } finally {
      setBusy(null);
    }
  };

  const merge = async (file: string) => {
    setBusy(`merge:${file}`);
    try {
      const result = await api.mergeCopy(file);
      setView({ kind: "merged", file, result });
      if (result.changed) onMerged?.();
    } catch (err) {
      handleError(err); // the server's message, or the lock screen if it locked meanwhile
    } finally {
      setBusy(null);
    }
  };

  const copyPath = async (path: string) => {
    try {
      await clipboard.copyText(path);
      notify(t("vault.manage.pathCopied"), "success");
    } catch {
      notify(t("vault.entry.copyFailed"), "error");
    }
  };

  const names = list?.vaults.map((v) => v.name) ?? [current];
  const anyBusy = busy !== null;
  const [formDirty, setFormDirty] = useState(false);
  // The merged file is of no use any more: it can go to the trash folder, never by itself.
  const doneRef = useRef<HTMLButtonElement>(null);
  const trashCopy = async (file: string, sha256: string) => {
    setBusy(`trash:${file}`);
    try {
      const trashedTo = await api.trashConflictCopy(file, sha256);
      setView((v) => (v.kind === "merged" ? { ...v, trashedTo } : v));
      doneRef.current?.focus(); // the button pressed is gone
      await load();
    } catch (err) {
      handleError(err);
    } finally {
      setBusy(null);
    }
  };

  const back = () => {
    setFormDirty(false);
    setView({ kind: "list" });
  };

  const title =
    view.kind === "rename"
      ? t("vault.manage.renameTitle", { name: view.name })
      : view.kind === "delete"
        ? t("vault.manage.deleteTitle", { name: view.name })
        : view.kind === "backedUp"
          ? t("vault.manage.backedUpTitle")
          : view.kind === "deleted"
            ? t("vault.manage.deletedTitle", { name: view.name })
            : view.kind === "merged"
              ? t("vault.manage.mergedTitle")
              : t("vault.manage.title");

  return (
    <Dialog
      title={title}
      onClose={onClose}
      busy={anyBusy}
      dirty={(view.kind === "rename" || view.kind === "delete") && formDirty}
      tone={view.kind === "delete" ? "danger" : "default"}
      // Each view marks its first control with data-autofocus; Dialog focuses it when the view changes.
      viewKey={view.kind}
    >
      <>
      {view.kind === "list" ? (
        <>
          {list === null ? (
            <p className="loading-line small">
              <span className="spinner" aria-hidden="true" /> {t("vault.switcher.loading")}
            </p>
          ) : (
            <ul className="vault-list" aria-label={t("vault.switcher.menu")}>
              {names.map((name) => {
                const isCurrent = name === current;
                return (
                  <li key={name} className="vault-row">
                    <span className="vault-row-name">
                      <VaultIcon className="icon-inline" /> <span className="mono">{name}</span>
                      {isCurrent ? <span className="badge">{t("vault.manage.open")}</span> : null}
                    </span>
                    <span className="vault-row-actions">
                      <button
                        type="button"
                        className="button button-sm"
                        onClick={() => {
                          setFormDirty(false);
                          setView({ kind: "rename", name });
                        }}
                        // a read-only vault cannot be renamed while it is open
                        disabled={anyBusy || (isCurrent && info.readOnly !== null)}
                        title={isCurrent ? writeTitle(info) : undefined}
                        {...(isCurrent ? ro.a11y : {})}
                        aria-label={t("vault.manage.renameTitle", { name })}
                      >
                        <EditIcon /> {t("common.rename")}
                      </button>
                      <button
                        type="button"
                        className="button button-sm"
                        onClick={() => void backup(name)}
                        disabled={anyBusy}
                        aria-label={t("vault.manage.backUpName", { name })}
                      >
                        {busy === `backup:${name}` ? <span className="spinner" aria-hidden="true" /> : <ImportIcon />} {t("vault.manage.backUp")}
                      </button>
                      {isCurrent ? null : (
                        <button
                          type="button"
                          className="button button-sm button-danger-ghost"
                          onClick={() => {
                            setFormDirty(false);
                            setView({ kind: "delete", name });
                          }}
                          disabled={anyBusy}
                          aria-label={t("vault.manage.deleteName", { name })}
                        >
                          <TrashIcon /> {t("common.delete")}
                        </button>
                      )}
                    </span>
                  </li>
                );
              })}
            </ul>
          )}
          {ro.reason}
          {list ? (
            <p className="small muted vault-dir">
              {rich("vault.manage.folder", { folder: <span className="mono">{list.directory}</span> })}
            </p>
          ) : null}
          {list && list.conflictCopies.length > 0 ? (
            <section className="conflict-copies" aria-labelledby="conflict-copies-title">
              <h3 id="conflict-copies-title" className="small">
                {t("vault.manage.conflictTitle")}
              </h3>
              <ul className="small" aria-label={t("vault.manage.conflictTitle")}>
                {list.conflictCopies.map((copy) => (
                  <li key={copy.file} className="conflict-copy">
                    <span>
                      <span className="mono">{copy.file}</span>
                      {copy.vault ? <span className="muted">{t("vault.manage.copyOf", { vault: copy.vault })}</span> : null}
                    </span>
                    {unlocked ? (
                      <button
                        type="button"
                        className="button button-sm"
                        onClick={() => void merge(copy.file)}
                        disabled={anyBusy || info.readOnly !== null}
                        title={writeTitle(info)}
                        {...ro.a11y}
                        aria-label={t("vault.manage.mergeName", { file: copy.file, vault: current })}
                      >
                        {busy === `merge:${copy.file}` ? <span className="spinner" aria-hidden="true" /> : <ImportIcon />} {t("vault.manage.merge", { vault: current })}
                      </button>
                    ) : null}
                  </li>
                ))}
              </ul>
              {unlocked ? null : <p className="small muted">{t("vault.manage.mergeUnlock", { vault: current })}</p>}
              <p className="small muted">
                {rich("vault.manage.conflictText", { command: <span className="mono">hatch vaults merge &lt;file&gt; &lt;vault&gt;</span> })}
              </p>
            </section>
          ) : null}
          <p className="small muted">{t("vault.manage.openCannotDelete")}</p>
          <div className="dialog-actions">
            <button type="button" className="button" onClick={onClose} disabled={anyBusy} data-autofocus>
              {t("common.close")}
            </button>
          </div>
        </>
      ) : null}

      {view.kind === "rename" ? (
        <RenameForm
          name={view.name}
          existing={names}
          locksCurrent={view.name === current}
          unlocked={unlocked}
          onCancel={back}
          onBusy={(b) => setBusy(b ? "rename" : null)}
          onRenamed={async (to) => {
            if (view.name === current) {
              // Renaming the current vault locks it; show the unlock screen under the new name.
              onClose();
              notify(t("vault.manage.renamedCurrent", { to }), "success");
              await reload();
              return;
            }
            notify(t("vault.manage.renamed", { from: view.name, to }), "success");
            await load();
            back();
          }}
          onFailed={failed}
          onDirtyChange={setFormDirty}
        />
      ) : null}

      {view.kind === "delete" ? (
        <DeleteForm
          name={view.name}
          directory={list?.directory ?? ""}
          onCancel={back}
          onBusy={(b) => setBusy(b ? "delete" : null)}
          onDeleted={async (trashedTo) => {
            setView({ kind: "deleted", name: view.name, trashedTo });
            await load();
          }}
          onFailed={failed}
          onDirtyChange={setFormDirty}
        />
      ) : null}

      {view.kind === "backedUp" ? (
        <>
          <p className="small dialog-lead">
            {rich("vault.manage.backupWritten", { name: <span className="mono">{view.name}</span> })}
          </p>
          <PathBox path={view.file} onCopy={() => void copyPath(view.file)} />
          <p className="small muted">
            {rich("vault.manage.backupHelp", {
              command: <span className="mono">hatch vaults restore &lt;file&gt; &lt;new name&gt;</span>,
              file: <span className="mono">{view.name}.db</span>,
            })}
          </p>
          <div className="dialog-actions">
            <button type="button" className="button button-primary" onClick={back} data-autofocus>
              {t("common.done")}
            </button>
          </div>
        </>
      ) : null}

      {view.kind === "merged" ? (
        <>
          {view.result.changed ? (
            <>
              <p className="small dialog-lead" role="status">
                {rich("vault.manage.mergedSummary", {
                  file: <span className="mono">{view.file}</span>,
                  vault: <span className="mono">{current}</span>,
                  added: view.result.added,
                  updated: view.result.updated,
                  removed: view.result.removed,
                })}
              </p>
              {view.result.copies.length > 0 ? (
                <p className="warning small">
                  <AlertIcon />
                  <span>{t("vault.manage.mergedConflicts", { count: view.result.copies.length })}</span>
                </p>
              ) : null}
            </>
          ) : (
            <p className="small dialog-lead" role="status">
              {rich("vault.manage.mergedNothing", { file: <span className="mono">{view.file}</span>, vault: <span className="mono">{current}</span> })}
            </p>
          )}
          {view.result.settings.length > 0 ? (
            <p className="small">
              {t("vault.manage.mergedSettings", {
                settings: view.result.settings
                  .map((s) => (s === "browserAccess" ? t("vault.manage.settingBrowserAccess") : t("vault.manage.settingCardNumberHint")))
                  .join(", "),
              })}
            </p>
          ) : null}
          {view.result.heldSlots > 0 ? <p className="small muted">{t("vault.manage.mergedSlots")}</p> : null}
          {view.trashedTo === undefined ? (
            <p className="small muted">{t("vault.manage.mergedFile")}</p>
          ) : (
            <>
              <p className="small" role="status">
                {t("vault.manage.mergedMoved")}
              </p>
              <PathBox path={view.trashedTo} onCopy={() => void copyPath(view.trashedTo!)} />
            </>
          )}
          <div className="dialog-actions">
            {view.trashedTo === undefined ? (
              <button type="button" className="button" onClick={() => void trashCopy(view.file, view.result.sha256)} disabled={anyBusy}>
                <TrashIcon /> {t("vault.manage.mergedTrash")}
              </button>
            ) : null}
            <button ref={doneRef} type="button" className="button button-primary" onClick={back} data-autofocus>
              {t("common.done")}
            </button>
          </div>
        </>
      ) : null}

      {view.kind === "deleted" ? (
        <>
          <p className="small dialog-lead">{t("vault.manage.movedTo")}</p>
          <PathBox path={view.trashedTo} onCopy={() => void copyPath(view.trashedTo)} />
          <p className="small muted">
            {rich("vault.manage.restoreHelp", {
              folder: list ? <span className="mono">{list.directory}</span> : t("vault.manage.theVaultFolder"),
              file: <span className="mono">{view.name}.db</span>,
            })}
          </p>
          <div className="dialog-actions">
            <button type="button" className="button button-primary" onClick={back} data-autofocus>
              {t("common.done")}
            </button>
          </div>
        </>
      ) : null}
      </>
    </Dialog>
  );
}

function PathBox({ path, onCopy }: { path: string; onCopy: () => void }) {
  const { t } = useI18n();
  return (
    <div className="path-box">
      <code>{path}</code>
      <button type="button" className="button button-sm" onClick={onCopy} aria-label={t("vault.manage.copyPath")}>
        <CopyIcon /> {t("common.copy")}
      </button>
    </div>
  );
}

interface RenameFormProps {
  name: string;
  existing: readonly string[];
  locksCurrent: boolean;
  unlocked: boolean;
  onCancel: () => void;
  onBusy: (busy: boolean) => void;
  onRenamed: (to: string) => Promise<void>;
  onFailed: (err: unknown, name: string) => void;
  onDirtyChange: (dirty: boolean) => void;
}

function RenameForm({ name, existing, locksCurrent, unlocked, onCancel, onBusy, onRenamed, onFailed, onDirtyChange }: RenameFormProps) {
  const { clipboard, vaultRenamed } = useApp();
  const { t } = useI18n();
  const [to, setTo] = useState(name);
  const [busy, setBusy] = useState(false);
  const id = useId();
  const hintId = useId();
  const problem =
    to === name ? t("vault.manage.enterNewName") : (vaultNameProblem(to) ?? (existing.includes(to) ? t("vault.nameExists", { name: to }) : null));
  const showProblem = to !== name && problem !== null;

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (problem !== null) return;
    setBusy(true);
    onBusy(true);
    try {
      if (locksCurrent && unlocked) await clipboard.flush();
      await api.renameVault(name, to);
      vaultRenamed(name, to);
      setBusy(false);
      onBusy(false);
      await onRenamed(to);
    } catch (err) {
      setBusy(false);
      onBusy(false);
      onFailed(err, name);
    }
  };

  return (
    <form onSubmit={(e) => void submit(e)} noValidate className="form">
      <div className="field">
        <label htmlFor={id}>{t("vault.manage.newName")}</label>
        <input
          id={id}
          className="input input-mono"
          value={to}
          maxLength={40}
          autoComplete="off"
          autoCapitalize="off"
          spellCheck={false}
          data-autofocus
          disabled={busy}
          aria-invalid={showProblem || undefined}
          aria-describedby={hintId}
          onFocus={(e) => e.target.select()}
          onChange={(e) => {
            setTo(e.target.value);
            onDirtyChange(e.target.value !== name);
          }}
        />
        <p id={hintId} className={`field-hint${showProblem ? " field-hint-error" : ""}`} aria-live="polite">
          {showProblem ? problem : vaultNameRule()}
        </p>
      </div>
      {locksCurrent ? (
        <p className="small muted dialog-lead">
          {unlocked ? t("vault.manage.renameLocks", { name }) : t("vault.manage.renameStaysOpen")}
        </p>
      ) : null}
      <div className="dialog-actions">
        <button type="button" className="button" onClick={onCancel} disabled={busy}>
          {t("common.back")}
        </button>
        <button type="submit" className="button button-primary" disabled={busy || problem !== null}>
          {busy ? <span className="spinner" aria-hidden="true" /> : null}
          {t("common.rename")}
        </button>
      </div>
    </form>
  );
}

interface DeleteFormProps {
  name: string;
  directory: string;
  onCancel: () => void;
  onBusy: (busy: boolean) => void;
  onDeleted: (trashedTo: string) => Promise<void>;
  onFailed: (err: unknown, name: string) => void;
  onDirtyChange: (dirty: boolean) => void;
}

function DeleteForm({ name, directory, onCancel, onBusy, onDeleted, onFailed, onDirtyChange }: DeleteFormProps) {
  const { vaultRenamed } = useApp();
  const { t, rich } = useI18n();
  const [typed, setTyped] = useState("");
  const [busy, setBusy] = useState(false);
  const id = useId();
  const confirmed = typed === name;

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!confirmed) return;
    setBusy(true);
    onBusy(true);
    try {
      const trashedTo = await api.deleteVault(name);
      vaultRenamed(name, null);
      setBusy(false);
      onBusy(false);
      await onDeleted(trashedTo);
    } catch (err) {
      setBusy(false);
      onBusy(false);
      onFailed(err, name);
    }
  };

  return (
    <form onSubmit={(e) => void submit(e)} noValidate className="form">
      <p className="warning small">
        <AlertIcon />
        <span>
          {rich("vault.manage.deleteWarning", {
            name,
            folder: directory ? <span className="mono">{directory}/.trash</span> : null,
            file: <span className="mono">{name}.db</span>,
          })}
        </span>
      </p>
      <div className="field">
        <label htmlFor={id}>
          {rich("vault.manage.typeToConfirm", { name: <span className="mono">{name}</span> })}
        </label>
        <input
          id={id}
          className="input input-mono"
          value={typed}
          autoComplete="off"
          autoCapitalize="off"
          spellCheck={false}
          data-autofocus
          disabled={busy}
          onChange={(e) => {
            setTyped(e.target.value);
            onDirtyChange(e.target.value !== "");
          }}
        />
      </div>
      <div className="dialog-actions">
        <button type="button" className="button" onClick={onCancel} disabled={busy}>
          {t("common.cancel")}
        </button>
        <button type="submit" className="button button-danger" disabled={busy || !confirmed}>
          {busy ? <span className="spinner" aria-hidden="true" /> : <TrashIcon />}
          {t("vault.manage.deleteVault")}
        </button>
      </div>
    </form>
  );
}
