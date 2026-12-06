import { useCallback, useEffect, useId, useState, type FormEvent } from "react";
import { api, ApiError, isFatal, vaultFailure, vaultFailureMessage } from "../api/client";
import type { VaultList } from "../api/types";
import { useApp } from "../context";
import { VAULT_NAME_RULE, vaultNameProblem } from "../lib/vaultName";
import { Dialog } from "./Dialog";
import { AlertIcon, CopyIcon, EditIcon, ImportIcon, TrashIcon, VaultIcon } from "./Icons";
import { useReadOnlyControl, writeTitle } from "./ReadOnly";

type View =
  | { kind: "list" }
  | { kind: "rename"; name: string }
  | { kind: "delete"; name: string }
  | { kind: "backedUp"; name: string; file: string }
  | { kind: "deleted"; name: string; trashedTo: string };

/** Rename, back up and delete vaults. The current vault cannot be deleted. */
export function ManageVaultsDialog({ unlocked, onClose }: { unlocked: boolean; onClose: () => void }) {
  const { info, clipboard, notify, handleError, reload } = useApp();
  const current = info.vault.name;
  const ro = useReadOnlyControl();
  const [list, setList] = useState<VaultList | null>(null);
  const [view, setView] = useState<View>({ kind: "list" });
  const [busy, setBusy] = useState<string | null>(null);
  const load = useCallback(async () => {
    try {
      setList(await api.listVaults());
    } catch (err) {
      handleError(err);
    }
  }, [handleError]);

  useEffect(() => {
    void load();
  }, [load]);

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

  const copyPath = async (path: string) => {
    try {
      await clipboard.copyText(path);
      notify("Path copied.", "success");
    } catch {
      notify("Could not copy to the clipboard.", "error");
    }
  };

  const names = list?.vaults.map((v) => v.name) ?? [current];
  const anyBusy = busy !== null;
  const [formDirty, setFormDirty] = useState(false);
  const back = () => {
    setFormDirty(false);
    setView({ kind: "list" });
  };

  const title =
    view.kind === "rename"
      ? `Rename ${view.name}`
      : view.kind === "delete"
        ? `Delete ${view.name}?`
        : view.kind === "backedUp"
          ? "Backup created"
          : view.kind === "deleted"
            ? `${view.name} moved to the trash`
            : "Manage vaults";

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
              <span className="spinner" aria-hidden="true" /> Loading…
            </p>
          ) : (
            <ul className="vault-list" aria-label="Vaults">
              {names.map((name) => {
                const isCurrent = name === current;
                return (
                  <li key={name} className="vault-row">
                    <span className="vault-row-name">
                      <VaultIcon className="icon-inline" /> <span className="mono">{name}</span>
                      {isCurrent ? <span className="badge">open</span> : null}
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
                        aria-label={`Rename ${name}`}
                      >
                        <EditIcon /> Rename
                      </button>
                      <button
                        type="button"
                        className="button button-sm"
                        onClick={() => void backup(name)}
                        disabled={anyBusy}
                        aria-label={`Back up ${name}`}
                      >
                        {busy === `backup:${name}` ? <span className="spinner" aria-hidden="true" /> : <ImportIcon />} Back up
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
                          aria-label={`Delete ${name}`}
                        >
                          <TrashIcon /> Delete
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
              Folder: <span className="mono">{list.directory}</span>
            </p>
          ) : null}
          {list && list.conflictCopies.length > 0 ? (
            <section className="conflict-copies" aria-labelledby="conflict-copies-title">
              <h3 id="conflict-copies-title" className="small">
                Possible sync conflict copies
              </h3>
              <ul className="small" aria-label="Possible sync conflict copies">
                {list.conflictCopies.map((copy) => (
                  <li key={copy.file}>
                    <span className="mono">{copy.file}</span>
                    {copy.vault ? <span className="muted"> – a copy of {copy.vault}?</span> : null}
                  </li>
                ))}
              </ul>
              <p className="small muted">
                A sync service may have made these files when the vault changed on two computers at the same time. They
                are not vaults, and Hatchlock does not change them: changes made in them are not in your vault. To look at
                one, take it in as a new vault on the command line:{" "}
                <span className="mono">hatch vaults restore &lt;file&gt; &lt;new name&gt;</span>. Delete it yourself
                when you no longer need it.
              </p>
            </section>
          ) : null}
          <p className="small muted">The open vault cannot be deleted – switch to another vault first.</p>
          <div className="dialog-actions">
            <button type="button" className="button" onClick={onClose} disabled={anyBusy} data-autofocus>
              Close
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
              notify(`Vault renamed to ${to}.`, "success");
              await reload();
              return;
            }
            notify(`${view.name} renamed to ${to}.`, "success");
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
            A consistent copy of <span className="mono">{view.name}</span> was written to:
          </p>
          <PathBox path={view.file} onCopy={() => void copyPath(view.file)} />
          <p className="small muted">
            Keep backups on another disk. To restore one, take it in as a new vault with{" "}
            <span className="mono">hatch vaults restore &lt;file&gt; &lt;new name&gt;</span>, or copy it back into the vault
            folder as <span className="mono">{view.name}.db</span> while the app is closed. A key file stays necessary if the
            vault uses one.
          </p>
          <div className="dialog-actions">
            <button type="button" className="button button-primary" onClick={back} data-autofocus>
              Done
            </button>
          </div>
        </>
      ) : null}

      {view.kind === "deleted" ? (
        <>
          <p className="small dialog-lead">The vault file was moved to:</p>
          <PathBox path={view.trashedTo} onCopy={() => void copyPath(view.trashedTo)} />
          <p className="small muted">
            To restore it, move this file back to {list ? <span className="mono">{list.directory}</span> : "the vault folder"}{" "}
            and rename it to <span className="mono">{view.name}.db</span>. Empty the trash folder to remove it for good.
          </p>
          <div className="dialog-actions">
            <button type="button" className="button button-primary" onClick={back} data-autofocus>
              Done
            </button>
          </div>
        </>
      ) : null}
      </>
    </Dialog>
  );
}

function PathBox({ path, onCopy }: { path: string; onCopy: () => void }) {
  return (
    <div className="path-box">
      <code>{path}</code>
      <button type="button" className="button button-sm" onClick={onCopy} aria-label="Copy path">
        <CopyIcon /> Copy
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
  const { clipboard } = useApp();
  const [to, setTo] = useState(name);
  const [busy, setBusy] = useState(false);
  const id = useId();
  const hintId = useId();
  const problem =
    to === name ? "Enter a new name." : (vaultNameProblem(to) ?? (existing.includes(to) ? `A vault named ${to} already exists.` : null));
  const showProblem = to !== name && problem !== null;

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (problem !== null) return;
    setBusy(true);
    onBusy(true);
    try {
      if (locksCurrent && unlocked) await clipboard.flush();
      await api.renameVault(name, to);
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
        <label htmlFor={id}>New name</label>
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
          {showProblem ? problem : VAULT_NAME_RULE}
        </p>
      </div>
      {locksCurrent ? (
        <p className="small muted dialog-lead">
          {unlocked ? `This locks ${name}; unlock it again under the new name.` : "It stays the open vault under the new name."}
        </p>
      ) : null}
      <div className="dialog-actions">
        <button type="button" className="button" onClick={onCancel} disabled={busy}>
          Back
        </button>
        <button type="submit" className="button button-primary" disabled={busy || problem !== null}>
          {busy ? <span className="spinner" aria-hidden="true" /> : null}
          Rename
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
          All entries of {name} are gone from the app. The file is moved to the trash folder{" "}
          {directory ? <span className="mono">{directory}/.trash</span> : null} – it is not erased. To restore it, move it
          back into the vault folder and rename it to <span className="mono">{name}.db</span>.
        </span>
      </p>
      <div className="field">
        <label htmlFor={id}>
          Type <span className="mono">{name}</span> to confirm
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
          Cancel
        </button>
        <button type="submit" className="button button-danger" disabled={busy || !confirmed}>
          {busy ? <span className="spinner" aria-hidden="true" /> : <TrashIcon />}
          Delete vault
        </button>
      </div>
    </form>
  );
}
