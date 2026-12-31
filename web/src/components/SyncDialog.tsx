import { useCallback, useEffect, useId, useRef, useState, type FormEvent } from "react";
import { api, ApiError, hasReason, isReadOnlyRefusal, UNLOCK_FAILURE_MESSAGES, unlockFailure } from "../api/client";
import type { HeldSlot, SyncDetails, SyncInfo } from "../api/types";
import { useApp } from "../context";
import { formatDateTime, t as translate, useI18n, type MessageKey } from "../i18n";
import { formatDate } from "../lib/format";
import { readKeyFileInput } from "../lib/keyFileInput";
import { printable } from "../lib/text";
import { vaultNameProblem } from "../lib/vaultName";
import { Dialog } from "./Dialog";
import { FormError } from "./EntryDialogs";
import { AlertIcon, SyncIcon } from "./Icons";
import { KeyFilePicker, useReEntryKeyFile } from "./KeyFilePicker";
import { PassphraseInput } from "./PassphraseInput";
import { useReadOnlyControl, writeTitle } from "./ReadOnly";

/** At most this many code points of a name that another computer wrote are shown. */
const MAX_NAME = 64;

const SERVICES = {
  ICLOUD: "sync.service.ICLOUD",
  DROPBOX: "sync.service.DROPBOX",
  ONEDRIVE: "sync.service.ONEDRIVE",
  SYNCTHING: "sync.service.SYNCTHING",
  CLOUD_STORAGE: "sync.service.CLOUD_STORAGE",
  NETWORK: "sync.service.NETWORK",
} as const satisfies Record<string, MessageKey>;

const PROBLEMS = {
  NO_FOLDER: "sync.problem.NO_FOLDER",
  REMOVED: "sync.problem.REMOVED",
  LEAVING: "sync.problem.LEAVING",
  SPLIT: "sync.problem.SPLIT",
  OWN_FILE_UNREAD: "sync.problem.OWN_FILE_UNREAD",
  NO_MEMORY: "sync.problem.NO_MEMORY",
  VAULT_REFUSED: "sync.problem.VAULT_REFUSED",
  REGISTRY: "sync.problem.REGISTRY",
  TOO_LARGE: "sync.problem.TOO_LARGE",
  CANNOT_PUBLISH: "sync.problem.CANNOT_PUBLISH",
  LOCAL_FILES: "sync.problem.LOCAL_FILES",
  READ_ONLY: "sync.problem.READ_ONLY",
  UNEXPECTED: "sync.problem.UNEXPECTED",
} as const satisfies Record<string, MessageKey>;

/** The text of a code that the server may know better than this page: then the one for `fallback`. */
function textOf<T extends Record<string, MessageKey>>(texts: T, code: string, fallback: keyof T): MessageKey {
  return Object.hasOwn(texts, code) ? texts[code]! : texts[fallback]!;
}

export function when(iso: string): string {
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? "" : formatDateTime(date, { dateStyle: "medium", timeStyle: "short" });
}

export function syncButtonText(sync: SyncInfo | null | undefined): string {
  if (sync == null) return translate("sync.button.off");
  return translate(sync.state === "SYNCED" ? "sync.button.synced" : sync.state === "SYNCING" ? "sync.button.syncing" : "sync.button.paused");
}

/** The icon of the header's button; a paused sync shows a warning instead. */
export function SyncStateIcon({ sync }: { sync: SyncInfo | null | undefined }) {
  return sync?.state === "PAUSED" ? <AlertIcon className="sync-paused" /> : <SyncIcon />;
}

const NONE: readonly HeldSlot[] = [];

/**
 * The unlock methods of other computers that wait for the user. Asked for once the vault syncs, and again whenever
 * the state says that they may be others (docs/API.md, `slotNews`).
 */
export function useHeldSlots(): readonly HeldSlot[] {
  const { info, handleError } = useApp();
  const [held, setHeld] = useState(NONE);
  const syncs = info.sync != null;
  useEffect(() => {
    if (!syncs) {
      setHeld(NONE);
      return;
    }
    let current = true;
    api.heldSlots().then(
      (list) => {
        if (current) setHeld(list);
      },
      (err: unknown) => {
        if (current && !hasReason(err, "SYNC_OFF")) handleError(err);
      },
    );
    return () => {
      current = false;
    };
  }, [syncs, info.slotNews, handleError]);
  return held;
}

/** Above the list: something waits, or the vault was unlocked with a passphrase that is not its own yet. */
export function HeldSlotsBanner({ count, waits, onReview }: { count: number; waits: boolean; onReview: () => void }) {
  const { t } = useI18n();
  if (count === 0) return null;
  return (
    <section className="warning rotation-banner" aria-label={t("sync.held.heading")}>
      <AlertIcon />
      <p>
        {t("sync.held.banner", { count })}
        {waits ? <> {t("sync.unlock.waits")}</> : null}
      </p>
      <button type="button" className="button button-sm" onClick={onReview}>
        {t("sync.held.review")}
      </button>
    </section>
  );
}

const CHANGES = {
  added: {
    master: "sync.held.addedMaster",
    recovery: "sync.held.addedRecovery",
    unknown: "sync.held.addedUnknown",
  },
  removed: {
    master: "sync.held.removedMaster",
    recovery: "sync.held.removedRecovery",
    unknown: "sync.held.removedUnknown",
  },
} as const;

/** What was changed, in words. The name comes from the other computer: shown as plain text. */
function changeText({ slot, added }: HeldSlot): string {
  if (slot.kind === "passkey" || slot.kind === "device") {
    const name = slot.label === "" ? translate("sync.held.unnamed") : printable(slot.label, MAX_NAME);
    return slot.kind === "passkey"
      ? translate(added ? "sync.held.addedPasskey" : "sync.held.removedPasskey", { name })
      : translate(added ? "sync.held.addedDevice" : "sync.held.removedDevice", { name });
  }
  return translate(CHANGES[added ? "added" : "removed"][slot.kind]);
}

function sourceText({ from }: HeldSlot): string {
  if (from.length === 0) return translate("sync.held.fromUnknown");
  return from
    .map((f) => {
      const device = deviceName(f.label, f.device);
      const time = f.at === null ? "" : when(f.at);
      return time === "" ? device : translate("sync.held.from", { device, time });
    })
    .join(" · ");
}

export function deviceName(label: string | null, id: string): string {
  if (label !== null && label !== "") return printable(label, MAX_NAME);
  return id === "" ? translate("sync.status.nameless") : translate("sync.status.unnamed", { id: printable(id, 8) });
}

type View = "main" | "leave" | "decide";

/** Sets the folder sync up, says how it goes, ends it, and asks about unlock methods of other computers. */
export function SyncDialog({ held, onClose }: { held: readonly HeldSlot[]; onClose: () => void }) {
  const { info, notify, handleError, refreshInfo } = useApp();
  const { t } = useI18n();
  const [view, setView] = useState<View>("main");
  const [details, setDetails] = useState<SyncDetails | null>(null);
  const [busy, setBusy] = useState(false);
  const [dirty, setDirty] = useState(false);
  const [chosen, setChosen] = useState<HeldSlot | null>(null);
  const syncs = info.sync != null;

  // Only when the dialog opens and after a change: each answer costs the app memory that it never frees.
  useEffect(() => {
    let current = true;
    setDetails(null);
    api.syncDetails().then(
      (d) => {
        if (current) setDetails(d);
      },
      (err: unknown) => {
        if (!current) return;
        handleError(err);
        onCloseRef.current();
      },
    );
    return () => {
      current = false;
    };
  }, [syncs, handleError]);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;

  const back = useCallback(() => {
    setView("main");
    setChosen(null);
    setDirty(false);
  }, []);

  const changed = async (text: string) => {
    notify(text, "success");
    setDirty(false);
    await refreshInfo(); // whether it syncs is another answer now, so the details are asked for
  };

  const title = view === "leave" ? t("sync.leave.title") : view === "decide" ? t("sync.held.title") : t("sync.title");
  return (
    <Dialog title={title} onClose={onClose} busy={busy} dirty={dirty} viewKey={`${view}${details === null ? "" : syncs ? "-on" : "-off"}`}>
      {view === "leave" ? (
        <LeaveView held={held.length} onBack={back} onBusyChange={setBusy} onLeft={async () => {
          back();
          await changed(t("sync.leave.done"));
        }} />
      ) : view === "decide" && chosen !== null ? (
        <DecideView key={chosen.token} change={chosen} onBack={back} onBusyChange={setBusy} onDirtyChange={setDirty} onDone={async (text) => {
          notify(text, "success");
          await refreshInfo();
          back();
        }} />
      ) : details === null ? (
        <p className="small muted" role="status">
          {t("sync.loading")}
        </p>
      ) : info.sync == null ? (
        <SetUpForm details={details} onBusyChange={setBusy} onDirtyChange={setDirty} onDone={() => changed(t("sync.setUp.done"))} />
      ) : (
        <Status
          sync={info.sync}
          details={details}
          held={held}
          onLeave={() => setView("leave")}
          onDecide={(change) => {
            setChosen(change);
            setView("decide");
          }}
        />
      )}
    </Dialog>
  );
}

function VaultCopiedWarning({ details }: { details: SyncDetails }) {
  const { t } = useI18n();
  if (details.vaultCopiedBy === null) return null;
  return (
    <p className="warning small">
      <AlertIcon /> <span>{t("sync.setUp.vaultCopied", { service: t(textOf(SERVICES, details.vaultCopiedBy, "CLOUD_STORAGE") as (typeof SERVICES)["ICLOUD"]) })}</span>
    </p>
  );
}

function SetUpForm({ details, onBusyChange, onDirtyChange, onDone }: {
  details: SyncDetails;
  onBusyChange: (busy: boolean) => void;
  onDirtyChange: (dirty: boolean) => void;
  onDone: () => Promise<void>;
}) {
  const { info, handleError, refreshInfo } = useApp();
  const { t } = useI18n();
  const ro = useReadOnlyControl();
  const [folder, setFolder] = useState("");
  const [exchange, setExchange] = useState(info.vault.name);
  const [label, setLabel] = useState("");
  const [busy, setBusyState] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const id = useId();
  const setBusy = (value: boolean) => {
    setBusyState(value);
    onBusyChange(value);
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (busy) return;
    const problem = folder.trim() === "" ? t("sync.setUp.folderMissing") : (vaultNameProblem(exchange) ?? (label.trim() === "" ? t("sync.setUp.labelMissing") : null));
    setError(problem);
    if (problem !== null) return;
    setBusy(true);
    try {
      await api.setUpSync(folder.trim(), exchange, label.trim());
      setBusy(false);
      await onDone();
    } catch (err) {
      setBusy(false);
      if (err instanceof ApiError && err.kind === "invalid") {
        setError(err.message);
        if (isReadOnlyRefusal(err)) void refreshInfo();
      } else handleError(err);
    }
  };

  const field = (name: string, text: string, hint: string, value: string, set: (value: string) => void, autoFocus = false) => (
    <div className="field">
      <label htmlFor={`${id}-${name}`}>{text}</label>
      <input
        id={`${id}-${name}`}
        className="input"
        value={value}
        disabled={busy}
        autoComplete="off"
        autoCapitalize="off"
        spellCheck={false}
        data-autofocus={autoFocus || undefined}
        aria-describedby={`${id}-${name}-hint`}
        onChange={(e) => {
          set(e.target.value);
          setError(null);
          onDirtyChange(true);
        }}
      />
      <p id={`${id}-${name}-hint`} className="field-hint">
        {hint}
      </p>
    </div>
  );

  return (
    <form onSubmit={(e) => void submit(e)} noValidate className="form sync-view" aria-busy={busy}>
      <p className="small dialog-lead">{t("sync.setUp.lead")}</p>
      <VaultCopiedWarning details={details} />
      {field("folder", t("sync.setUp.folder"), t("sync.setUp.folderHint"), folder, setFolder, true)}
      {field("exchange", t("sync.setUp.exchange"), t("sync.setUp.exchangeHint"), exchange, setExchange)}
      {field("label", t("sync.setUp.label"), t("sync.setUp.labelHint"), label, setLabel)}
      <p className="warning small">
        <AlertIcon /> <span>{t("sync.setUp.security")}</span>
      </p>
      <FormError message={error} />
      {busy ? (
        <p className="small muted" role="status">
          {t("sync.setUp.running")}
        </p>
      ) : null}
      <div className="dialog-actions">
        {ro.reason}
        <button type="submit" className="button button-primary" disabled={busy || info.readOnly !== null} title={writeTitle(info)} {...ro.a11y}>
          {busy ? <span className="spinner" aria-hidden="true" /> : null}
          {t("sync.setUp.submit")}
        </button>
      </div>
    </form>
  );
}

function Status({ sync, details, held, onLeave, onDecide }: {
  sync: SyncInfo;
  details: SyncDetails;
  held: readonly HeldSlot[];
  onLeave: () => void;
  onDecide: (change: HeldSlot) => void;
}) {
  const { info, notify, handleError, refreshInfo } = useApp();
  const { t } = useI18n();
  const ro = useReadOnlyControl();
  // removed elsewhere or half left: nothing can be decided here, whatever the list says
  const stopped = sync.problem === "REMOVED" || sync.problem === "LEAVING";
  const now = async () => {
    try {
      await api.syncNow();
      notify(t("sync.status.nowDone"), "info");
      await refreshInfo();
    } catch (err) {
      handleError(err);
    }
  };
  return (
    <div className="sync-view">
      <div role="status">
        <p className="dialog-lead">
          <strong>{t(sync.state === "SYNCED" ? "sync.status.synced" : sync.state === "SYNCING" ? "sync.status.syncing" : "sync.status.paused")}</strong>
          {sync.complete !== null && when(sync.complete) !== "" ? <span className="small muted"> {t("sync.status.complete", { time: when(sync.complete) })}</span> : null}
        </p>
        {sync.problem !== null ? (
          <p className="warning small">
            <AlertIcon /> <span>{t(textOf(PROBLEMS, sync.problem, "UNEXPECTED") as (typeof PROBLEMS)["REMOVED"])}</span>
          </p>
        ) : null}
        {sync.waiting ? <p className="small muted">{t("sync.status.waiting")}</p> : null}
      </div>
      <VaultCopiedWarning details={details} />
      <div className="dialog-actions">
        <button type="button" className="button" onClick={onLeave}>
          {t("sync.leave.open")}
        </button>
        <button type="button" className="button button-primary" onClick={() => void now()} data-autofocus={held.length === 0 || undefined}>
          {t("sync.status.now")}
        </button>
      </div>
      {held.length > 0 ? (
        <div className="security-section">
          <h3>
            <AlertIcon className="icon-inline" /> {t("sync.held.heading")}
          </h3>
          <p className="small">{t("sync.held.lead")}</p>
          {ro.reason}
          <ul className="device-slots">
            {held.map((change, i) => (
              <li key={change.token}>
                <div>
                  <strong>{changeText(change)}</strong>
                  <div className="small muted">{sourceText(change)}</div>
                  {!change.possible ? <p className="small">{t("sync.held.notPossible")}</p> : null}
                </div>
                {change.possible || change.conflict ? (
                  <button
                    type="button"
                    className="button button-sm"
                    onClick={() => onDecide(change)}
                    disabled={stopped || info.readOnly !== null}
                    title={writeTitle(info)}
                    {...ro.a11y}
                    aria-label={t("sync.held.decideLabel", { change: changeText(change) })}
                    data-autofocus={i === 0 || undefined}
                  >
                    {t("sync.held.decide")}
                  </button>
                ) : null}
              </li>
            ))}
          </ul>
        </div>
      ) : null}
      {details.folder !== null ? (
        <div className="security-section">
          <h3>{t("sync.status.folder")}</h3>
          <p className="small mono sync-path">{details.folder} › {details.exchange}</p>
          <h3>{t("sync.status.devices")}</h3>
          <ul className="device-slots">
            {details.devices.map((device) => (
              <li key={device.id}>
                <div>
                  <strong>{deviceName(device.label, device.id)}</strong>
                  <div className="small muted">
                    {device.self ? `${t("sync.status.self")} · ` : ""}
                    {t("sync.status.added", { date: formatDate(device.added) })}
                  </div>
                </div>
              </li>
            ))}
          </ul>
        </div>
      ) : null}
    </div>
  );
}

function LeaveView({ held, onBack, onBusyChange, onLeft }: {
  held: number;
  onBack: () => void;
  onBusyChange: (busy: boolean) => void;
  onLeft: () => Promise<void>;
}) {
  const { info, notify, handleError, refreshInfo } = useApp();
  const { t } = useI18n();
  const [busy, setBusyState] = useState(false);
  // a leave that did not get through offers to stop without the others
  const [failed, setFailed] = useState(info.sync?.problem === "LEAVING");
  const setBusy = (value: boolean) => {
    setBusyState(value);
    onBusyChange(value);
  };
  const leave = async (tellOthers: boolean) => {
    setBusy(true);
    try {
      const result = await api.leaveSync(tellOthers);
      setBusy(false);
      if (result === "LEFT") {
        await onLeft();
        return;
      }
      if (result === "FAILED") setFailed(true);
      else {
        notify(t("sync.leave.running"), "info");
        onBack();
      }
      await refreshInfo();
    } catch (err) {
      setBusy(false);
      handleError(err);
    }
  };
  return (
    <>
      <p className="small dialog-lead">{t("sync.leave.text")}</p>
      {held > 0 ? (
        <p className="warning small">
          <AlertIcon /> <span>{t("sync.leave.held", { count: held })}</span>
        </p>
      ) : null}
      {failed ? (
        <p className="form-error" role="alert">
          {t("sync.leave.failed")}
        </p>
      ) : null}
      <div className="dialog-actions">
        <button type="button" className="button" onClick={onBack} disabled={busy} data-autofocus>
          {t("common.back")}
        </button>
        {failed ? (
          <button type="button" className="button button-danger" onClick={() => void leave(false)} disabled={busy}>
            {t("sync.leave.anyway")}
          </button>
        ) : null}
        <button type="button" className="button button-primary" onClick={() => void leave(true)} disabled={busy}>
          {busy ? <span className="spinner" aria-hidden="true" /> : null}
          {t("sync.leave.confirm")}
        </button>
      </div>
    </>
  );
}

/** "Was this you?" about one change. A new master passphrase is typed; everything else needs the one of this computer. */
function DecideView({ change, onBack, onBusyChange, onDirtyChange, onDone }: {
  change: HeldSlot;
  onBack: () => void;
  onBusyChange: (busy: boolean) => void;
  onDirtyChange: (dirty: boolean) => void;
  onDone: (text: string) => Promise<void>;
}) {
  const { info, handleError, refreshInfo } = useApp();
  const { t } = useI18n();
  const isNewMaster = change.added && change.slot.kind === "master";
  const [keeping, setKeeping] = useState(false);
  const typesNew = isNewMaster && !keeping;
  const passphrase = useRef<HTMLInputElement>(null);
  const newKeyFile = useRef<HTMLInputElement>(null);
  const ownKeyFile = useReEntryKeyFile();
  const [busy, setBusyState] = useState(false);
  const [error, setError] = useState<{ field: "passphrase" | "keyFile" | null; message: string } | null>(null);
  const setBusy = (value: boolean) => {
    setBusyState(value);
    onBusyChange(value);
  };
  const fail = (field: "passphrase" | "keyFile" | null, message: string) => {
    setError({ field, message });
    const input = field === "passphrase" ? passphrase : field === "keyFile" ? (typesNew ? newKeyFile : ownKeyFile.inputRef) : null;
    if (input !== null) window.setTimeout(() => input.current?.focus(), 0);
  };
  const clear = () => {
    if (passphrase.current) passphrase.current.value = "";
    onDirtyChange(false);
  };

  const readKeyFile = async (): Promise<{ ok: true; bytes: Uint8Array<ArrayBuffer> | null } | { ok: false; message: string }> => {
    if (!typesNew) return ownKeyFile.read();
    if (!change.needsKeyFile) return { ok: true, bytes: null };
    const read = await readKeyFileInput(newKeyFile.current);
    // the one given at the start may be the right one: the app then uses it
    if (read === "missing") return info.keyFile.preloaded ? { ok: true, bytes: null } : { ok: false, message: t("auth.keyFile.choose") };
    return read === "invalid" ? { ok: false, message: t("auth.keyFile.notAKeyFile") } : { ok: true, bytes: read };
  };

  const send = async (keep: boolean) => {
    if (busy) return;
    const typed = passphrase.current?.value ?? "";
    if (typed === "") return fail("passphrase", t(typesNew ? "sync.held.enterNew" : "security.error.enterCurrentMaster"));
    setBusy(true);
    setError(null);
    let bytes: Uint8Array | null = null;
    try {
      const read = await readKeyFile();
      if (!read.ok) {
        setBusy(false);
        return fail("keyFile", read.message);
      }
      bytes = read.bytes;
      if (typesNew) await api.takeOverMaster(change.token, bytes, typed);
      else await api.decideSlot(keep ? "keep" : "confirm", { master: typed, keyFile: bytes }, change.token);
      clear();
      setBusy(false);
      await onDone(t(keep ? "sync.held.kept" : "sync.held.taken"));
    } catch (err) {
      setBusy(false);
      const failure = unlockFailure(err);
      if (failure === "wrongMaster") {
        clear();
        fail("passphrase", t(typesNew ? "sync.held.wrongNew" : "security.error.wrongMaster"));
      } else if (failure !== null) {
        if (!typesNew) ownKeyFile.force();
        fail("keyFile", UNLOCK_FAILURE_MESSAGES[failure]);
      } else if (err instanceof ApiError && err.kind === "invalid") {
        clear();
        fail(null, err.message);
        void refreshInfo(); // the list may be another one by now
      } else {
        clear();
        handleError(err);
      }
    } finally {
      bytes?.fill(0);
    }
  };

  const switchTo = (keep: boolean) => {
    clear();
    setError(null);
    setKeeping(keep);
    window.setTimeout(() => passphrase.current?.focus(), 0);
  };

  const text = change.slot.kind === "recovery" && change.added ? "sync.held.recoveryText" : change.added ? "sync.held.addedText" : "sync.held.removedText";
  return (
    <form
      noValidate
      className="form sync-view"
      aria-busy={busy}
      onSubmit={(e) => {
        e.preventDefault();
        void send(keeping);
      }}
    >
      <p className="dialog-lead">
        <strong>{changeText(change)}</strong>
        <br />
        <span className="small muted">{sourceText(change)}</span>
      </p>
      {change.conflict ? <p className="small">{t(change.slot.kind === "master" ? "sync.held.conflict.master" : "sync.held.conflict.recovery")}</p> : null}
      {keeping ? null : <p className="small">{t(isNewMaster ? "sync.held.masterText" : text)}</p>}
      {change.dropsKeyFile && !keeping ? (
        <p className="warning small">
          <AlertIcon /> <span>{t("sync.held.dropsKeyFile")}</span>
        </p>
      ) : null}
      <p className="warning small">
        <AlertIcon /> <span>{t("sync.held.notYou")}</span>
      </p>
      <PassphraseInput
        key={typesNew ? "new" : "own"}
        label={t(typesNew ? "sync.held.newMaster" : "sync.held.currentMaster")}
        inputRef={passphrase}
        disabled={busy}
        autoFocus
        invalid={error?.field === "passphrase"}
        onInput={() => {
          onDirtyChange((passphrase.current?.value ?? "") !== "");
          if (error?.field === "passphrase") setError(null);
        }}
      />
      {typesNew && change.needsKeyFile ? (
        <KeyFilePicker
          label={t("sync.held.newKeyFile")}
          hint={t("sync.held.newKeyFileHint")}
          inputRef={newKeyFile}
          disabled={busy}
          invalid={error?.field === "keyFile"}
          onChange={() => setError(null)}
        />
      ) : !typesNew && ownKeyFile.needed ? (
        <KeyFilePicker inputRef={ownKeyFile.inputRef} disabled={busy} invalid={error?.field === "keyFile"} onChange={() => setError(null)} />
      ) : null}
      <FormError message={error?.message ?? null} />
      <div className="dialog-actions">
        <button type="button" className="button" onClick={onBack} disabled={busy}>
          {t("common.back")}
        </button>
        {change.conflict && isNewMaster ? (
          <button type="button" className="button" onClick={() => switchTo(!keeping)} disabled={busy}>
            {t(keeping ? "sync.held.takeOther" : "sync.held.keep")}
          </button>
        ) : change.conflict ? (
          <button type="button" className="button" onClick={() => void send(true)} disabled={busy}>
            {t("sync.held.keep")}
          </button>
        ) : null}
        {change.possible || keeping ? (
          <button type="submit" className="button button-primary" disabled={busy}>
            {busy ? <span className="spinner" aria-hidden="true" /> : null}
            {t(keeping ? "sync.held.keep" : change.conflict ? "sync.held.takeOther" : "sync.held.take")}
          </button>
        ) : null}
      </div>
    </form>
  );
}
