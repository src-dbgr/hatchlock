import { useCallback, useEffect, useId, useRef, useState, type FormEvent } from "react";
import { api, ApiError, hasReason, isFatal, isReadOnlyRefusal, UNLOCK_FAILURE_MESSAGES, unlockFailure } from "../api/client";
import type { HeldSlot, NewDevice, PausingFile, SyncBrought, SyncDetails, SyncDevice, SyncInfo } from "../api/types";
import { useApp } from "../context";
import { formatDateTime, formatList, t as translate, useI18n, type MessageKey } from "../i18n";
import { formatDate } from "../lib/format";
import { readKeyFileInput } from "../lib/keyFileInput";
import { printable } from "../lib/text";
import { vaultNameProblem } from "../lib/vaultName";
import { Dialog } from "./Dialog";
import { FormError } from "./EntryDialogs";
import { AlertIcon, SyncIcon } from "./Icons";
import { KeyFilePicker, useReEntryKeyFile } from "./KeyFilePicker";
import { OtherRekeyView, type OtherRekeyStep } from "./OtherRekeyView";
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

export const PROBLEMS = {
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
  OTHER_KEY: "sync.problem.OTHER_KEY",
  READ_ONLY: "sync.problem.READ_ONLY",
  UNEXPECTED: "sync.problem.UNEXPECTED",
} as const satisfies Record<string, MessageKey>;

const FILES = {
  WAITING: "sync.file.WAITING",
  MISSING: "sync.file.MISSING",
  OLDER: "sync.file.OLDER",
  UNREADABLE: "sync.file.UNREADABLE",
  NOT_ITS_OWN: "sync.file.NOT_ITS_OWN",
  OTHER_KEY: "sync.file.OTHER_KEY",
  FORMER_KEY: "sync.file.FORMER_KEY",
  NEWER_VERSION: "sync.file.NEWER_VERSION",
  IMPLAUSIBLE: "sync.file.IMPLAUSIBLE",
  REFUSED: "sync.file.REFUSED",
} as const satisfies Record<string, MessageKey>;

/** Shown of the name of a file in the folder, which anyone who can write there chose. */
const MAX_FILE = 80;
/** A computer in use makes a new state every day. */
const SILENT_MS = 14 * 86_400_000;
/** How long the details are loaded again for a sync that the user asked for. */
const ASKED_MS = 60_000;

/** The text of a code that the server may know better than this page: then the one for `fallback`. */
export function textOf<T extends Record<string, MessageKey>>(texts: T, code: string, fallback: keyof T): MessageKey {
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
const NO_DEVICES: readonly NewDevice[] = [];

/**
 * How soon a list that could not be read is asked for again by itself; then only when it may be another one, or the user
 * asks: each request may cost the app memory.
 */
export const HELD_RETRIES_MS: readonly number[] = [15_000, 60_000];

export interface HeldSlots {
  list: readonly HeldSlot[];
  /** The other computers that the user has not seen yet. */
  devices: readonly NewDevice[];
  /** The lists could not be read: something may wait that is not in them. */
  failed: boolean;
  reload: () => void;
}

/**
 * The unlock methods of other computers and the new computers that wait for the user. Asked for once the vault syncs, again whenever the state
 * says that they may be others (docs/API.md, `slotNews`), and twice more if there is no answer.
 */
export function useHeldSlots(): HeldSlots {
  const { info, handleError } = useApp();
  const [list, setList] = useState(NONE);
  const [devices, setDevices] = useState(NO_DEVICES);
  const [failed, setFailed] = useState(false);
  const [attempt, setAttempt] = useState(0);
  /** Failures in a row. */
  const failures = useRef(0);
  const syncs = info.sync != null;
  const reload = useCallback(() => setAttempt((n) => n + 1), []);
  useEffect(() => {
    if (!syncs) {
      setList(NONE);
      setDevices(NO_DEVICES);
      setFailed(false);
      return;
    }
    let current = true;
    let timer: number | undefined;
    Promise.allSettled([api.heldSlots(), api.newDevices()]).then(([found, joined]) => {
      if (!current) return;
      const errors = [found, joined].flatMap((r): unknown[] => (r.status === "rejected" ? [r.reason] : []));
      if (errors.some((err) => hasReason(err, "SYNC_OFF"))) return;
      // one that cannot be read must not hide the other
      if (found.status === "fulfilled") setList(found.value);
      if (joined.status === "fulfilled") setDevices(joined.value);
      setFailed(errors.length > 0);
      if (errors.length === 0) {
        failures.current = 0;
        return;
      }
      // the toast once; a locked vault or an app that is gone always
      const gone = errors.find((err) => isFatal(err) || (err instanceof ApiError && err.kind === "locked"));
      if (failures.current === 0 || gone !== undefined) handleError(gone ?? errors[0]);
      const wait = HELD_RETRIES_MS[failures.current++];
      if (wait !== undefined) timer = window.setTimeout(reload, wait);
    });
    return () => {
      current = false;
      window.clearTimeout(timer);
    };
  }, [syncs, info.slotNews, attempt, handleError, reload]);
  return { list, devices, failed, reload };
}

/** Above the list: something waits, or the vault was unlocked with a passphrase that is not its own yet. */
export function HeldSlotsBanner({ held: { list, devices, failed }, waits, onReview }: { held: HeldSlots; waits: boolean; onReview: () => void }) {
  const { t } = useI18n();
  const count = list.length;
  if (count === 0 && devices.length === 0 && !waits && !failed) return null;
  return (
    <section className="warning rotation-banner" aria-label={t(count === 0 && devices.length > 0 ? "sync.new.heading" : "sync.held.heading")}>
      <AlertIcon />
      <p>
        {count > 0 ? t("sync.held.banner", { count }) : null}
        {devices.length === 1 ? <> <bdi>{t(devices[0]!.removed === null ? "sync.new.one" : "sync.new.oneRemoved", { name: deviceName(devices[0]!.label, devices[0]!.id) })}</bdi></> : null}
        {devices.length > 1 ? <> {t("sync.new.several", { number: devices.length })}</> : null}
        {failed ? <> {t("sync.held.failed")}</> : null}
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

/** Which computers brought it, as their files say: names of others, each on a line and direction of its own. */
function Sources({ change: { from } }: { change: HeldSlot }) {
  const { t } = useI18n();
  if (from.length === 0) return <div className="small muted">{t("sync.held.fromUnknown")}</div>;
  return from.map((f, i) => {
    const device = deviceName(f.label, f.device);
    const time = f.at === null ? "" : when(f.at);
    return (
      <div key={i} className="small muted">
        <bdi>{time === "" ? device : t("sync.held.from", { device, time })}</bdi>
      </div>
    );
  });
}

export function deviceName(label: string | null, id: string): string {
  if (label !== null && label !== "") return printable(label, MAX_NAME);
  return id === "" ? translate("sync.status.nameless") : translate("sync.status.unnamed", { id: printable(id, 8) });
}

/** Whether two names look the same. */
function sameName(a: string | null, b: string | null): boolean {
  const shown = (label: string | null) => printable(label ?? "", MAX_NAME).normalize("NFKC").replace(/\s+/g, " ").trim().toLowerCase();
  return shown(a) !== "" && shown(a) === shown(b);
}

type View = "main" | "leave" | "decide" | "remove" | "ignore" | "rekey";

const REKEY_TITLES = {
  form: "sync.rekey.title",
  found: "sync.rekey.found.title",
  done: "sync.rekey.done.title",
} as const satisfies Record<OtherRekeyStep, MessageKey>;

/** Sets the folder sync up, says how it goes, ends it, and asks about unlock methods of other computers. */
export function SyncDialog({ held, onClose, onEntriesChanged, onOpenRotation }: {
  held: HeldSlots;
  onClose: () => void;
  onEntriesChanged: () => void;
  onOpenRotation: () => void;
}) {
  const { info, notify, handleError, refreshInfo, trackRekey } = useApp();
  const { t } = useI18n();
  const [view, setView] = useState<View>("main");
  const [details, setDetails] = useState<SyncDetails | null>(null);
  const [busy, setBusy] = useState(false);
  const [dirty, setDirty] = useState(false);
  const [chosen, setChosen] = useState<HeldSlot | null>(null);
  const [removing, setRemoving] = useState<SyncDevice | null>(null);
  const [ignoring, setIgnoring] = useState<PausingFile | null>(null);
  const [rekeyStep, setRekeyStep] = useState<OtherRekeyStep>("form");
  const [changes, setChanges] = useState(0);
  const syncs = info.sync != null;

  /** The latest load after a sync; another number voids the answer of one under way. */
  const reloads = useRef(0);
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
      reloads.current++;
    };
  }, [syncs, changes, handleError]);
  // Once more after the sync that the user asked for: it may have found the folder otherwise. Never by itself, which would
  // count as activity and put the automatic lock off.
  const asked = useRef<{ complete: string | null; problem: string | null; until: number } | null>(null);
  const { state: syncState, complete = null, problem = null } = info.sync ?? {};
  const lastProblem = useRef(problem);
  const toldPause = useRef(false);
  useEffect(() => {
    // Now there is something to decide. Once while the dialog is open, however often a folder comes and goes.
    const pauses = problem === "OTHER_KEY" && lastProblem.current !== problem && !toldPause.current;
    if (pauses) toldPause.current = true;
    lastProblem.current = problem;
    const before = asked.current;
    if (!pauses) {
      if (before === null || syncState === "SYNCING" || (before.complete === complete && before.problem === problem)) return;
      asked.current = null;
      if (Date.now() > before.until) return;
    }
    const mine = ++reloads.current; // not ended by the next look at the state, which may come before the answer
    api.syncDetails().then(
      (d) => {
        if (reloads.current === mine) setDetails(d);
      },
      (err: unknown) => {
        // what is shown stays; only a lock or an app that is gone matters to whoever types here
        if (reloads.current === mine && (isFatal(err) || (err instanceof ApiError && err.kind === "locked"))) handleError(err);
      },
    );
  }, [syncState, complete, problem, handleError]);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;

  const back = useCallback(() => {
    setView("main");
    setChosen(null);
    setRemoving(null);
    setIgnoring(null);
    setBusy(false);
    setDirty(false);
  }, []);

  const changed = async (text: string) => {
    notify(text, "success");
    setDirty(false);
    await refreshInfo(); // whether it syncs is another answer now, so the details are asked for
  };

  /** The summary of a take-over was read: the lock screen need not say it again. */
  const close = () => {
    if (view === "rekey" && rekeyStep === "done") trackRekey(info.vault.name, { kind: "over" });
    onClose();
  };

  const title = view === "leave" ? t("sync.leave.title") : view === "decide" ? t("sync.held.title") : view === "remove" ? t("sync.remove.title") : view === "ignore" ? t("sync.ignore.title") : view === "rekey" ? t(REKEY_TITLES[rekeyStep]) : t("sync.title");
  return (
    <Dialog title={title} onClose={close} busy={busy} dirty={dirty} viewKey={view === "rekey" ? `rekey-${rekeyStep}` : `${view}${details === null ? "" : syncs ? "-on" : "-off"}`}>
      {view === "leave" ? (
        <LeaveView held={held.list.length} unread={held.failed} onBack={back} onBusyChange={setBusy} onLeft={async () => {
          back();
          await changed(t("sync.leave.done"));
        }} />
      ) : view === "decide" && chosen !== null ? (
        <DecideView key={chosen.token} change={chosen} onBack={back} onBusyChange={setBusy} onDirtyChange={setDirty} onRefused={held.reload} onDone={async (text) => {
          notify(text, "success");
          await refreshInfo();
          back();
        }} />
      ) : view === "remove" && removing !== null ? (
        <RemoveView device={removing} onRefused={() => setChanges((n) => n + 1)} onBack={back} onBusyChange={setBusy} onDirtyChange={setDirty} onDone={async () => {
          notify(t("sync.remove.done"), "success");
          setChanges((n) => n + 1); // the list of computers is another one
          back();
          await refreshInfo();
        }} />
      ) : view === "ignore" && ignoring !== null ? (
        <IgnoreView file={ignoring} onBack={back} onBusyChange={setBusy} onDone={async () => {
          setChanges((n) => n + 1); // the list is another one, whatever became of it
          back();
          await refreshInfo();
        }} />
      ) : view === "rekey" ? (
        <OtherRekeyView
          step={rekeyStep}
          onStep={setRekeyStep}
          onBack={() => {
            setChanges((n) => n + 1);
            back();
          }}
          onClose={close}
          onBusyChange={setBusy}
          onDirtyChange={setDirty}
          onVaultChanged={() => {
            onEntriesChanged();
            void refreshInfo();
          }}
          onOpenRotation={() => {
            close();
            onOpenRotation();
          }}
        />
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
          onAsked={() => {
            asked.current = { complete, problem, until: Date.now() + ASKED_MS };
          }}
          onLeave={() => setView("leave")}
          onDecide={(change) => {
            setChosen(change);
            setView("decide");
          }}
          onRemove={(device) => {
            setRemoving(device);
            setView("remove");
          }}
          onIgnore={(file) => {
            setIgnoring(file);
            setView("ignore");
          }}
          onRekey={() => {
            setRekeyStep("form");
            setView("rekey");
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

function Status({ sync, details, held: { list: held, devices: newDevices, failed, reload }, onAsked, onLeave, onDecide, onRemove, onIgnore, onRekey }: {
  sync: SyncInfo;
  details: SyncDetails;
  held: HeldSlots;
  onAsked: () => void;
  onLeave: () => void;
  onDecide: (change: HeldSlot) => void;
  onRemove: (device: SyncDevice) => void;
  onIgnore: (file: PausingFile) => void;
  onRekey: () => void;
}) {
  const { info, notify, handleError, refreshInfo } = useApp();
  const { t } = useI18n();
  const ro = useReadOnlyControl();
  // removed elsewhere or half left: nothing can be decided here, whatever the list says
  const stopped = sync.problem === "REMOVED" || sync.problem === "LEAVING";
  const decidable = !stopped && info.readOnly === null;
  const first = decidable ? held.find((change) => change.possible || change.conflict) : undefined;
  // What the list lacks is asked for when the dialog opens.
  const failedAtOpen = useRef(failed);
  useEffect(() => {
    if (failedAtOpen.current) reload();
  }, [reload]);
  const [asking, setAsking] = useState(false);
  const now = async () => {
    if (asking) return;
    setAsking(true);
    try {
      onAsked();
      await api.syncNow();
      notify(t("sync.status.nowDone"), "info");
      await refreshInfo();
    } catch (err) {
      handleError(err);
    } finally {
      setAsking(false);
    }
  };
  const nowButton = useRef<HTMLButtonElement>(null);
  const [marking, setMarking] = useState(false);
  const seen = async (device: NewDevice) => {
    if (marking) return;
    setMarking(true);
    try {
      await api.seenDevices([device.id]);
      nowButton.current?.focus(); // the button that was pressed goes
      await refreshInfo(); // the number in it changed, so the list is asked for again
    } catch (err) {
      handleError(err);
    } finally {
      setMarking(false);
    }
  };
  const rekeyButton = (
    <div className="dialog-actions">
      <button type="button" className="button button-sm" onClick={onRekey} disabled={info.readOnly !== null} title={writeTitle(info)} {...ro.a11y}>
        {t("sync.rekey.open")}
      </button>
    </div>
  );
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
        <button type="button" className="button button-primary" ref={nowButton} onClick={() => void now()} aria-disabled={asking || undefined} data-autofocus={first === undefined || undefined}>
          {t("sync.status.now")}
        </button>
      </div>
      {details.pausing.length > 0 && !stopped ? (
        <div className="security-section">
          <h3>
            <AlertIcon className="icon-inline" /> {t("sync.ignore.heading")}
          </h3>
          <p className="small">{t("sync.ignore.lead")}</p>
          <p className="warning small">
            <AlertIcon /> <span>{t("sync.ignore.reKeyed")}</span>
          </p>
          {rekeyButton}
          <ul className="device-slots">
            {details.pausing.map((file) => (
              <li key={file.id}>
                <div>
                  <strong className="mono"><bdi>{printable(file.file, MAX_FILE)}</bdi></strong>
                  {file.device !== null ? (
                    <div className="small muted">
                      <bdi>{t("sync.ignore.named", { name: deviceName(details.devices.find((d) => d.id === file.device)?.label ?? null, file.device) })}</bdi>
                    </div>
                  ) : null}
                </div>
                <button type="button" className="button button-sm" onClick={() => onIgnore(file)} aria-label={t("sync.ignore.openLabel", { file: printable(file.file, MAX_FILE) })}>
                  {t("sync.ignore.open")}
                </button>
              </li>
            ))}
          </ul>
        </div>
      ) : null}
      {failed ? (
        <div className="security-section" role="alert">
          <p className="warning small">
            <AlertIcon /> <span>{t("sync.held.failed")}</span>
          </p>
          <div className="dialog-actions">
            <button type="button" className="button button-sm" onClick={reload}>
              {t("sync.held.retry")}
            </button>
          </div>
        </div>
      ) : null}
      {newDevices.length > 0 ? (
        <div className="security-section">
          <h3>
            <AlertIcon className="icon-inline" /> {t("sync.new.heading")}
          </h3>
          <p className="small">{t("sync.new.lead")}</p>
          <ul className="device-slots">
            {newDevices.map((device) => (
              <li key={device.id}>
                <div>
                  <strong><bdi>{deviceName(device.label, device.id)}</bdi></strong>
                  <div className="small muted">
                    {device.removed !== null ? t("sync.new.removed", { date: formatDate(device.removed) }) : device.added !== null ? t("sync.status.added", { date: formatDate(device.added) }) : null}
                    {" · "}<span className="mono">{printable(device.id, 8)}</span>
                  </div>
                  {device.label !== null && details.devices.some((d) => d.id !== device.id && sameName(d.label, device.label)) ? <p className="small">{t("sync.new.sameName")}</p> : null}
                </div>
                <button
                  type="button"
                  className="button button-sm"
                  onClick={() => void seen(device)}
                  aria-disabled={marking || undefined}
                  aria-label={t("sync.new.mineLabel", { name: deviceName(device.label, device.id), id: printable(device.id, 8) })}
                >
                  {t("sync.new.mine")}
                </button>
              </li>
            ))}
          </ul>
          <p className="warning small">
            <AlertIcon /> <span>{t("sync.new.notMine")}</span>
          </p>
        </div>
      ) : null}
      {held.length > 0 ? (
        <div className="security-section">
          <h3>
            <AlertIcon className="icon-inline" /> {t("sync.held.heading")}
          </h3>
          <p className="small">{t("sync.held.lead")}</p>
          {ro.reason}
          <ul className="device-slots">
            {held.map((change) => (
              <li key={change.token}>
                <div>
                  <strong><bdi>{changeText(change)}</bdi></strong>
                  <Sources change={change} />
                  {!change.possible ? <p className="small">{t("sync.held.notPossible")}</p> : null}
                </div>
                {change.possible || change.conflict ? (
                  <button
                    type="button"
                    className="button button-sm"
                    onClick={() => onDecide(change)}
                    disabled={!decidable}
                    title={writeTitle(info)}
                    {...ro.a11y}
                    aria-label={t("sync.held.decideLabel", { change: changeText(change) })}
                    data-autofocus={change === first || undefined}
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
                  <strong><bdi>{deviceName(device.label, device.id)}</bdi></strong>
                  <div className="small muted">
                    {device.self ? `${t("sync.status.self")} · ` : ""}
                    {t("sync.status.added", { date: formatDate(device.added) })}
                    {" · "}<span className="mono">{printable(device.id, 8)}</span>
                  </div>
                  {device.self ? null : <Standing device={device} />}
                </div>
                {device.self || stopped ? null : (
                  <button
                    type="button"
                    className="button button-sm"
                    onClick={() => onRemove(device)}
                    disabled={info.readOnly !== null}
                    title={writeTitle(info)}
                    {...ro.a11y}
                    aria-label={t("sync.remove.openLabel", { name: deviceName(device.label, device.id), id: printable(device.id, 8) })}
                  >
                    {t("sync.remove.open")}
                  </button>
                )}
              </li>
            ))}
          </ul>
          {details.otherKey && details.pausing.length === 0 ? (
            <p className="warning small">
              <AlertIcon /> <span>{t("sync.status.otherKey")}</span>
            </p>
          ) : null}
          {details.pausing.length === 0 && !stopped && (details.otherKey || details.devices.some((d) => d.file === "OTHER_KEY")) ? rekeyButton : null}
        </div>
      ) : null}
      {details.brought.length > 0 ? (
        <div className="security-section">
          <h3>{t("sync.brought.heading")}</h3>
          <p className="small">{t("sync.brought.lead")}</p>
          <ul className="sync-brought small">
            {details.brought.map((brought, i) => (
              <li key={i}>
                {broughtText(brought)} <span className="muted"><bdi>{broughtFrom(brought)}</bdi></span>
              </li>
            ))}
          </ul>
        </div>
      ) : null}
    </div>
  );
}

/** When the latest state of another computer was made, and what is wrong with its file. The name of a file can be forged. */
function Standing({ device }: { device: SyncDevice }) {
  const { t } = useI18n();
  const now = Date.now();
  const heard = device.heard === null ? NaN : Math.min(new Date(device.heard).getTime(), now);
  const known = !Number.isNaN(heard);
  // Right after an unlock nobody has looked into the folder yet. By the same answer as the time: the state polled since may be newer.
  const silent = device.file !== null && now - (known ? heard : new Date(device.added).getTime()) > SILENT_MS;
  const file = device.file === null || device.file === "TAKEN_IN" ? null : t(textOf(FILES, device.file, "REFUSED") as (typeof FILES)["MISSING"]);
  return (
    <>
      <div className="small muted">{known ? t("sync.status.heard", { time: when(new Date(heard).toISOString()) }) : t("sync.status.notHeard")}</div>
      {file !== null ? <p className="small sync-file">{file}</p> : null}
      {silent ? (
        <p className="warning small sync-file">
          <AlertIcon /> <span>{t(known ? "sync.status.silent" : "sync.status.neverHeard")}</span>
        </p>
      ) : null}
    </>
  );
}

function broughtText({ added, updated, removed, copies, settings }: SyncBrought): string {
  const parts = ([["sync.brought.added", added], ["sync.brought.updated", updated], ["sync.brought.removed", removed], ["sync.brought.copies", copies]] as const)
    .flatMap(([key, number]) => (number > 0 ? [translate(key, { number })] : []));
  return [...parts, ...(settings.length > 0 ? [translate("sync.brought.settings")] : [])].join(", ");
}

function broughtFrom({ at, from }: SyncBrought): string {
  const time = when(at);
  return from.length === 0 ? translate("sync.brought.fromUnknown", { time }) : translate("sync.brought.from", { time, devices: formatList(from.map((f) => deviceName(f.label, f.id))) });
}

function IgnoreView({ file, onBack, onBusyChange, onDone }: {
  file: PausingFile;
  onBack: () => void;
  onBusyChange: (busy: boolean) => void;
  onDone: () => Promise<void>;
}) {
  const { notify, handleError } = useApp();
  const { t } = useI18n();
  const [busy, setBusyState] = useState(false);
  const setBusy = (value: boolean) => {
    setBusyState(value);
    onBusyChange(value);
  };
  const ignore = async () => {
    setBusy(true);
    try {
      const result = await api.ignoreSyncFile(file.id);
      setBusy(false);
      if (result === "RUNNING") notify(t("sync.ignore.running"), "info");
      if (result === "GONE") notify(t("sync.ignore.gone"), "info");
      await onDone();
    } catch (err) {
      setBusy(false);
      handleError(err);
    }
  };
  return (
    <>
      <p className="small mono sync-path"><bdi>{printable(file.file, MAX_FILE)}</bdi></p>
      <p className="small dialog-lead">{t("sync.ignore.text")}</p>
      <p className="warning small">
        <AlertIcon /> <span>{t("sync.ignore.warning")}</span>
      </p>
      <div className="dialog-actions">
        <button type="button" className="button" onClick={onBack} disabled={busy} data-autofocus>
          {t("common.back")}
        </button>
        <button type="button" className="button button-danger" onClick={() => void ignore()} disabled={busy}>
          {busy ? <span className="spinner" aria-hidden="true" /> : null}
          {t("sync.ignore.confirm")}
        </button>
      </div>
    </>
  );
}

function LeaveView({ held, unread, onBack, onBusyChange, onLeft }: {
  held: number;
  unread: boolean;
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
      {unread ? (
        <p className="warning small">
          <AlertIcon /> <span>{t("sync.leave.unread")}</span>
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

/** Removes another computer for good, with the master passphrase; "anyway" only after the app said what may be missing. */
function RemoveView({ device, onRefused, onBack, onBusyChange, onDirtyChange, onDone }: {
  device: SyncDevice;
  /** The list of computers may be another one by now. */
  onRefused: () => void;
  onBack: () => void;
  onBusyChange: (busy: boolean) => void;
  onDirtyChange: (dirty: boolean) => void;
  onDone: () => Promise<void>;
}) {
  const { handleError, refreshInfo } = useApp();
  const { t } = useI18n();
  const passphrase = useRef<HTMLInputElement>(null);
  const keyFile = useReEntryKeyFile();
  const [busy, setBusyState] = useState(false);
  const [incomplete, setIncomplete] = useState(false);
  const [error, setError] = useState<{ field: "passphrase" | "keyFile" | null; message: string } | null>(null);
  const setBusy = (value: boolean) => {
    setBusyState(value);
    onBusyChange(value);
  };
  const fail = (field: "passphrase" | "keyFile" | null, message: string) => {
    setError({ field, message });
    const input = field === "keyFile" ? keyFile.inputRef : passphrase;
    window.setTimeout(() => input.current?.focus(), 0);
  };
  const clear = () => {
    if (passphrase.current) passphrase.current.value = "";
    onDirtyChange(false);
  };
  const remove = async (anyway: boolean) => {
    if (busy) return;
    const typed = passphrase.current?.value ?? "";
    if (typed === "") return fail("passphrase", t("security.error.enterCurrentMaster"));
    setBusy(true);
    setError(null);
    let bytes: Uint8Array | null = null;
    try {
      const read = await keyFile.read();
      if (!read.ok) {
        setBusy(false);
        return fail("keyFile", read.message);
      }
      bytes = read.bytes;
      await api.removeSyncDevice({ master: typed, keyFile: bytes }, device.id, anyway);
      clear();
      setBusy(false);
      await onDone();
    } catch (err) {
      setBusy(false);
      const failure = unlockFailure(err);
      clear();
      if (failure === "wrongMaster") fail("passphrase", t("security.error.wrongMaster"));
      else if (failure !== null) {
        keyFile.force();
        fail("keyFile", UNLOCK_FAILURE_MESSAGES[failure]);
      } else if (err instanceof ApiError && err.kind === "invalid") {
        setIncomplete(hasReason(err, "SYNC_DEVICE_REFUSED") && err.data.problem === "NOT_SYNCED");
        fail(null, err.message);
        onRefused();
        void refreshInfo();
      } else handleError(err);
    } finally {
      bytes?.fill(0);
    }
  };
  return (
    <form
      noValidate
      className="form sync-view"
      aria-busy={busy}
      onSubmit={(e) => {
        e.preventDefault();
        void remove(false);
      }}
    >
      <p className="small dialog-lead"><bdi>{t("sync.remove.text", { name: deviceName(device.label, device.id) })}</bdi></p>
      <p className="warning small">
        <AlertIcon /> <span>{t("sync.remove.lost")}</span>
      </p>
      <PassphraseInput
        label={t("sync.held.currentMaster")}
        inputRef={passphrase}
        disabled={busy}
        autoFocus
        invalid={error?.field === "passphrase"}
        onInput={() => {
          onDirtyChange((passphrase.current?.value ?? "") !== "");
          if (error?.field === "passphrase") setError(null);
        }}
      />
      {keyFile.needed ? (
        <KeyFilePicker inputRef={keyFile.inputRef} disabled={busy} invalid={error?.field === "keyFile"} onChange={() => setError(null)} />
      ) : null}
      <FormError message={error?.message ?? null} />
      <div className="dialog-actions">
        <button type="button" className="button" onClick={onBack} disabled={busy}>
          {t("common.back")}
        </button>
        {incomplete ? (
          <button type="button" className="button button-danger" onClick={() => void remove(true)} disabled={busy}>
            {t("sync.remove.anyway")}
          </button>
        ) : null}
        <button type="submit" className="button button-primary" disabled={busy}>
          {busy ? <span className="spinner" aria-hidden="true" /> : null}
          {t("sync.remove.confirm")}
        </button>
      </div>
    </form>
  );
}

/**
 * "Was this you?" about one change. A new master passphrase is typed; everything else needs the one of this computer. In a
 * conflict the user first says which side stays: nothing is the default, so that no key press decides it.
 */
function DecideView({ change, onBack, onBusyChange, onDirtyChange, onRefused, onDone }: {
  change: HeldSlot;
  onBack: () => void;
  onBusyChange: (busy: boolean) => void;
  onDirtyChange: (dirty: boolean) => void;
  /** Something went wrong: the list may be another one by now. */
  onRefused: () => void;
  onDone: (text: string) => Promise<void>;
}) {
  const { info, handleError, refreshInfo, trackRekey } = useApp();
  const { t } = useI18n();
  const isNewMaster = change.added && change.slot.kind === "master";
  const [side, setSide] = useState<"other" | "own" | null>(change.conflict ? null : "other");
  const typesNew = isNewMaster && side === "other";
  const sides = useId();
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

  const send = async () => {
    if (busy) return;
    if (side === null) return fail(null, t("sync.held.choose"));
    if (side === "other" && !change.possible) return; // not offered
    const keep = side === "own";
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
      if (typesNew) {
        await api.takeOverMaster(change.token, bytes, typed);
        trackRekey(info.vault.name, { kind: "over" }); // what the lock screen was to say of the passphrase is outdated
      }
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
        void refreshInfo();
        onRefused();
      } else {
        clear();
        handleError(err);
        onRefused();
      }
    } finally {
      bytes?.fill(0);
    }
  };

  const choose = (next: "other" | "own") => {
    clear();
    setError(null);
    setSide(next);
  };

  const text = change.slot.kind === "recovery" && change.added ? "sync.held.recoveryText" : change.added ? "sync.held.addedText" : "sync.held.removedText";
  return (
    <form
      noValidate
      className="form sync-view"
      aria-busy={busy}
      onSubmit={(e) => {
        e.preventDefault();
        void send();
      }}
    >
      <p className="dialog-lead">
        <strong><bdi>{changeText(change)}</bdi></strong>
      </p>
      <Sources change={change} />
      <p className="small muted">{t("sync.held.claims")}</p>
      {change.conflict ? <p className="small">{t(change.slot.kind === "master" ? "sync.held.conflict.master" : "sync.held.conflict.recovery")}</p> : null}
      {change.conflict ? (
        <fieldset className="choice" disabled={busy}>
          <legend>{t("sync.held.choose")}</legend>
          {change.possible ? (
            <label className="choice-option">
              <input type="radio" name={sides} checked={side === "other"} onChange={() => choose("other")} data-autofocus />
              <span>{t("sync.held.takeOther")}</span>
            </label>
          ) : null}
          <label className="choice-option">
            <input type="radio" name={sides} checked={side === "own"} onChange={() => choose("own")} data-autofocus={!change.possible || undefined} />
            <span>{t("sync.held.keep")}</span>
          </label>
        </fieldset>
      ) : null}
      {side === "other" ? <p className="small">{t(isNewMaster ? "sync.held.masterText" : text)}</p> : null}
      {change.needsKeyFile && side === "other" ? <p className="small">{t("sync.held.needsKeyFile")}</p> : null}
      {change.dropsKeyFile && side !== "own" ? (
        <p className="warning small">
          <AlertIcon /> <span>{t("sync.held.dropsKeyFile")}</span>
        </p>
      ) : null}
      <p className="warning small">
        <AlertIcon /> <span>{t("sync.held.notYou")}</span>
      </p>
      {side === null ? null : <PassphraseInput
        key={typesNew ? "new" : "own"}
        label={t(typesNew ? "sync.held.newMaster" : "sync.held.currentMaster")}
        inputRef={passphrase}
        disabled={busy}
        autoFocus={!change.conflict}
        invalid={error?.field === "passphrase"}
        onInput={() => {
          onDirtyChange((passphrase.current?.value ?? "") !== "");
          if (error?.field === "passphrase") setError(null);
        }}
      />}
      {typesNew && change.needsKeyFile ? (
        <KeyFilePicker
          label={t("sync.held.newKeyFile")}
          hint={t("sync.held.newKeyFileHint")}
          inputRef={newKeyFile}
          disabled={busy}
          invalid={error?.field === "keyFile"}
          onChange={() => setError(null)}
        />
      ) : side !== null && !typesNew && ownKeyFile.needed ? (
        <KeyFilePicker inputRef={ownKeyFile.inputRef} disabled={busy} invalid={error?.field === "keyFile"} onChange={() => setError(null)} />
      ) : null}
      <FormError message={error?.message ?? null} />
      <div className="dialog-actions">
        <button type="button" className="button" onClick={onBack} disabled={busy}>
          {t("common.back")}
        </button>
        <button type="submit" className="button button-primary" disabled={busy}>
          {busy ? <span className="spinner" aria-hidden="true" /> : null}
          {t(!change.conflict ? "sync.held.take" : side === "own" ? "sync.held.keepSubmit" : side === "other" ? "sync.held.takeSubmit" : "common.continue")}
        </button>
      </div>
    </form>
  );
}
