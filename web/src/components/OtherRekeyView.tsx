import { useEffect, useId, useRef, useState, type ReactNode } from "react";
import { api, ApiError, hasReason, UNLOCK_FAILURE_MESSAGES, unlockFailure } from "../api/client";
import type { Entry, FoundRekey, RekeyAnswer, TakenRekey } from "../api/types";
import { useApp, type AppServices, type WatchedRekey } from "../context";
import { t as translate, useI18n } from "../i18n";
import { readKeyFileInput } from "../lib/keyFileInput";
import { isOutcome } from "../lib/rekeyRecord";
import { slowOutcome } from "../lib/slowRequest";
import { printable } from "../lib/text";
import { Dialog } from "./Dialog";
import { FormError } from "./EntryDialogs";
import { AlertIcon } from "./Icons";
import { KeyFilePicker, useReEntryKeyFile } from "./KeyFilePicker";
import { PassphraseInput } from "./PassphraseInput";
import { deviceName, when } from "./SyncDialog";

export type OtherRekeyStep = "form" | "found" | "done";

type Field = "theirs" | "theirKeyFile" | "ownKeyFile" | "own" | null;

const MAX_FILE = 80;
/** Refusals after which what was shown counts no more: it has to be looked at again. */
const LOOK_AGAIN = ["SYNC_REKEY_REFUSED", "SYNC_SETUP_REFUSED", "SYNC_OFF"];

/**
 * Another computer re-keyed this synced vault (docs/API.md, /api/sync/rekey/…; concept folder-sync 7.2, 7.3): looks at that re-key with
 * the master passphrase chosen for it, shows what its file says with every doubt, and then takes it over or keeps this computer's own
 * one. The form stays mounted (hidden) with that passphrase, since the decision sends it again.
 *
 * A decision goes on without this view, also after a lock, since the vault may have been written by then: whoever locked the app has to
 * learn that another master passphrase opens it now. So the app follows it (trackRekey) and tells its outcome if this view is gone.
 */
export function OtherRekeyView({ step, onStep, onBack, onClose, onBusyChange, onDirtyChange, onVaultChanged, onOpenRotation }: {
  step: OtherRekeyStep;
  onStep: (step: OtherRekeyStep) => void;
  /** Back to the list of files, which may be another one by now. */
  onBack: () => void;
  onClose: () => void;
  onBusyChange: (busy: boolean) => void;
  onDirtyChange: (dirty: boolean) => void;
  /** The entries and the sync are others now. */
  onVaultChanged: () => void;
  onOpenRotation: () => void;
}) {
  const { info, notify, handleError, lock, refreshInfo, reload, trackRekey, waitForRekey } = useApp();
  const { t } = useI18n();
  const vault = info.vault.name;
  const id = useId();
  const theirs = useRef<HTMLInputElement>(null);
  const theirKeyFile = useRef<HTMLInputElement>(null);
  const ownKeyFile = useReEntryKeyFile();
  const own = useRef<HTMLInputElement>(null);
  const [file, setFile] = useState("");
  const [busy, setBusyState] = useState<"look" | "take" | "keep" | null>(null);
  const [error, setError] = useState<{ field: Field; message: string } | null>(null);
  const [found, setFound] = useState<FoundRekey | null>(null);
  const [decision, setDecision] = useState<"take" | "keep" | null>(null);
  const [sure, setSure] = useState(false);
  const [taken, setTaken] = useState<TakenRekey | null>(null);
  const gone = useRef(false);
  useEffect(() => {
    gone.current = false;
    return () => {
      gone.current = true;
    };
  }, []);
  const cancel = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    if (busy !== null) cancel.current?.focus(); // what had the focus is disabled now
  }, [busy]);

  const setBusy = (value: typeof busy) => {
    setBusyState(value);
    onBusyChange(value !== null);
  };
  const clear = (input: { current: HTMLInputElement | null }) => {
    if (input.current) input.current.value = "";
  };
  const typed = () => onDirtyChange((theirs.current?.value ?? "") !== "" || (own.current?.value ?? "") !== "");
  const fail = (field: Field, message: string) => {
    setError({ field, message });
    const input = { theirs, theirKeyFile, ownKeyFile: ownKeyFile.inputRef, own }[field ?? "own"];
    if (field !== null) window.setTimeout(() => input.current?.focus(), 0);
  };
  const backToForm = () => {
    setFound(null);
    setError(null);
    onStep("form");
  };

  /** The key files of both master passphrases; null if one of them is none, which the form then says. */
  const readKeyFiles = async (): Promise<{ theirs: Uint8Array | null; own: Uint8Array | null } | null> => {
    const mine = await ownKeyFile.read();
    const other = await readKeyFileInput(theirKeyFile.current);
    if (mine.ok && other !== "invalid") return { theirs: other === "missing" ? null : other, own: mine.bytes };
    if (mine.ok) mine.bytes?.fill(0);
    if (other instanceof Uint8Array) other.fill(0);
    backToForm();
    fail(mine.ok ? "theirKeyFile" : "ownKeyFile", mine.ok ? t("auth.keyFile.notAKeyFile") : mine.message);
    return null;
  };

  /** What an error says, in the step that it is about. */
  const failed = (err: unknown, deciding: boolean) => {
    const failure = unlockFailure(err);
    const data = err instanceof ApiError ? err.data : {};
    if (failure !== null && deciding && data.of !== "rekey") {
      if (failure === "wrongMaster") {
        clear(own);
        fail("own", t("security.error.wrongMaster"));
        return;
      }
      ownKeyFile.force(); // its field is in the form
      backToForm();
      fail("ownKeyFile", UNLOCK_FAILURE_MESSAGES[failure]);
      return;
    }
    if (failure !== null) {
      backToForm();
      if (failure === "wrongMaster") {
        clear(theirs);
        fail("theirs", t("sync.rekey.wrongMaster"));
      } else fail("theirKeyFile", UNLOCK_FAILURE_MESSAGES[failure]);
      return;
    }
    if (!(err instanceof ApiError) || err.kind !== "invalid") {
      handleError(err);
      return;
    }
    void refreshInfo(); // also leaves for the lock screen
    if (hasReason(err, "VAULT_STATE")) {
      notify(t("sync.rekey.ended"), "info");
      return;
    }
    if (is404(err)) { // another tab looks at it
      backToForm();
      fail(null, t("sync.rekey.noAnswer"));
      return;
    }
    if (err.reason === "MERGE_REFUSED" && typeof data.title === "string") {
      fail(null, inTheWay(data.title)); // the server's reason is about conflict copies elsewhere
      return;
    }
    if (LOOK_AGAIN.includes(err.reason ?? "")) backToForm();
    if (data.problem === "FORMER_MASTER") clear(theirs);
    if (data.problem === "FORMER_KEY_FILE_NEEDED") {
      ownKeyFile.force();
      fail("ownKeyFile", err.message);
    } else fail(null, err.message);
  };

  const look = async () => {
    if (busy !== null) return;
    const master = theirs.current?.value ?? "";
    if (master === "") return fail("theirs", t("sync.rekey.masterMissing"));
    setBusy("look");
    setError(null);
    let files: Awaited<ReturnType<typeof readKeyFiles>> = null;
    try {
      files = await readKeyFiles();
      if (files === null) return;
      const first = await api.previewRekey(file.trim(), files.theirs, files.own, master);
      const answer = await slowOutcome(first, () => api.rekeyResult(first.job), () => gone.current, handleError);
      if (answer === null || answer.found === null) return;
      setFound(answer.found);
      setDecision(answer.found.concurrent || answer.found.givenUp ? null : "take");
      setSure(false);
      onStep("found");
    } catch (err) {
      if (gone.current) return;
      if (err instanceof ApiError && err.kind === "network" && err.sent) {
        handleError(err); // finds out whether the app is gone
        fail(null, t("sync.rekey.noAnswer"));
      } else failed(err, false);
    } finally {
      files?.theirs?.fill(0);
      files?.own?.fill(0);
      if (!gone.current) setBusy(null);
    }
  };

  /** Nobody knows whether the decision was carried out: everything is loaded again, and the user is told what may be. */
  const unknown = async (side: "take" | "keep") => {
    tellUnknown(vault, side, { trackRekey, notify });
    if (!gone.current) {
      onDirtyChange(false);
      onVaultChanged();
      onBack();
    }
    await reload();
  };

  /** What a decision led to, while this view is there. */
  const decided = async ({ result, taken: outcome }: RekeyAnswer) => {
    onDirtyChange(false);
    if (result === "KEPT") {
      trackRekey(vault, { kind: "over" });
      notify(t("sync.rekey.kept"), "success");
      onBack();
      await refreshInfo();
      return;
    }
    trackRekey(vault, { kind: "changed", changed: "taken" }); // until the summary is closed: a lock may come before it is read
    if (outcome === null) {
      await reload(); // it is locked
      return;
    }
    setTaken(outcome);
    onStep("done");
    onVaultChanged();
  };

  const decide = async () => {
    if (busy !== null || found === null) return;
    if (decision === null) return fail(null, t("sync.rekey.chooseMissing"));
    if (found.formerUnknown && !sure) return fail(null, t("sync.rekey.sureMissing"));
    const ownMaster = own.current?.value ?? "";
    if (ownMaster === "") return fail("own", t("security.error.enterCurrentMaster"));
    const master = theirs.current?.value ?? "";
    setBusy(decision);
    setError(null);
    let files: Awaited<ReturnType<typeof readKeyFiles>> = null;
    try {
      files = await readKeyFiles();
      if (files === null) return;
      trackRekey(vault, { kind: "sent", decision });
      let asked = false;
      try {
        const first = await api.decideRekey(decision, { master: ownMaster, keyFile: files.own }, found.id, files.theirs, master);
        asked = true;
        trackRekey(vault, { kind: "running", job: first.job });
        const answer = gone.current ? null : await slowOutcome(first, () => api.rekeyResult(first.job), () => gone.current, handleError);
        clear(theirs);
        clear(own);
        if (answer === null) waitForRekey({ vault, decision, first, known: false });
        else await decided(answer);
      } catch (err) {
        if (isOutcome(err, asked)) {
          trackRekey(vault, { kind: "over" });
          if (gone.current) lateFailure(err, { notify, handleError });
          else failed(err, true);
          return;
        }
        clear(theirs);
        clear(own);
        if (!is404(err)) handleError(err); // finds out whether the app is gone
        await unknown(decision);
      }
    } finally {
      files?.theirs?.fill(0);
      files?.own?.fill(0);
      if (!gone.current) setBusy(null);
    }
  };

  const running = busy === null ? null : (
    <div role="status" className="small">
      <p>
        <span className="spinner" aria-hidden="true" /> {t(busy === "look" ? "sync.rekey.looking" : busy === "take" ? "sync.rekey.taking" : "sync.rekey.keeping")}
      </p>
      <p className="muted">{t(busy === "take" ? "sync.rekey.cancelTake" : "sync.join.cancelHint")}</p>
    </div>
  );
  /** A lock ends whatever waits for the folder; the app then shows the lock screen instead of this. */
  const cancelButton = busy === null ? null : (
    <button ref={cancel} type="button" className="button" onClick={() => void lock("manual")}>
      {t("sync.join.cancel")}
    </button>
  );
  const message = <FormError message={error?.message ?? null} />;

  return (
    <>
      <form
        noValidate
        className="form sync-view"
        hidden={step !== "form"}
        aria-busy={busy !== null}
        onSubmit={(e) => {
          e.preventDefault();
          void look();
        }}
      >
        <p className="small dialog-lead">{t("sync.rekey.lead")}</p>
        <PassphraseInput
          label={t("sync.rekey.master")}
          inputRef={theirs}
          disabled={busy !== null}
          autoFocus={step === "form"}
          describedBy={`${id}-master-hint`}
          invalid={error?.field === "theirs"}
          onInput={() => {
            typed();
            if (error?.field === "theirs") setError(null);
          }}
        />
        <p id={`${id}-master-hint`} className="field-hint">
          {t("sync.rekey.masterHint")}
        </p>
        <KeyFilePicker
          label={t("sync.rekey.keyFile")}
          hint={t("sync.rekey.keyFileHint")}
          inputRef={theirKeyFile}
          disabled={busy !== null}
          invalid={error?.field === "theirKeyFile"}
          onChange={() => setError(null)}
        />
        {ownKeyFile.needed ? (
          <KeyFilePicker
            label={t("sync.rekey.ownKeyFile")}
            hint={t("sync.rekey.ownKeyFileHint")}
            inputRef={ownKeyFile.inputRef}
            disabled={busy !== null}
            invalid={error?.field === "ownKeyFile"}
            onChange={() => setError(null)}
          />
        ) : null}
        <div className="field">
          <label htmlFor={`${id}-file`}>{t("sync.rekey.file")}</label>
          <input
            id={`${id}-file`}
            className="input input-mono"
            value={file}
            disabled={busy !== null}
            autoComplete="off"
            autoCapitalize="off"
            spellCheck={false}
            aria-describedby={`${id}-file-hint`}
            onChange={(e) => {
              setFile(e.target.value);
              setError(null);
            }}
          />
          <p id={`${id}-file-hint`} className="field-hint">
            {t("sync.join.fileHint")}
          </p>
        </div>
        {step === "form" ? message : null}
        {step === "form" ? running : null}
        <div className="dialog-actions">
          {step === "form" && cancelButton !== null ? cancelButton : (
            <button type="button" className="button" onClick={onBack}>
              {t("common.back")}
            </button>
          )}
          <button type="submit" className="button button-primary" disabled={busy !== null}>
            {t("sync.rekey.look")}
          </button>
        </div>
      </form>
      {step === "found" && found !== null ? (
        <form
          noValidate
          className="form sync-view"
          aria-busy={busy !== null}
          onSubmit={(e) => {
            e.preventDefault();
            void decide();
          }}
        >
          <Found found={found} />
          {found.concurrent || found.givenUp ? (
            <fieldset className="choice" disabled={busy !== null}>
              <legend>{t("sync.rekey.choose")}</legend>
              {(["take", "keep"] as const).map((side) => (
                <label key={side} className="choice-option">
                  <input
                    type="radio"
                    name={`${id}-side`}
                    checked={decision === side}
                    onChange={() => {
                      setDecision(side);
                      setError(null);
                    }}
                  />
                  <span>
                    <strong>{t(side === "take" ? "sync.rekey.chooseTake" : "sync.rekey.chooseKeep")}</strong>
                    <span className="choice-hint">{t(side === "take" ? "sync.rekey.chooseTakeHint" : "sync.rekey.chooseKeepHint")}</span>
                  </span>
                </label>
              ))}
            </fieldset>
          ) : null}
          {found.formerUnknown ? (
            <label className="check">
              <input
                type="checkbox"
                checked={sure}
                disabled={busy !== null}
                onChange={(e) => {
                  setSure(e.target.checked);
                  setError(null);
                }}
              />
              <span>{t("sync.rekey.sure")}</span>
            </label>
          ) : null}
          <PassphraseInput
            label={t("sync.held.currentMaster")}
            inputRef={own}
            disabled={busy !== null}
            invalid={error?.field === "own"}
            onInput={() => {
              typed();
              if (error?.field === "own") setError(null);
            }}
          />
          {message}
          {running}
          <div className="dialog-actions">
            {cancelButton ?? (
              <button type="button" className="button" onClick={backToForm}>
                {t("common.back")}
              </button>
            )}
            <button type="submit" className="button button-primary" disabled={busy !== null || info.readOnly !== null}>
              {t(decision === "keep" ? "sync.rekey.keep" : "sync.rekey.take")}
            </button>
          </div>
        </form>
      ) : null}
      {step === "done" && taken !== null ? <Done taken={taken} onClose={onClose} onOpenRotation={onOpenRotation} /> : null}
    </>
  );
}

function Warning({ children }: { children: ReactNode }) {
  return (
    <p className="warning small">
      <AlertIcon /> <span>{children}</span>
    </p>
  );
}

const is404 = (err: unknown): boolean => err instanceof ApiError && err.status === 404;

/** Keeping this computer's own one never changes the vault, so only a take-over concerns the lock screen. */
function tellUnknown(vault: string, side: "take" | "keep", { trackRekey, notify }: Pick<AppServices, "trackRekey" | "notify">): void {
  trackRekey(vault, side === "take" ? { kind: "changed", changed: "unknown" } : { kind: "over" });
  notify(translate(side === "take" ? "sync.rekey.unknown" : "sync.rekey.unknownKept"), "error");
}

/** An entry that keeps the vault from being taken over. Whoever had the former key could have brought it, so its title is shown as plain text. */
const inTheWay = (title: string): string => translate("sync.rekey.inTheWay", { title: printable(title, 120) });

/** A decision failed after its dialog was gone: nothing was changed. */
function lateFailure(err: unknown, { notify, handleError }: Pick<AppServices, "notify" | "handleError">): void {
  if (hasReason(err, "VAULT_STATE")) notify(translate("sync.rekey.ended"), "info");
  else if (err instanceof ApiError && typeof err.data.title === "string") notify(inTheWay(err.data.title), "error");
  else if (unlockFailure(err) !== null || (err instanceof ApiError && err.kind === "invalid")) notify((err as ApiError).message, "error");
  else handleError(err);
}

/** Waits for a decision whose dialog is gone, after a lock or a reload of the page, and tells what became of it. */
export function OtherRekeyOutcome({ watched, shows, onVaultChanged, onDone }: {
  watched: WatchedRekey;
  /** That vault is on the screen. */
  shows: boolean;
  onVaultChanged: () => void;
  onDone: () => void;
}) {
  const { notify, handleError, refreshInfo, trackRekey } = useApp();
  const { t } = useI18n();
  const [taken, setTaken] = useState<TakenRekey | null>(null);
  const latest = useRef({ notify, handleError, refreshInfo, trackRekey, onVaultChanged, onDone });
  latest.current = { notify, handleError, refreshInfo, trackRekey, onVaultChanged, onDone };
  useEffect(() => {
    const { vault, decision, first, known } = watched;
    let ended = false;
    slowOutcome(first, () => api.rekeyResult(first.job), () => ended, (err) => latest.current.handleError(err)).then(
      (answer) => {
        const app = latest.current;
        if (answer === null) return;
        if (answer.result === "KEPT") {
          app.trackRekey(vault, { kind: "over" });
          app.notify(translate("sync.rekey.kept"), "success");
          app.onDone();
        } else {
          app.trackRekey(vault, { kind: "changed", changed: "taken" }); // until the summary is closed, or the vault unlocked
          if (answer.taken === null) app.onDone();
          else setTaken(answer.taken);
          app.onVaultChanged();
        }
        void app.refreshInfo(); // leaves the vault if it is locked, and no other screen: a recovery code may be being typed there
      },
      (err: unknown) => {
        if (ended) return;
        const app = latest.current;
        if (known) { // the lock screen goes on telling it; only the details are gone
          app.onDone();
          return;
        }
        if (isOutcome(err, true)) {
          app.trackRekey(vault, { kind: "over" });
          lateFailure(err, app);
        } else {
          if (!is404(err)) app.handleError(err);
          tellUnknown(vault, decision, app);
        }
        app.onDone();
      },
    );
    return () => {
      ended = true;
    };
  }, [watched]);
  if (taken === null || !shows) return null;
  const close = () => {
    trackRekey(watched.vault, { kind: "over" });
    onDone();
  };
  return (
    <Dialog title={t("sync.rekey.done.title")} onClose={close}>
      <Done taken={taken} onClose={close} onOpenRotation={null} />
    </Dialog>
  );
}

const fileNames = (files: readonly string[]): string => files.map((f) => printable(f, MAX_FILE)).join(", ");

/** What the file says, what taking it over does here, and every doubt. */
function Found({ found }: { found: FoundRekey }) {
  const { t } = useI18n();
  const device = deviceName(found.device, "");
  const made = found.publishedAt === null ? "" : when(found.publishedAt);
  const reKeyed = found.rekeyedAt === null ? "" : when(found.rekeyedAt);
  const count = (kind: string) => found.slots.filter((s) => s.kind === kind).length;
  const methods = [
    t(found.needsKeyFile ? "sync.rekey.found.masterKeyFile" : "sync.rekey.found.master"),
    found.recoveryCode?.exists ? t("sync.join.choice.recovery", { sequence: String(found.recoveryCode.sequence ?? "") }) : null,
    count("passkey") > 0 ? t("sync.join.choice.passkeys", { count: count("passkey") }) : null,
    count("device") > 0 ? t("sync.join.choice.devices", { count: count("device") }) : null,
  ].filter((part) => part !== null).join(", ");
  const nothing = found.added + found.copies + found.deletedHere === 0;
  return (
    <div className="sync-report" tabIndex={-1} data-autofocus>
      <p className="dialog-lead">{t("sync.rekey.found.ask")}</p>
      <ul className="small sync-facts">
        <li><bdi>{made === "" ? t("sync.rekey.found.byNoTime", { device }) : t("sync.rekey.found.by", { device, time: made })}</bdi></li>
        <li>{reKeyed === "" ? t("sync.rekey.found.noTime") : t("sync.rekey.found.at", { time: reKeyed })}</li>
        <li>{t("sync.rekey.found.methods", { methods })}</li>
        <li className="mono sync-path"><bdi>{printable(found.file, MAX_FILE)}</bdi></li>
      </ul>
      <p className="small muted">{t("sync.rekey.found.claims")}</p>
      {found.formerUnknown ? <Warning>{t("sync.rekey.found.formerUnknown")}</Warning> : null}
      {found.concurrent ? <Warning>{t("sync.rekey.found.concurrent")}</Warning> : null}
      {found.givenUp ? <Warning>{t("sync.rekey.found.givenUp")}</Warning> : null}
      {found.fromRemoved ? <Warning><bdi>{t("sync.join.choice.removed", { device })}</bdi></Warning> : null}
      {found.thisComputerRemoved ? <Warning>{t("sync.rekey.found.thisRemoved")}</Warning> : null}
      {found.unopened.length > 0 ? <Warning>{t("sync.rekey.found.unopened", { count: found.unopened.length })}</Warning> : null}
      {found.unread.length > 0 ? <Warning>{t("sync.join.choice.unread", { count: found.unread.length })}</Warning> : null}
      {found.tooMany ? <Warning>{t("sync.join.choice.tooMany")}</Warning> : null}
      <h3>{t("sync.rekey.found.effects")}</h3>
      <ul className="small sync-facts">
        <li>{t("sync.rekey.found.becomes")}</li>
        {found.added > 0 ? <li>{t("sync.rekey.found.added", { count: found.added })}</li> : null}
        {found.copies > 0 ? <li>{t("sync.rekey.found.copies", { count: found.copies })}</li> : null}
        {found.deletedHere > 0 ? <li>{t("sync.rekey.found.deletedHere", { count: found.deletedHere })}</li> : null}
        {nothing ? <li>{t("sync.rekey.found.nothing")}</li> : null}
        <li>{t("sync.rekey.found.noBackup")}</li>
      </ul>
      {found.earlier.length > 0 ? <Warning><bdi>{t("sync.rekey.found.earlier", { files: fileNames(found.earlier) })}</bdi></Warning> : null}
    </div>
  );
}

/** What was taken over. Stays until it is closed: nothing else tells all of it again. */
function Done({ taken, onClose, onOpenRotation }: { taken: TakenRekey; onClose: () => void; onOpenRotation: (() => void) | null }) {
  const { handleError } = useApp();
  const { t } = useI18n();
  /** With those in the trash, which are carried over as well; null while loading. */
  const [entries, setEntries] = useState<readonly Entry[] | null>(null);
  const [attempt, setAttempt] = useState<{ number: number; failed: boolean }>({ number: 0, failed: false });
  useEffect(() => {
    let current = true;
    Promise.all([api.listEntries(), api.listTrash()]).then(
      (lists) => {
        if (current) setEntries(lists.flat());
      },
      (err: unknown) => {
        if (!current) return;
        handleError(err);
        setAttempt((a) => ({ ...a, failed: true }));
      },
    );
    return () => {
      current = false;
    };
  }, [handleError, attempt.number]);
  const review = taken.added.length + taken.copies.length > 0;
  const titles = (ids: readonly string[]) => {
    if (entries === null) return null;
    const shown = entries.filter((e) => ids.includes(e.id));
    return (
      <ul className="small sync-facts">
        {shown.map((e) => <li key={e.id}><bdi>{e.site}</bdi></li>)}
        {shown.length < ids.length ? <li>{t("sync.rekey.done.more", { count: ids.length - shown.length })}</li> : null}
      </ul>
    );
  };
  const dropped = taken.droppedSlots.flatMap((slot) => {
    if (slot.kind !== "passkey" && slot.kind !== "device") return [];
    const name = slot.label === "" ? t("sync.held.unnamed") : printable(slot.label, 64);
    return [t(slot.kind === "passkey" ? "sync.rekey.done.passkey" : "sync.rekey.done.device", { name })];
  });
  return (
    <div className="sync-view">
      <div className="sync-report" tabIndex={-1} data-autofocus>
        <p className="dialog-lead">{t("sync.rekey.done.lead")}</p>
        <p className="small">{t("sync.rekey.done.recovery")}</p>
        {review ? <Warning>{t(taken.rotationList ? "sync.rekey.done.rotation" : "sync.rekey.done.noRotation")}</Warning> : null}
        {attempt.failed ? (
          <div role="alert">
            <Warning>{t("sync.rekey.done.noTitles")}</Warning>
            <button type="button" className="button button-sm" onClick={() => setAttempt((a) => ({ number: a.number + 1, failed: false }))}>
              {t("sync.held.retry")}
            </button>
          </div>
        ) : null}
        {taken.added.length > 0 ? <><h3>{t("sync.rekey.done.added", { count: taken.added.length })}</h3>{titles(taken.added)}</> : null}
        {taken.copies.length > 0 ? <><h3>{t("sync.rekey.done.copies", { count: taken.copies.length })}</h3>{titles(taken.copies)}</> : null}
        {taken.deletedHere.length > 0 ? <><h3>{t("sync.rekey.done.deletedHere", { count: taken.deletedHere.length })}</h3>{titles(taken.deletedHere)}</> : null}
        {taken.notAdded.length > 0 ? <p className="small">{t("sync.rekey.done.notAdded", { count: taken.notAdded.length })}</p> : null}
        {dropped.length > 0 ? (
          <>
            <h3>{t("sync.rekey.done.dropped")}</h3>
            <ul className="small sync-facts">
              {dropped.map((name, i) => <li key={i}><bdi>{name}</bdi></li>)}
            </ul>
          </>
        ) : null}
        {taken.earlier.length > 0 ? <Warning><bdi>{t("sync.rekey.found.earlier", { files: fileNames(taken.earlier) })}</bdi></Warning> : null}
      </div>
      <div className="dialog-actions">
        <button type="button" className="button" onClick={onClose}>
          {t("common.close")}
        </button>
        {review && taken.rotationList && onOpenRotation !== null ? (
          <button type="button" className="button button-primary" onClick={onOpenRotation}>
            {t("sync.rekey.done.openRotation")}
          </button>
        ) : null}
      </div>
    </div>
  );
}
