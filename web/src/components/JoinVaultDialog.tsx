import { useEffect, useId, useRef, useState, type FormEvent } from "react";
import { api, ApiError, hasReason, isFatal, UNLOCK_FAILURE_MESSAGES, unlockFailure } from "../api/client";
import type { JoinChoice, JoinChoices, JoinResult } from "../api/types";
import { useApp } from "../context";
import { useI18n } from "../i18n";
import { readKeyFileInput } from "../lib/keyFileInput";
import { printable } from "../lib/text";
import { vaultNameProblem, vaultNameRule } from "../lib/vaultName";
import { Dialog } from "./Dialog";
import { FormError } from "./EntryDialogs";
import { AlertIcon } from "./Icons";
import { KeyFilePicker } from "./KeyFilePicker";
import { PassphraseInput } from "./PassphraseInput";
import { deviceName, when } from "./SyncDialog";

/** How often a join that takes longer is asked for (GET /api/sync/join). */
export const JOIN_POLL_MS = 2000;

/** The file name a choice needs is asked for only after one of these. */
const NAMES_A_FILE = new Set(["NAME_A_FILE", "NOT_ALL_TRIED"]);

const list = (value: unknown): unknown[] => (Array.isArray(value) ? value : []);

/** What a 409 SYNC_JOIN_CHOICE names. */
function choicesOf(err: ApiError): JoinChoices {
  return {
    choices: list(err.data.choices) as JoinChoice[],
    unopened: list(err.data.unopened) as JoinChoices["unopened"],
    unread: list(err.data.unread) as string[],
    tooMany: err.data.tooMany === true,
  };
}

/** No answer (or the token was replaced on the way), or too many requests: this says nothing about the join. */
const saysNothing = (err: unknown): boolean => err instanceof ApiError && (err.kind === "network" || err.status === 429);

/**
 * Asks for the outcome of the join until there is one (JOINED, NONE, or the error that ended it, which is thrown); a
 * request without an answer is none. Null once `ended` says that nobody waits any more.
 */
async function joinOutcome(first: JoinResult, ended: () => boolean, onNoAnswer: (err: unknown) => void): Promise<JoinResult | null> {
  let result = first;
  while (result.result === "RUNNING") {
    await new Promise((resolve) => setTimeout(resolve, JOIN_POLL_MS));
    if (ended()) return null;
    try {
      result = await api.joinResult();
    } catch (err) {
      if (!saysNothing(err)) throw err;
      onNoAnswer(err);
    }
  }
  return ended() ? null : result;
}

/** Whether a join runs, for a page that was loaded anew. Asked again until there is an answer. */
export async function joinRuns(): Promise<boolean> {
  for (;;) {
    try {
      return (await api.joinResult()).result === "RUNNING";
    } catch (err) {
      if (!saysNothing(err)) return false; // it ended with an error, and the page that began it is gone
    }
    await new Promise((resolve) => setTimeout(resolve, JOIN_POLL_MS));
  }
}

const RUNNING: JoinResult = { result: "RUNNING", device: null, publishedAt: null, removed: null };

/** Says what a join that ended without an error led to. */
function useJoinNews() {
  const { notify } = useApp();
  const { t } = useI18n();
  return (result: JoinResult) => {
    if (result.result !== "JOINED") {
      notify(t("sync.join.ended"), "info");
      return;
    }
    const device = deviceName(result.device, "");
    const time = result.publishedAt === null ? "" : when(result.publishedAt);
    notify(time === "" ? t("sync.join.doneNoTime", { device }) : t("sync.join.done", { device, time }), "success");
    if (result.removed) notify(t("sync.join.doneRemoved", { device }), "info");
  };
}

/** Whether the component is gone, or the user cancelled: a late answer changes nothing any more. */
function useEnded() {
  const ended = useRef(false);
  useEffect(() => {
    ended.current = false;
    return () => {
      ended.current = true;
    };
  }, []);
  return ended;
}

/** A lock ends the join, whatever the folder does. The app's own lock hides the vault and goes on until it is confirmed. */
function useCancelJoin(ended: { current: boolean }, onClose: () => void) {
  const { lock, reload } = useApp();
  return async () => {
    ended.current = true;
    await lock("manual");
    onClose();
    await reload(); // the lock screen is not the one of a vault that does not exist yet
  };
}

function Running() {
  const { t } = useI18n();
  return (
    <div role="status" className="small">
      <p>
        <span className="spinner" aria-hidden="true" /> {t("sync.join.running")}
      </p>
      <p className="muted">{t("sync.join.cancelHint")}</p>
    </div>
  );
}

/** After a reload of the page while a join runs: it may still open the new vault, so the user waits for it here too. */
export function JoinRunningDialog({ onClose }: { onClose: () => void }) {
  const { notify, handleError, reload } = useApp();
  const { t } = useI18n();
  const ended = useEnded();
  const cancel = useCancelJoin(ended, onClose);
  const news = useJoinNews();
  const latest = useRef({ notify, handleError, reload, news, onClose });
  latest.current = { notify, handleError, reload, news, onClose };
  useEffect(() => {
    joinOutcome(RUNNING, () => ended.current, (err) => latest.current.handleError(err)).then(
      (result) => {
        if (result === null) return;
        latest.current.news(result);
        latest.current.onClose();
        void latest.current.reload();
      },
      (err: unknown) => {
        if (ended.current) return;
        if (err instanceof ApiError && !isFatal(err)) latest.current.notify(hasReason(err, "SYNC_JOIN_CHOICE") ? t("sync.join.again") : err.message, "error");
        else latest.current.handleError(err);
        latest.current.onClose();
        if (!isFatal(err)) void latest.current.reload();
      },
    );
  }, [ended, t]);
  return (
    <Dialog title={t("sync.join.title")} onClose={onClose} busy>
      <Running />
      <div className="dialog-actions">
        <button type="button" className="button" onClick={() => void cancel()} data-autofocus>
          {t("sync.join.cancel")}
        </button>
      </div>
    </Dialog>
  );
}

/**
 * Adds a vault that other computers sync through a folder (docs/API.md, POST /api/sync/join). The join may open the new
 * vault at any moment, so until its outcome is known this dialog cannot be closed: nobody types into the present vault
 * meanwhile. A folder that never answers is left by locking the app, which ends the join.
 */
export function JoinVaultDialog({ existing, unlocked, onClose }: { existing: readonly string[]; unlocked: boolean; onClose: () => void }) {
  const { info, clipboard, notify, handleError, reload, waitForJoin } = useApp();
  const { t } = useI18n();
  const id = useId();
  const [folder, setFolder] = useState("");
  const [name, setName] = useState("");
  const [label, setLabel] = useState("");
  const [file, setFile] = useState("");
  const [asksFile, setAsksFile] = useState(false);
  const [dirty, setDirty] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<{ field: "master" | "keyFile" | null; message: string } | null>(null);
  const [found, setFound] = useState<JoinChoices | null>(null);
  const [chosen, setChosen] = useState<JoinChoice | null>(null);
  const master = useRef<HTMLInputElement>(null);
  const keyFile = useRef<HTMLInputElement>(null);
  const ended = useEnded();
  /** The request is out and its outcome not known. The page may show the new vault, or the lock screen, before this dialog hears of it. */
  const pending = useRef(false);
  const orphaned = useRef(waitForJoin);
  orphaned.current = waitForJoin;
  useEffect(
    () => () => {
      if (pending.current) orphaned.current();
    },
    [],
  );
  const cancelJoin = useCancelJoin(ended, onClose);
  const news = useJoinNews();

  const clear = () => {
    if (master.current) master.current.value = "";
  };
  const fail = (field: "master" | "keyFile" | null, message: string) => {
    setError({ field, message });
    const input = field === "master" ? master : field === "keyFile" ? keyFile : null;
    if (input !== null) window.setTimeout(() => input.current?.focus(), 0);
  };

  const unanswered = useRef(false);
  /** The first answer. If none came, the request may have arrived all the same: then the join is asked for. */
  const start = async (choice: JoinChoice | null, bytes: Uint8Array | null, passphrase: string): Promise<JoinResult> => {
    unanswered.current = false;
    try {
      return await api.joinVault(
        { name, folder: folder.trim(), file: choice?.file ?? file.trim(), epoch: choice?.epoch ?? "", label: label.trim() }, bytes, passphrase);
    } catch (err) {
      if (!(err instanceof ApiError && err.kind === "network" && err.sent)) throw err;
      handleError(err); // finds out whether the app is gone
      unanswered.current = true;
      return RUNNING;
    }
  };

  const join = async (choice: JoinChoice | null) => {
    if (busy) return;
    const problem =
      folder.trim() === "" ? t("sync.join.folderMissing")
      : (vaultNameProblem(name) ?? (existing.includes(name) && !(name === info.vault.name && info.state === "UNINITIALIZED") ? t("vault.nameExists", { name }) : null))
        ?? (label.trim() === "" ? t("sync.setUp.labelMissing") : null);
    if (problem !== null) return fail(null, problem);
    const passphrase = master.current?.value ?? "";
    if (passphrase === "") return fail("master", t("sync.join.masterMissing"));
    setBusy(true);
    setError(null);
    let bytes: Uint8Array | null = null;
    try {
      const read = await readKeyFileInput(keyFile.current);
      if (read === "invalid") {
        setBusy(false);
        setFound(null);
        return fail("keyFile", t("auth.keyFile.notAKeyFile"));
      }
      bytes = read === "missing" ? null : read;
      if (unlocked) await clipboard.flush();
      pending.current = true;
      const result = await joinOutcome(await start(choice, bytes, passphrase), () => ended.current, handleError);
      if (result === null) return;
      pending.current = false;
      if (unanswered.current) {
        // maybe told of nothing or of an earlier join, since the request never arrived: then the form stays
        const now = await api.state().catch(() => null);
        if (now === null) {
          clear();
          notify(t("sync.join.unknown"), "info");
          onClose();
          await reload();
          return;
        }
        if (now.state === info.state && now.vault.name === info.vault.name) {
          setBusy(false);
          return fail(null, t("sync.join.lost"));
        }
      }
      clear();
      news(result);
      onClose();
      await reload();
    } catch (err) {
      if (ended.current) return;
      pending.current = false;
      setBusy(false);
      const failure = unlockFailure(err);
      if (hasReason(err, "SYNC_JOIN_CHOICE")) {
        setFound(choicesOf(err as ApiError)); // the form stays, hidden, with the passphrase: the answer repeats the request
        setChosen(null);
        return;
      }
      setFound(null);
      if (failure === "wrongMaster") {
        clear();
        fail("master", UNLOCK_FAILURE_MESSAGES.wrongMaster);
      } else if (failure !== null) fail("keyFile", UNLOCK_FAILURE_MESSAGES[failure]);
      else if (hasReason(err, "VAULT_STATE") || (err instanceof ApiError && err.kind === "locked")) {
        clear();
        notify(t("sync.join.ended"), "info");
        onClose();
        await reload();
      } else if (err instanceof ApiError && err.kind === "invalid") {
        if (NAMES_A_FILE.has(String(err.data.problem))) setAsksFile(true);
        fail(null, err.message);
      } else {
        clear();
        handleError(err);
        if (!isFatal(err)) await reload();
      }
    } finally {
      bytes?.fill(0);
    }
  };

  const cancel = () => {
    pending.current = false;
    clear();
    void cancelJoin();
  };

  const field = (key: string, text: string, hint: string, value: string, set: (value: string) => void, options: { mono?: boolean; autoFocus?: boolean } = {}) => (
    <div className="field">
      <label htmlFor={`${id}-${key}`}>{text}</label>
      <input
        id={`${id}-${key}`}
        className={options.mono ? "input input-mono" : "input"}
        value={value}
        disabled={busy}
        autoComplete="off"
        autoCapitalize="off"
        spellCheck={false}
        data-autofocus={options.autoFocus || undefined}
        aria-describedby={`${id}-${key}-hint`}
        onChange={(e) => {
          set(e.target.value);
          setDirty(true);
          setError(null);
        }}
      />
      <p id={`${id}-${key}-hint`} className="field-hint">
        {hint}
      </p>
    </div>
  );

  const running = busy ? <Running /> : null;
  const cancelRef = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    if (busy) cancelRef.current?.focus(); // what had the focus is disabled now
  }, [busy]);
  const cancelButton = busy ? (
    <button ref={cancelRef} type="button" className="button" onClick={cancel}>
      {t("sync.join.cancel")}
    </button>
  ) : null;

  return (
    <Dialog title={t("sync.join.title")} onClose={onClose} busy={busy} dirty={dirty} viewKey={found === null ? "form" : "choice"}>
      <form
        noValidate
        className="form sync-view"
        hidden={found !== null}
        aria-busy={busy}
        onSubmit={(e: FormEvent) => {
          e.preventDefault();
          void join(null);
        }}
      >
        <p className="small dialog-lead">{t("sync.join.lead")}</p>
        {field("folder", t("sync.join.folder"), t("sync.join.folderHint"), folder, setFolder, { autoFocus: found === null })}
        {asksFile ? field("file", t("sync.join.file"), t("sync.join.fileHint"), file, setFile, { mono: true }) : null}
        {field("name", t("sync.join.name"), vaultNameRule(), name, setName, { mono: true })}
        {field("label", t("sync.setUp.label"), t("sync.setUp.labelHint"), label, setLabel)}
        <PassphraseInput
          label={t("sync.join.master")}
          inputRef={master}
          disabled={busy}
          invalid={error?.field === "master"}
          onInput={() => {
            setDirty(true);
            if (error?.field === "master") setError(null);
          }}
        />
        <KeyFilePicker
          label={t("sync.join.keyFile")}
          hint={t("sync.join.keyFileHint")}
          inputRef={keyFile}
          disabled={busy}
          invalid={error?.field === "keyFile"}
          onChange={() => setError(null)}
        />
        {unlocked ? <p className="small muted">{t("vault.locksName", { name: info.vault.name })}</p> : null}
        {found === null ? <FormError message={error?.message ?? null} /> : null}
        {found === null ? running : null}
        <div className="dialog-actions">
          {cancelButton ?? (
            <button type="button" className="button" onClick={onClose}>
              {t("common.cancel")}
            </button>
          )}
          <button type="submit" className="button button-primary" disabled={busy}>
            {t("sync.join.submit")}
          </button>
        </div>
      </form>
      {found !== null ? (
        <form
          noValidate
          className="form sync-view"
          aria-busy={busy}
          onSubmit={(e) => {
            e.preventDefault();
            if (chosen === null) fail(null, t("sync.join.choice.missing"));
            else void join(chosen);
          }}
        >
          <p className="small dialog-lead">{t("sync.join.choice.lead")}</p>
          <Choices found={found} chosen={chosen} disabled={busy} onChoose={(choice) => {
            setChosen(choice);
            setError(null);
          }} />
          <FormError message={error?.message ?? null} />
          {running}
          <div className="dialog-actions">
            {cancelButton ?? (
              <button type="button" className="button" onClick={() => {
                setFound(null);
                setError(null);
              }}>
                {t("common.back")}
              </button>
            )}
            <button type="submit" className="button button-primary" disabled={busy}>
              {t("sync.join.choice.submit")}
            </button>
          </div>
        </form>
      ) : null}
    </Dialog>
  );
}

function Choices({ found, chosen, disabled, onChoose }: {
  found: JoinChoices;
  chosen: JoinChoice | null;
  disabled: boolean;
  onChoose: (choice: JoinChoice) => void;
}) {
  const { t } = useI18n();
  const group = useId();
  const details = (c: JoinChoice): string => {
    const passkeys = c.slots.filter((s) => s.kind === "passkey").length;
    const devices = c.slots.filter((s) => s.kind === "device").length;
    return [
      c.needsKeyFile ? t("sync.join.choice.keyFile") : null,
      c.recoveryCode?.exists ? t("sync.join.choice.recovery", { sequence: String(c.recoveryCode.sequence ?? "") }) : null,
      passkeys > 0 ? t("sync.join.choice.passkeys", { count: passkeys }) : null,
      devices > 0 ? t("sync.join.choice.devices", { count: devices }) : null,
      printable(c.file, 80),
    ].filter((part) => part !== null).join(" · ");
  };
  return (
    <>
      <fieldset className="choice" disabled={disabled}>
        <legend>{t("sync.join.choice.legend")}</legend>
        {found.choices.map((c, i) => {
          const verdicts = Object.values(c.others);
          return (
            <label key={c.epoch} className="choice-option">
              <input type="radio" name={group} checked={chosen?.epoch === c.epoch} onChange={() => onChoose(c)} data-autofocus={i === 0 || undefined} />
              <span>
                <strong>
                  <bdi>{c.publishedAt === null ? deviceName(c.device, "") : t("sync.join.choice.option", { device: deviceName(c.device, ""), time: when(c.publishedAt) })}</bdi>
                </strong>
                <span className="choice-hint sync-path">{details(c)}</span>
                {verdicts.includes("FORMER") || found.unopened.some((u) => u.former) && found.choices.length === 1 ? (
                  <span className="choice-hint">{t("sync.join.choice.replaces")}</span>
                ) : null}
                {verdicts.includes("OTHER_VAULT") ? <span className="choice-hint">{t("sync.join.choice.otherVault")}</span> : null}
                {c.removed ? <span className="choice-hint">{t("sync.join.choice.removed", { device: deviceName(c.device, "") })}</span> : null}
              </span>
            </label>
          );
        })}
      </fieldset>
      {found.unopened.length > 0 ? <Warning text={t("sync.join.choice.unopened", { count: found.unopened.length })} /> : null}
      {found.unread.length > 0 ? <Warning text={t("sync.join.choice.unread", { count: found.unread.length })} /> : null}
      {found.tooMany ? <Warning text={t("sync.join.choice.tooMany")} /> : null}
    </>
  );
}

function Warning({ text }: { text: string }) {
  return (
    <p className="warning small">
      <AlertIcon /> <span>{text}</span>
    </p>
  );
}
