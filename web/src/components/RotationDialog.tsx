import { useCallback, useEffect, useId, useRef, useState } from "react";
import { api, ApiError, hasReason, isReadOnlyRefusal, UNLOCK_FAILURE_MESSAGES, unlockFailure } from "../api/client";
import type { Entry, ForgetOutcome, ReEntry, RotationItem, RotationList } from "../api/types";
import { PasskeyError } from "../lib/passkey";
import { useApp } from "../context";
import { formatDate, safeHttpUrl } from "../lib/format";
import { useI18n } from "../i18n";
import { Dialog } from "./Dialog";
import { AlertIcon, ExternalIcon } from "./Icons";
import { DEFAULT_POLICY } from "./PolicyFields";
import { KeyFilePicker, useReEntryKeyFile } from "./KeyFilePicker";
import { PassphraseInput } from "./PassphraseInput";
import { useReEntryMethod } from "./ReEntryMethod";

/**
 * The rotation list after a re-key (concept unlock-and-recovery 9.3; GET /api/rotation): the entries whose secrets
 * were readable with the former key, sorted by site, with the open count. Per entry: its website, Rotate (a new
 * password in the vault; the old one moves to the history), Copy password, "Changed at the site" (checks it off) and
 * "No longer used" (deletes it for good, after a confirmation). Once none is open: "Forget passwords from before the
 * re-key", after a confirmation, as it cannot be undone. Nothing here holds a password longer than the copy.
 */
export function RotationDialog({
  onClose,
  entries,
  onEntriesChanged,
}: {
  onClose: () => void;
  /** The vault's entries, for the password rules of a rotation (their policy); null while loading. */
  entries: readonly Entry[] | null;
  onEntriesChanged: () => void;
}) {
  const { info, notify, handleError, refreshInfo, clipboard } = useApp();
  const { t } = useI18n();
  const [list, setList] = useState<RotationList | null>(null);
  const [closed, setClosed] = useState(false);
  const [pending, setPending] = useState<string | null>(null);
  const [confirmDelete, setConfirmDelete] = useState<RotationItem | null>(null);
  const [forget, setForget] = useState<"idle" | "confirm" | "busy">("idle");
  const [forgotten, setForgotten] = useState<ForgetOutcome | null>(null);
  // the forget step removes passwords for good: the master again (and the key file), like an export
  const masterRef = useRef<HTMLInputElement>(null);
  const keyFile = useReEntryKeyFile();
  const via = useReEntryMethod();
  const [forgetError, setForgetError] = useState<string | null>(null);
  const listId = useId();
  const readOnly = info.readOnly !== null;

  const load = useCallback(async () => {
    try {
      setList(await api.rotation());
    } catch (err) {
      if (hasReason(err, "NO_ROTATION")) setClosed(true);
      else handleError(err);
    }
  }, [handleError]);

  useEffect(() => {
    void load();
  }, [load]);

  /** Runs one action of an entry; then the list and the state (the banner's count) are read again. */
  const act = async (item: RotationItem, action: () => Promise<void>) => {
    if (pending !== null) return;
    setPending(item.id);
    try {
      await action();
      await load();
      await refreshInfo();
    } catch (err) {
      handleError(err);
      if (isReadOnlyRefusal(err)) void refreshInfo();
    } finally {
      setPending(null);
    }
  };

  const rotate = (item: RotationItem) =>
    act(item, async () => {
      const policy = entries?.find((e) => e.id === item.id)?.policy ?? DEFAULT_POLICY;
      await api.rotateEntry(item.id, policy);
      onEntriesChanged();
      notify(t("rotation.rotated", { title: item.title }), "success");
    });

  const copy = async (item: RotationItem) => {
    try {
      await clipboard.copySecret(api.password(item.id));
      notify(t("rotation.copied", { title: item.title }), "success");
    } catch (err) {
      if (err instanceof ApiError) handleError(err);
      else notify(t("vault.entry.copyFailed"), "error");
    }
  };

  const done = (item: RotationItem) =>
    act(item, async () => {
      await api.rotationDone(item.id);
      notify(t("rotation.checkedOff", { title: item.title }), "success");
    });

  const remove = (item: RotationItem) =>
    act(item, async () => {
      setConfirmDelete(null);
      await api.deleteEntry(item.id);
      onEntriesChanged();
      notify(t("rotation.deleted", { title: item.title }), "success");
    });

  const runForget = async () => {
    const master = masterRef.current?.value ?? "";
    if (!via.passkey && master === "") {
      setForgetError(t("security.error.enterCurrentMaster"));
      masterRef.current?.focus();
      return;
    }
    setForget("busy");
    setForgetError(null);
    let bytes: Uint8Array | null = null;
    try {
      let reEntry: ReEntry;
      if (via.passkey) {
        reEntry = await via.ask();
      } else {
        const read = await keyFile.read();
        if (!read.ok) {
          setForgetError(read.message);
          return;
        }
        bytes = read.bytes;
        if (masterRef.current) masterRef.current.value = "";
        reEntry = { master, keyFile: bytes };
      }
      setForgotten(await api.forgetBeforeRekey(reEntry));
      setForget("idle");
      setList(null);
      setClosed(true);
      onEntriesChanged();
      await refreshInfo();
    } catch (err) {
      const failure = unlockFailure(err);
      if (failure === "wrongMaster") setForgetError(t("security.error.wrongMaster"));
      else if (failure !== null) {
        keyFile.force();
        setForgetError(UNLOCK_FAILURE_MESSAGES[failure]);
      } else if (err instanceof PasskeyError || hasReason(err, "WRONG_PASSKEY")) {
        setForgetError((err as ApiError).message);
      } else {
        handleError(err);
        if (hasReason(err, "ROTATION_OPEN")) await load();
      }
    } finally {
      bytes?.fill(0);
      setForget((current) => (current === "busy" ? "confirm" : current));
    }
  };

  const state = (item: RotationItem): string =>
    item.readOnly
      ? t("rotation.state.readOnly")
      : !item.password
        ? t("rotation.state.source")
        : item.rotated
          ? t("rotation.state.rotated")
          : t("rotation.state.toRotate");

  const open = list?.items.length ?? 0;
  const hasOthers = list?.items.some((i) => !i.password) ?? false;

  return (
    <Dialog title={t("rotation.title")} onClose={onClose} busy={pending !== null || forget === "busy"}>
      {forgotten !== null ? (
        <div className="form">
          <p role="status">{t("rotation.forget.done", { count: forgotten.previousRemoved })}</p>
          {forgotten.stillOld > 0 ? (
            <p className="small">
              {t("rotation.forget.stillOld", { count: forgotten.stillOld })}
              {forgotten.keysKept > 0 ? ` ${t("rotation.forget.keysKept")}` : ""}
            </p>
          ) : null}
        </div>
      ) : closed ? (
        <p>{t("rotation.closed")}</p>
      ) : list === null ? (
        <p className="muted" role="status">
          {t("rotation.loading")}
        </p>
      ) : (
        <div className="form">
          <p className="small dialog-lead">{t("rotation.lead")}</p>
          <p className="small muted">
            {t("rotation.since", { date: formatDate(list.since) })} <strong>{t("rotation.open", { count: open })}</strong>
          </p>
          {hasOthers ? <p className="small muted">{t("rotation.notesHint")}</p> : null}
          {open > 0 ? (
            <ul className="rotation-list" id={listId} aria-label={t("rotation.list")}>
              {list.items.map((item) => {
                const href = safeHttpUrl(item.url);
                const busy = pending === item.id;
                const canWrite = !readOnly && !item.readOnly;
                return (
                  <li key={item.id} className="rotation-item">
                    <div className="rotation-head">
                      <strong>{item.title}</strong>{" "}
                      <span className="muted small">{item.username === "" ? t("rotation.noUsername") : item.username}</span>
                      {href !== null ? (
                        <>
                          {" "}
                          <a className="link small" href={href} target="_blank" rel="noopener noreferrer" aria-label={t("rotation.openSite", { title: item.title })}>
                            {item.url} <ExternalIcon className="icon-inline" />
                          </a>
                        </>
                      ) : null}
                    </div>
                    <p className="small muted">
                      {state(item)}
                      {item.trashed ? ` · ${t("rotation.state.trashed")}` : ""}
                    </p>
                    {confirmDelete?.id === item.id ? (
                      <div className="warning small" role="group" aria-label={t("rotation.unusedLabel", { title: item.title })}>
                        <p>
                          <AlertIcon /> {t("rotation.unusedConfirm", { title: item.title })}
                        </p>
                        <div className="dialog-actions">
                          <button type="button" className="button button-sm" onClick={() => setConfirmDelete(null)} disabled={busy}>
                            {t("common.cancel")}
                          </button>
                          <button type="button" className="button button-sm button-danger" onClick={() => void remove(item)} disabled={busy}>
                            {t("rotation.unusedYes")}
                          </button>
                        </div>
                      </div>
                    ) : (
                      <div className="dialog-actions rotation-actions">
                        {item.password && !item.trashed && canWrite ? (
                          <button type="button" className="button button-sm" disabled={busy} onClick={() => void rotate(item)} aria-label={t("rotation.rotateLabel", { title: item.title })}>
                            {t("rotation.rotate")}
                          </button>
                        ) : null}
                        {item.password && !item.trashed ? (
                          <button type="button" className="button button-sm" disabled={busy} onClick={() => void copy(item)} aria-label={t("rotation.copyLabel", { title: item.title })}>
                            {t("rotation.copy")}
                          </button>
                        ) : null}
                        {canWrite ? (
                          <>
                            <button type="button" className="button button-sm button-danger-ghost" disabled={busy} onClick={() => setConfirmDelete(item)} aria-label={t("rotation.unusedLabel", { title: item.title })}>
                              {t("rotation.unused")}
                            </button>
                            <button type="button" className="button button-sm button-primary" disabled={busy} onClick={() => void done(item)} aria-label={t("rotation.doneLabel", { title: item.title })}>
                              {t("rotation.done")}
                            </button>
                          </>
                        ) : null}
                      </div>
                    )}
                  </li>
                );
              })}
            </ul>
          ) : (
            <p role="status">{t("rotation.empty")}</p>
          )}
          {list.items.every((i) => i.readOnly) ? (
            <section className="security-section">
              <h3>{t("rotation.forget.heading")}</h3>
              <p className="small muted">{t("rotation.forget.text")}</p>
              {forget === "idle" ? (
                <div className="dialog-actions">
                  <button type="button" className="button button-danger-ghost" disabled={readOnly} onClick={() => setForget("confirm")}>
                    {t("rotation.forget.start")}
                  </button>
                </div>
              ) : (
                <div className="warning small" role="group" aria-label={t("rotation.forget.heading")}>
                  <p>
                    <AlertIcon /> {t("rotation.forget.confirm")}
                  </p>
                  {via.choice}
                  {via.passkey ? null : (
                    <PassphraseInput
                      label={t("security.field.currentMaster")}
                      inputRef={masterRef}
                      disabled={forget === "busy"}
                      invalid={forgetError !== null}
                      onInput={() => setForgetError(null)}
                    />
                  )}
                  {!via.passkey && keyFile.needed ? (
                    <KeyFilePicker inputRef={keyFile.inputRef} disabled={forget === "busy"} invalid={false} onChange={() => setForgetError(null)} />
                  ) : null}
                  {forgetError !== null ? (
                    <p className="form-error" role="alert">
                      {forgetError}
                    </p>
                  ) : null}
                  <div className="dialog-actions">
                    <button type="button" className="button" onClick={() => setForget("idle")} disabled={forget === "busy"}>
                      {t("common.cancel")}
                    </button>
                    <button type="button" className="button button-danger" onClick={() => void runForget()} disabled={forget === "busy"}>
                      {forget === "busy" ? <span className="spinner" aria-hidden="true" /> : null}
                      {forget === "busy" ? t("rotation.forget.busy") : t("rotation.forget.yes")}
                    </button>
                  </div>
                </div>
              )}
            </section>
          ) : null}
        </div>
      )}
      <div className="dialog-actions">
        <button type="button" className="button" onClick={onClose} disabled={pending !== null || forget === "busy"}>
          {t("common.close")}
        </button>
      </div>
    </Dialog>
  );
}
