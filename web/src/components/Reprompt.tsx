import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type FormEvent, type ReactNode } from "react";
import { api, ApiError, needsReprompt, UNLOCK_FAILURE_MESSAGES, unlockFailure } from "../api/client";
import { useApp } from "../context";
import { useI18n } from "../i18n";
import { RepromptCancelled, type Confirm } from "../lib/reprompt";
import { Dialog } from "./Dialog";
import { FormError } from "./EntryDialogs";
import { KeyFilePicker, useReEntryKeyFile } from "./KeyFilePicker";
import { PassphraseInput } from "./PassphraseInput";
import { useReEntryMethod } from "./ReEntryMethod";

const direct: Confirm = (run) => run();
const RepromptContext = createContext<Confirm>(direct);

/**
 * `confirm(run)`: runs the request; if the entry asks for the master passphrase first (400
 * RE_ENTRY_REQUIRED), shows the re-entry dialog, sends POST /api/reprompt and runs the request once
 * more. Rejects with RepromptCancelled if the user closes the dialog (App ignores that error).
 */
export function useReprompt(): Confirm {
  return useContext(RepromptContext);
}

interface Pending {
  promise: Promise<void>;
  resolve: () => void;
  reject: (err: unknown) => void;
}

/** Provides useReprompt and shows its dialog; one dialog at a time, shared by every request that waits. */
export function RepromptProvider({ children }: { children: ReactNode }) {
  const [open, setOpen] = useState(false);
  const pending = useRef<Pending | null>(null);

  const ask = useCallback((): Promise<void> => {
    if (pending.current === null) {
      let resolve!: () => void;
      let reject!: (err: unknown) => void;
      const promise = new Promise<void>((res, rej) => {
        resolve = res;
        reject = rej;
      });
      pending.current = { promise, resolve, reject };
      setOpen(true);
    }
    return pending.current.promise;
  }, []);

  // The vault screen goes away (lock, quit, another vault) while the dialog is open: the waiting
  // requests end as cancelled instead of waiting for ever.
  useEffect(
    () => () => {
      pending.current?.reject(new RepromptCancelled());
      pending.current = null;
    },
    [],
  );

  const finish = (ok: boolean) => {
    const current = pending.current;
    pending.current = null;
    setOpen(false);
    if (ok) current?.resolve();
    else current?.reject(new RepromptCancelled());
  };

  const confirm = useCallback<Confirm>(
    async (run) => {
      try {
        return await run();
      } catch (err) {
        if (!needsReprompt(err)) throw err;
        await ask();
        return run();
      }
    },
    [ask],
  );

  return (
    <RepromptContext.Provider value={useMemo(() => confirm, [confirm])}>
      {children}
      {open ? <ReEntryDialog onDone={() => finish(true)} onCancel={() => finish(false)} /> : null}
    </RepromptContext.Provider>
  );
}

/**
 * A passkey, or the master passphrase (and the key file of a vault that needs one), for POST /api/reprompt. Like
 * the export's re-entry; the passphrase stays in its input and is cleared once sent.
 */
function ReEntryDialog({ onDone, onCancel }: { onDone: () => void; onCancel: () => void }) {
  const { handleError } = useApp();
  const { t } = useI18n();
  const masterRef = useRef<HTMLInputElement>(null);
  const keyFile = useReEntryKeyFile();
  const via = useReEntryMethod();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<{ field: "master" | "keyFile"; message: string } | null>(null);

  const fail = (field: "master" | "keyFile", message: string) => {
    setError({ field, message });
    const target = field === "keyFile" ? keyFile.inputRef : masterRef;
    window.setTimeout(() => target.current?.focus(), 0);
  };

  const onSubmit = async (e: FormEvent) => {
    e.preventDefault();
    const input = masterRef.current;
    if (!via.passkey && (input?.value ?? "") === "") return fail("master", t("entries.master.missing"));
    setBusy(true);
    setError(null);
    let bytes: Uint8Array | null = null;
    try {
      if (via.passkey || input === null) {
        await api.openReprompt(await via.ask());
      } else {
        const read = await keyFile.read();
        if (!read.ok) {
          setBusy(false);
          return fail("keyFile", read.message);
        }
        bytes = read.bytes;
        const sending = api.openReprompt({ master: input.value, keyFile: bytes });
        input.value = "";
        await sending;
      }
      setBusy(false);
      onDone();
    } catch (err) {
      setBusy(false);
      const failure = unlockFailure(err);
      if (failure === "wrongMaster") fail("master", t("entries.reprompt.wrongMaster"));
      else if (failure !== null) {
        keyFile.force();
        fail("keyFile", UNLOCK_FAILURE_MESSAGES[failure]);
      } else if (err instanceof ApiError && err.kind === "invalid") fail("master", err.message);
      else {
        onCancel();
        handleError(err);
      }
    } finally {
      bytes?.fill(0);
    }
  };

  return (
    <Dialog
      title={via.choice === null ? t("entries.master.title") : t("passkey.reEntry.title")}
      onClose={onCancel}
      busy={busy}
      description={via.choice === null ? t("entries.reprompt.description") : t("passkey.reEntry.reprompt")}
    >
      <form onSubmit={(e) => void onSubmit(e)} noValidate className="form" aria-busy={busy}>
        {via.choice}
        {via.passkey ? null : (
          <>
            <PassphraseInput label={t("entries.master.label")} inputRef={masterRef} disabled={busy} autoFocus invalid={error?.field === "master"} onInput={() => setError(null)} />
            {keyFile.needed ? <KeyFilePicker inputRef={keyFile.inputRef} disabled={busy} invalid={error?.field === "keyFile"} /> : null}
          </>
        )}
        <FormError message={error?.message ?? null} />
        {busy && !via.passkey ? (
          <p className="muted small" role="status">
            {t("entries.reprompt.checkingHint")}
          </p>
        ) : null}
        <div className="dialog-actions">
          <button type="button" className="button" onClick={onCancel} disabled={busy}>
            {t("common.cancel")}
          </button>
          <button type="submit" className="button button-primary" disabled={busy}>
            {busy ? <span className="spinner" aria-hidden="true" /> : null}
            {busy ? t("entries.reprompt.checking") : t("entries.reprompt.confirm")}
          </button>
        </div>
      </form>
    </Dialog>
  );
}
