import { useEffect, useRef, useState, type FormEvent } from "react";
import { api, ApiError, hasReason, isReadOnlyRefusal, UNLOCK_FAILURE_MESSAGES, unlockFailure } from "../api/client";
import type { KeyFileChoice, PasskeyOffer, RecoveryOffer, ReEntry, SlotInfo } from "../api/types";
import { useApp } from "../context";
import { formatDate } from "../lib/format";
import { askPasskey, confirmPasskey, createPasskey, passkeysSupported, PasskeyError, type CreatedPasskey } from "../lib/passkey";
import { printable } from "../lib/text";
import { useI18n } from "../i18n";
import { RecoveryCodeSteps } from "./RecoveryCode";
import { keyFileBytesFromText } from "../lib/unlockFrame";
import { AppVersion } from "./AppVersion";
import { ChangeMasterForm } from "./ChangeMasterForm";
import { Dialog } from "./Dialog";
import { AlertIcon, KeyIcon, ShieldIcon } from "./Icons";
import { KeyFileExplainer, keyFileName, KeyFileSetup } from "./KeyFile";
import { KeyFilePicker, useReEntryKeyFile } from "./KeyFilePicker";
import { OldCopies } from "./OldCopies";
import { TextField } from "./Field";
import { PassphraseInput } from "./PassphraseInput";
import { useReEntryMethod } from "./ReEntryMethod";
import { useReadOnlyControl, writeTitle } from "./ReadOnly";

/** At most this many code points of a device label and model are shown (the server cuts a model at 64 code units). */
const MAX_LABEL = 64;
const MAX_MODEL = 64;

type Mode =
  | "status"
  | "add"
  | "remove"
  | "master"
  | "changed"
  | "recovery"
  | "removeDevice"
  | "deviceRemoved"
  | "addPasskey"
  | "createPasskey"
  | "removeMaster";

/**
 * Shows whether the vault uses a key file; adds, replaces or removes it; changes the
 * master passphrase. Every change writes a new master slot (PUT /api/vault/master) and needs
 * the current master and key file (docs/API.md), so that nobody at an unlocked, unattended
 * screen can change how the vault is opened. On a read-only vault the actions are disabled.
 * Adds, tests and removes passkeys and removes the master passphrase (docs/API.md "Passkeys"); where the
 * current master itself is not needed, a passkey confirms as well.
 * Lists the devices that open the vault with Touch ID or Face ID (GET /api/slots) and removes one
 * (POST /api/slots/remove) with the master, saying that copies made before still open with it.
 */
export function SecurityDialog({
  onClose,
  initialMode = "status",
  onRekey,
  onOpenRotation,
}: {
  onClose: () => void;
  /** The view to open with: "master" or "recovery" from the re-key's first step. */
  initialMode?: "status" | "master" | "recovery";
  /** Opens the re-key flow ("Something leaked?"); the section is left out without it. */
  onRekey?: () => void;
  /** Opens the rotation list of the last re-key. */
  onOpenRotation?: () => void;
}) {
  const { info, notify, handleError, refreshInfo } = useApp();
  const { t, rich } = useI18n();
  const protectedByKey = info.keyFile.required;
  const [mode, setMode] = useState<Mode>(initialMode);
  const [keyText, setKeyText] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<{ field: "master" | "keyFile" | null; message: string } | null>(null);
  const [masterFilled, setMasterFilled] = useState(false);
  const [masterDirty, setMasterDirty] = useState(false);
  const masterRef = useRef<HTMLInputElement>(null);

  // A new recovery code (mode "recovery"): the re-entry first, then the code to write down and confirm.
  const [offer, setOffer] = useState<RecoveryOffer | null>(null);
  // The recovery code just set up (its sequence), for the note after the change; null after any other change.
  const [changedCode, setChangedCode] = useState<number | null>(null);

  const go = (next: Mode) => {
    setMode(next);
    setError(null);
    setMasterFilled(false);
    setOffer(null);
    if (next !== "changed") setChangedCode(null);
  };

  const keyFile = useReEntryKeyFile();
  const via = useReEntryMethod();
  const hasMaster = info.slots.master;

  // Adding a passkey: what the server offered, and the passkey the browser created but nobody confirmed yet.
  const [passkeyOffer, setPasskeyOffer] = useState<PasskeyOffer | null>(null);
  const [created, setCreated] = useState<CreatedPasskey | null>(null);
  const [passkeyName, setPasskeyName] = useState("");
  /** The challenge of the offer the server still holds; dropped there when the user gives up or leaves the dialog. */
  const openOffer = useRef<string | null>(null);
  const dropOffer = () => {
    const challenge = openOffer.current;
    openOffer.current = null;
    // nothing to tell the user if it fails: the offer ends with the next lock or after five minutes anyway
    if (challenge !== null) api.cancelPasskey(challenge).catch(() => undefined);
  };
  useEffect(() => dropOffer, []); // when the dialog goes away
  /** The passkey being tested (its slot id). */
  const [testing, setTesting] = useState<string | null>(null);

  // Passkeys, and device slots of the native apps: loaded for the status view when the vault has any (or slots of a
  // newer version).
  const [slotList, setSlotList] = useState<SlotInfo[] | "error" | null>(null);
  const [device, setDevice] = useState<SlotInfo | null>(null);
  const hasDevices = info.slots.devices > 0 || info.slots.unknown > 0;
  const hasList = hasDevices || info.slots.passkeys > 0;
  useEffect(() => {
    if (mode !== "status" || !hasList) return;
    let current = true;
    api.slots().then(
      (list) => {
        if (current) setSlotList(list);
      },
      () => {
        if (current) setSlotList("error");
      },
    );
    return () => {
      current = false;
    };
  }, [mode, hasList, info.slots.passkeys]);

  /** Label and model come from another app: shown without control or formatting characters, long ones cut. */
  const deviceName = (slot: SlotInfo): string =>
    slot.label !== ""
      ? printable(slot.label, MAX_LABEL)
      : slot.kind === "passkey"
        ? t("passkey.unnamed")
        : t("security.devices.unnamed", { platform: slot.platform ?? "" });
  const deviceDetails = (slot: SlotInfo): string =>
    [
      slot.platform,
      slot.model !== null ? printable(slot.model, MAX_MODEL) : slot.modelUnknown ? t("security.devices.modelUnknown") : null,
      t(slot.protection === "biometry" ? "security.devices.protection.biometry"
        : slot.protection === "passcode" ? "security.devices.protection.passcode" : "security.devices.protection.unknown"),
      slot.created === null ? null : t("security.devices.added", { date: formatDate(slot.created) }),
      t("security.devices.id", { id: slot.shortId }),
    ]
      .filter((part): part is string => part !== null && part !== "")
      .join(" · ");

  const fail = (field: "master" | "keyFile" | null, message: string) => {
    setError({ field, message });
    if (field === "master") window.setTimeout(() => masterRef.current?.focus(), 0);
    if (field === "keyFile") window.setTimeout(() => keyFile.inputRef.current?.focus(), 0);
  };

  /** Reads and clears the master input; null (with an inline error) if it is empty. */
  const takeMaster = (): string | null => {
    const input = masterRef.current;
    const value = input?.value ?? "";
    if (value === "") {
      fail("master", t("security.error.enterCurrentMaster"));
      return null;
    }
    if (input) input.value = "";
    setMasterFilled(false);
    return value;
  };

  // Copies that still open with the master (and key file) of before the change; shown after it.
  const [copiesAfterChange, setCopiesAfterChange] = useState<readonly string[]>([]);

  /**
   * After a successful change of the master passphrase or the key file: if copies of the vault
   * open with the old one (GET /api/vault/backups), offer to move them away; else close.
   */
  const finish = async () => {
    let files: string[] = [];
    try {
      files = await api.oldCopies();
    } catch {
      files = []; // e.g. locked meanwhile: the change itself succeeded
    }
    if (files.length === 0) {
      onClose();
      return;
    }
    setBusy(false);
    setMasterDirty(false);
    setCopiesAfterChange(files);
    go("changed");
  };

  /**
   * PUT /api/vault/master with the same master passphrase: the re-entry is the current master and
   * key file, the new master slot gets `choice` as its key file.
   */
  const run = async (choice: (newKey: Uint8Array | null) => KeyFileChoice, newKeyText: string | null, success: string) => {
    if (busy) return;
    if ((masterRef.current?.value ?? "") === "") {
      fail("master", t("security.error.enterCurrentMaster"));
      return;
    }
    setBusy(true);
    setError(null);
    let current: Uint8Array | null = null;
    let newKey: Uint8Array | null = null;
    try {
      // The key file first: a missing one leaves the typed master in place.
      const read = await keyFile.read();
      if (!read.ok) {
        setBusy(false);
        fail("keyFile", read.message);
        return;
      }
      current = read.bytes;
      const master = takeMaster();
      if (master === null) {
        setBusy(false);
        return;
      }
      newKey = newKeyText === null ? null : keyFileBytesFromText(newKeyText);
      await api.setMaster({ master, keyFile: current }, choice(newKey), master); // the frame is zeroed by the client
      await refreshInfo();
      notify(success, "success");
      await finish();
    } catch (err) {
      setBusy(false);
      const failure = unlockFailure(err);
      if (failure === "wrongMaster") fail("master", t("security.error.wrongMaster"));
      else if (failure !== null) {
        keyFile.force();
        fail("keyFile", UNLOCK_FAILURE_MESSAGES[failure]);
      } else if (hasReason(err, "SAME_MASTER") && newKeyText === null) {
        // Nothing would change: the vault changed meanwhile (another tab or the command line).
        await refreshInfo();
        go("status");
        notify(t("security.notify.noKeyFile"), "info");
      } else if (isReadOnlyRefusal(err)) {
        fail(null, err.message);
        await refreshInfo();
      } else if (err instanceof ApiError && err.kind === "invalid") fail(null, err.message);
      else handleError(err);
    } finally {
      current?.fill(0);
      newKey?.fill(0);
    }
  };

  /**
   * Runs `action` with the re-entry the user chose: a passkey, or the typed master and key file. Its refusals are shown
   * inline; `known` may take one of its own first.
   */
  const withReEntry = async (action: (reEntry: ReEntry) => Promise<void>, known?: (err: unknown) => boolean) => {
    if (busy) return;
    if (!via.passkey && (masterRef.current?.value ?? "") === "") {
      fail("master", t("security.error.enterCurrentMaster"));
      return;
    }
    setBusy(true);
    setError(null);
    let current: Uint8Array | null = null;
    try {
      let reEntry: ReEntry;
      if (via.passkey) {
        reEntry = await via.ask();
      } else {
        const read = await keyFile.read();
        if (!read.ok) {
          setBusy(false);
          fail("keyFile", read.message);
          return;
        }
        current = read.bytes;
        const master = takeMaster();
        if (master === null) {
          setBusy(false);
          return;
        }
        reEntry = { master, keyFile: current };
      }
      await action(reEntry);
      setBusy(false);
    } catch (err) {
      setBusy(false);
      const failure = unlockFailure(err);
      if (failure === "wrongMaster") fail("master", t("security.error.wrongMaster"));
      else if (failure !== null) {
        keyFile.force();
        fail("keyFile", UNLOCK_FAILURE_MESSAGES[failure]);
      } else if (isReadOnlyRefusal(err)) {
        fail(null, err.message);
        await refreshInfo();
      } else if (known?.(err)) {
        // shown by the caller
      } else if (err instanceof ApiError && err.kind === "invalid") fail(null, err.message);
      else handleError(err);
    } finally {
      current?.fill(0);
    }
  };

  /** Mode "recovery": the re-entry gets a new code to show. */
  const newCode = (e: FormEvent) => {
    e.preventDefault();
    void withReEntry(async (reEntry) => setOffer(await api.newRecoveryCode(reEntry)));
  };

  /** Mode "removeDevice": the re-entry removes the chosen passkey or device slot; then the re-key is offered. */
  const removeDevice = (e: FormEvent) => {
    e.preventDefault();
    if (device === null) return;
    const label = deviceName(device);
    void withReEntry(
      async (reEntry) => {
        await api.removeSlot(reEntry, device.id);
        await refreshInfo();
        notify(t(device.kind === "passkey" ? "passkey.notify.removed" : "security.notify.deviceRemoved", { label }), "success");
        setSlotList(null);
        go("deviceRemoved");
      },
      (err) => {
        if (!hasReason(err, "SLOT_NOT_FOUND") && !hasReason(err, "SLOT_NOT_REMOVABLE")) return false;
        fail(null, (err as ApiError).message);
        setSlotList(null);
        return true;
      },
    );
  };

  /** Mode "addPasskey": the re-entry and the name get what the browser needs to create a passkey. */
  const offerPasskey = (e: FormEvent) => {
    e.preventDefault();
    void withReEntry(async (reEntry) => {
      const next = await api.offerPasskey(reEntry, passkeyName);
      openOffer.current = next.challenge;
      setCreated(null);
      setPasskeyOffer(next);
      go("createPasskey");
    });
  };

  /**
   * Mode "createPasskey", after a click of its own, as some browsers ask for a passkey only then: creates the passkey
   * and asks for it once, as an unlock will; that answer makes the slot. Asked again if only the second step failed.
   */
  const addPasskey = async () => {
    if (busy || passkeyOffer === null) return;
    setBusy(true);
    setError(null);
    try {
      const passkey = created ?? (await createPasskey(passkeyOffer, info.vault.name));
      setCreated(passkey);
      const slot = await api.addPasskey(await confirmPasskey(passkeyOffer, passkey), passkey.transports);
      openOffer.current = null; // used up
      notify(t("passkey.notify.added", { label: deviceName(slot) }), "success");
      setPasskeyOffer(null);
      setCreated(null);
      setPasskeyName("");
      setSlotList(null);
      await refreshInfo();
      go("status");
    } catch (err) {
      if (isReadOnlyRefusal(err)) void refreshInfo();
      if (err instanceof PasskeyError ? err.problem !== "cancelled" : true) {
        // this passkey cannot be added: the next try starts over, with a new offer
        setCreated(null);
        setPasskeyOffer(null);
        dropOffer();
        go("addPasskey");
      }
      if (err instanceof ApiError && err.kind === "invalid") fail(null, err.message);
      else handleError(err);
    } finally {
      setBusy(false);
    }
  };

  const cancelPasskey = () => {
    dropOffer();
    setPasskeyOffer(null);
    setCreated(null);
    go("status");
  };

  const testPasskey = async (slot: SlotInfo) => {
    if (testing !== null) return;
    setTesting(slot.id);
    try {
      const opened = await api.testPasskey(await askPasskey(slot.id));
      notify(t("passkey.notify.tested", { label: deviceName(opened) }), "success");
    } catch (err) {
      handleError(err);
    } finally {
      setTesting(null);
    }
  };

  /** Mode "removeMaster": always confirmed with a passkey, which proves that one still opens the vault. */
  const removeMaster = async (e: FormEvent) => {
    e.preventDefault();
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      await api.removeMaster({ passkey: await askPasskey() });
      await refreshInfo();
      notify(t("passkey.master.removed"), "success");
      await finish();
    } catch (err) {
      setBusy(false);
      if (isReadOnlyRefusal(err)) void refreshInfo();
      if (err instanceof ApiError && err.kind === "invalid") fail(null, err.message);
      else handleError(err);
    }
  };

  const commitCode = async (groups: [string, string]) => {
    if (offer === null) return;
    const sequence = offer.sequence;
    await api.commitRecoveryCode(groups);
    setOffer(null);
    await refreshInfo();
    notify(t("security.notify.recoveryCodeSet", { sequence: String(sequence) }), "success");
    setChangedCode(sequence);
    await finish();
  };

  const codeFailed = (err: unknown) => {
    setOffer(null);
    if (hasReason(err, "RECOVERY_CODE_NOT_SAVED") || hasReason(err, "RECOVERY_CODE_EXPIRED")) {
      fail(null, (err as ApiError).message);
    } else if (isReadOnlyRefusal(err)) {
      fail(null, err.message);
      void refreshInfo();
    } else handleError(err);
  };

  const protect = (e: FormEvent) => {
    e.preventDefault();
    if (keyText === null) return;
    void run(
      (newKey) => (newKey === null ? { kind: "none" } : { kind: "file", bytes: newKey }),
      keyText,
      protectedByKey
        ? t("security.notify.keyFileReplaced")
        : t("security.notify.keyFileAdded"),
    );
  };

  const remove = (e: FormEvent) => {
    e.preventDefault();
    void run(() => ({ kind: "none" }), null, t("security.notify.keyFileRemoved"));
  };

  const title =
    mode === "add"
      ? protectedByKey
        ? t("security.action.replaceKeyFile")
        : t("security.action.addKeyFile")
      : mode === "remove"
        ? t("security.title.removeKeyFile")
        : mode === "master"
          ? t(hasMaster ? "security.action.changeMaster" : "passkey.master.set")
          : mode === "changed"
            ? t("security.title.copies")
            : mode === "recovery"
              ? t("security.title.newRecoveryCode")
              : mode === "removeDevice"
                ? t(device?.kind === "passkey" ? "passkey.remove.title" : "security.title.removeDevice")
                : mode === "deviceRemoved"
                  ? t(device?.kind === "passkey" ? "passkey.removed.title" : "security.title.deviceRemoved")
                  : mode === "addPasskey" || mode === "createPasskey"
                    ? t("passkey.add.title")
                    : mode === "removeMaster"
                      ? t("passkey.master.removeTitle")
                      : t("security.title");

  // In "add" a new key file was already generated and offered as a download: closing throws it away.
  // A new recovery code shown and not saved yet is thrown away too (the current one stays valid).
  const dirty =
    mode === "add" || ((mode === "remove" || mode === "recovery" || mode === "removeDevice") && masterFilled)
    || (mode === "master" && masterDirty)
    || (mode === "recovery" && offer !== null)
    || (mode === "addPasskey" && (masterFilled || passkeyName !== "")) || mode === "createPasskey";

  const masterField = (
    <PassphraseInput
      label={t("security.field.currentMaster")}
      inputRef={masterRef}
      disabled={busy}
      invalid={error?.field === "master"}
      onInput={() => {
        setMasterFilled((masterRef.current?.value ?? "") !== "");
        if (error?.field === "master") setError(null);
      }}
    />
  );

  const currentKeyFileField = keyFile.needed ? (
    <KeyFilePicker
      label={mode === "add" ? t("security.field.currentKeyFile") : t("security.field.keyFile")}
      inputRef={keyFile.inputRef}
      disabled={busy}
      invalid={error?.field === "keyFile"}
      onChange={() => {
        if (error?.field === "keyFile") setError(null);
      }}
      hint={
        <>{rich("security.field.keyFileHint", { file: <span className="mono">{keyFileName(info.vault.name)}</span> })}</>
      }
    />
  ) : null;

  /** The fields of a re-entry that a passkey can give as well. */
  const reEntryFields = (
    <>
      {via.choice}
      {via.passkey ? null : (
        <>
          {masterField}
          {currentKeyFileField}
        </>
      )}
    </>
  );

  /** What opens the vault, in one line. */
  const withPasskeys = info.slots.passkeys > 0;
  const status = !hasMaster
    ? ({ title: "passkey.status.title", text: "passkey.status.text" } as const)
    : protectedByKey
      ? withPasskeys
        ? ({ title: "passkey.status.keyFileTitle", text: "passkey.status.keyFileText" } as const)
        : ({ title: "security.status.keyFile", text: "security.status.keyFileText" } as const)
      : withPasskeys
        ? ({ title: "passkey.status.eitherTitle", text: "passkey.status.eitherText" } as const)
        : ({ title: "security.status.masterOnly", text: "security.status.masterOnlyText" } as const);

  const canUsePasskeys = passkeysSupported();
  const passkeySlots = Array.isArray(slotList) ? slotList.filter((slot) => slot.kind === "passkey" && !slot.newer) : [];

  const readOnly = info.readOnly !== null;
  const readOnlyTitle = writeTitle(info);
  const ro = useReadOnlyControl();

  const errorLine = error ? (
    <p className="form-error" role="alert">
      {error.message}
    </p>
  ) : null;

  return (
    <Dialog title={title} onClose={onClose} busy={busy} dirty={dirty} tone={mode === "remove" || mode === "removeDevice" || mode === "removeMaster" ? "danger" : "default"} viewKey={mode}>
      {ro.reason}
      {mode === "status" ? (
        <>
          <div className={`security-status${protectedByKey ? " is-on" : ""}`}>
            <ShieldIcon />
            <div>
              <strong>
                {t(status.title)}
              </strong>
              <p className="small muted">
                {t(status.text)}
              </p>
            </div>
          </div>
          {hasMaster ? <KeyFileExplainer /> : null}
          {info.keyFile.preloaded ? (
            <p className="keyfile-note small">
              <ShieldIcon className="icon-inline" /> {t("security.status.preloaded")}
            </p>
          ) : null}
          {hasMaster ? (
            <div className="dialog-actions">
              {protectedByKey ? (
                <>
                  <button type="button" className="button button-danger-ghost" onClick={() => go("remove")} disabled={readOnly} {...ro.a11y} title={readOnlyTitle}>
                    {t("security.action.removeKeyFile")}
                  </button>
                  <button type="button" className="button button-primary" onClick={() => go("add")} disabled={readOnly} {...ro.a11y} title={readOnlyTitle} data-autofocus>
                    {t("security.action.replaceKeyFile")}
                  </button>
                </>
              ) : (
                <button type="button" className="button button-primary" onClick={() => go("add")} disabled={readOnly} {...ro.a11y} title={readOnlyTitle} data-autofocus>
                  {t("security.action.addKeyFile")}
                </button>
              )}
            </div>
          ) : null}
          {readOnly ? (
            <p className="small muted" role="note">
              {t("security.status.readOnly")}
            </p>
          ) : null}
          <div className="security-section">
            <h3>
              <KeyIcon className="icon-inline" /> {t("security.master.heading")}
            </h3>
            <p className="small muted">{t(hasMaster ? "security.master.text" : "passkey.master.none")}</p>
            <div className="dialog-actions">
              {hasMaster && info.slots.passkeys > 0 ? (
                <button type="button" className="button button-danger-ghost" onClick={() => go("removeMaster")} disabled={readOnly || !canUsePasskeys} {...ro.a11y} title={readOnlyTitle}>
                  {t("passkey.master.remove")}
                </button>
              ) : null}
              <button type="button" className="button" onClick={() => go("master")} disabled={readOnly} {...ro.a11y} title={readOnlyTitle}>
                {t(hasMaster ? "security.action.changeMaster" : "passkey.master.set")}
              </button>
            </div>
          </div>
          <div className="security-section">
            <h3>
              <KeyIcon className="icon-inline" /> {t("passkey.list.heading")}
            </h3>
            <p className="small muted">{t("passkey.list.text")}</p>
            {info.slots.passkeys === 0 ? (
              <p className="small muted">{t("passkey.list.none")}</p>
            ) : slotList === null ? (
              <p className="small muted" role="status">
                {t("security.devices.loading")}
              </p>
            ) : slotList === "error" ? (
              <p className="small" role="alert">
                {t("security.devices.loadFailed")}
              </p>
            ) : (
              <ul className="device-slots">
                {passkeySlots.map((slot) => (
                  <li key={slot.id}>
                    <div>
                      <strong>{deviceName(slot)}</strong>
                      <div className="small muted">
                        {[slot.created === null ? null : t("passkey.list.added", { date: formatDate(slot.created) }), t("security.devices.id", { id: slot.shortId })]
                          .filter((part) => part !== null)
                          .join(" · ")}
                      </div>
                    </div>
                    <div className="dialog-actions">
                      <button
                        type="button"
                        className="button button-sm"
                        onClick={() => void testPasskey(slot)}
                        disabled={testing !== null || !canUsePasskeys}
                        aria-label={t("passkey.action.testLabel", { label: deviceName(slot) })}
                      >
                        {testing === slot.id ? <span className="spinner" aria-hidden="true" /> : null}
                        {t("passkey.action.test")}
                      </button>
                      <button
                        type="button"
                        className="button button-sm button-danger-ghost"
                        onClick={() => {
                          setDevice(slot);
                          go("removeDevice");
                        }}
                        disabled={readOnly || !slot.removable || testing !== null}
                        {...ro.a11y}
                        title={readOnlyTitle}
                        aria-label={t("passkey.action.removeLabel", { label: deviceName(slot) })}
                      >
                        {t("common.remove")}
                      </button>
                    </div>
                  </li>
                ))}
              </ul>
            )}
            {canUsePasskeys ? null : <p className="small muted">{t("passkey.list.unsupported")}</p>}
            <div className="dialog-actions">
              <button type="button" className="button" onClick={() => go("addPasskey")} disabled={readOnly || !canUsePasskeys || testing !== null} {...ro.a11y} title={readOnlyTitle}>
                {t("passkey.action.add")}
              </button>
            </div>
          </div>
          <div className="security-section">
            <h3>
              <ShieldIcon className="icon-inline" /> {t("security.recovery.heading")}
            </h3>
            <p className="small muted">
              {info.recoveryCode?.exists && !hasMaster
                ? t("passkey.recovery.exists", { sequence: String(info.recoveryCode.sequence ?? "") })
                : info.recoveryCode?.exists
                ? info.recoveryCode.created
                  ? t("security.recovery.existsCreated", {
                      sequence: String(info.recoveryCode.sequence ?? ""),
                      date: formatDate(info.recoveryCode.created),
                    })
                  : t("security.recovery.exists", { sequence: String(info.recoveryCode.sequence ?? "") })
                : t("security.recovery.none")}
            </p>
            <p className="small muted">
              {t("security.recovery.renew")}
            </p>
            <div className="dialog-actions">
              <button type="button" className="button" onClick={() => go("recovery")} disabled={readOnly} {...ro.a11y} title={readOnlyTitle}>
                {t("security.action.newRecoveryCode")}
              </button>
            </div>
          </div>
          {hasDevices ? (
            <div className="security-section">
              <h3>
                <KeyIcon className="icon-inline" /> {t("security.devices.heading")}
              </h3>
              <p className="small muted">{t("security.devices.text")}</p>
              {slotList === null ? (
                <p className="small muted" role="status">
                  {t("security.devices.loading")}
                </p>
              ) : slotList === "error" ? (
                <p className="small" role="alert">
                  {t("security.devices.loadFailed")}
                </p>
              ) : (
                <>
                  <ul className="device-slots">
                    {slotList
                      .filter((slot) => slot.kind === "device" && !slot.newer)
                      .map((slot) => (
                        <li key={slot.id}>
                          <div>
                            <strong>{deviceName(slot)}</strong>
                            <div className="small muted">{deviceDetails(slot)}</div>
                            {slot.protection === "passcode" ? (
                              <p className="small warning">
                                <AlertIcon /> {t("security.devices.passcodeWarning", { label: deviceName(slot) })}
                              </p>
                            ) : null}
                          </div>
                          <button
                            type="button"
                            className="button button-sm button-danger-ghost"
                            onClick={() => {
                              setDevice(slot);
                              go("removeDevice");
                            }}
                            disabled={readOnly || !slot.removable}
                            {...ro.a11y}
                            title={readOnlyTitle}
                            aria-label={t("security.devices.removeLabel", { label: deviceName(slot) })}
                          >
                            {t("common.remove")}
                          </button>
                        </li>
                      ))}
                  </ul>
                  {slotList.some((slot) => slot.newer) ? (
                    <p className="small muted">
                      {t("security.devices.newer", { count: slotList.filter((slot) => slot.newer).length })}
                    </p>
                  ) : null}
                </>
              )}
            </div>
          ) : null}
          {onRekey !== undefined ? (
            <div className="security-section">
              <h3>
                <AlertIcon className="icon-inline" /> {t("rekey.section.heading")}
              </h3>
              <p className="small muted">{t("rekey.section.text")}</p>
              {info.rotation ? (
                <p className="small">{t("rekey.section.rotation", { count: info.rotation.open })}</p>
              ) : null}
              <div className="dialog-actions">
                {info.rotation && onOpenRotation !== undefined ? (
                  <button type="button" className="button" onClick={onOpenRotation}>
                    {t("rekey.section.openRotation")}
                  </button>
                ) : null}
                <button type="button" className="button button-danger-ghost" onClick={onRekey} disabled={readOnly} {...ro.a11y} title={readOnlyTitle}>
                  {t("rekey.section.open")}
                </button>
              </div>
            </div>
          ) : null}
          <OldCopies />
          <div className="security-section security-about">
            <h3>{t("security.about.heading")}</h3>
            <p className="small muted">
              <AppVersion version={info.version} />
            </p>
            <p className="small muted">{t("security.about.noUpdateCheck")}</p>
          </div>
        </>
      ) : null}

      {mode === "changed" ? (
        <>
          <p className="small dialog-lead">
            {changedCode === null
              ? t("security.changed.default")
              : t("security.changed.recoveryCodeSet", { sequence: String(changedCode) })}
          </p>
          <OldCopies initial={copiesAfterChange} afterChange />
          <div className="dialog-actions">
            <button type="button" className="button button-primary" onClick={onClose} data-autofocus>
              {t("common.done")}
            </button>
          </div>
        </>
      ) : null}

      {mode === "master" ? (
        <ChangeMasterForm
          onBack={() => {
            setMasterDirty(false);
            go("status");
          }}
          onDone={() => void finish()}
          onBusyChange={setBusy}
          onDirtyChange={setMasterDirty}
        />
      ) : null}

      {mode === "add" ? (
        <form onSubmit={protect} noValidate className="form" aria-busy={busy}>
          {protectedByKey ? (
            <p className="small muted dialog-lead">
              {t("security.add.replaces")}
            </p>
          ) : null}
          <KeyFileSetup onReady={setKeyText} disabled={busy} />
          {masterField}
          {currentKeyFileField}
          <p className="small muted">{t("security.passwordsUnchanged")}</p>
          {errorLine}
          <div className="dialog-actions">
            <button type="button" className="button" onClick={() => go("status")} disabled={busy}>
              {t("common.back")}
            </button>
            <button type="submit" className="button button-primary" disabled={busy || keyText === null || readOnly} title={readOnlyTitle} {...ro.a11y}>
              {busy ? <span className="spinner" aria-hidden="true" /> : null}
              {busy ? t("security.action.protecting") : protectedByKey ? t("security.action.useNewKeyFile") : t("security.action.protectVault")}
            </button>
          </div>
        </form>
      ) : null}

      {mode === "recovery" && offer === null ? (
        <form onSubmit={newCode} noValidate className="form" aria-busy={busy}>
          <p className="small muted dialog-lead">
            {t("security.recovery.lead")}
          </p>
          {reEntryFields}
          {errorLine}
          <div className="dialog-actions">
            <button type="button" className="button" onClick={() => go("status")} disabled={busy}>
              {t("common.back")}
            </button>
            <button type="submit" className="button button-primary" disabled={busy || readOnly} title={readOnlyTitle} {...ro.a11y}>
              {busy ? <span className="spinner" aria-hidden="true" /> : null}
              {t("security.action.showNewCode")}
            </button>
          </div>
        </form>
      ) : null}

      {mode === "recovery" && offer !== null ? (
        <RecoveryCodeSteps
          key={offer.code}
          offer={offer}
          vaultName={info.vault.name}
          onCommit={commitCode}
          onCancel={() => go("status")}
          onError={codeFailed}
        />
      ) : null}

      {mode === "removeDevice" && device !== null ? (
        <form onSubmit={removeDevice} noValidate className="form" aria-busy={busy}>
          <p className="small dialog-lead">
            {device.kind === "passkey"
              ? t("passkey.remove.lead", { label: deviceName(device) })
              : t("security.device.lead", { label: deviceName(device), details: deviceDetails(device) })}
          </p>
          <p className="warning small">
            <AlertIcon /> {t(device.kind === "passkey" ? "passkey.remove.warning" : "security.device.warning")}
          </p>
          {reEntryFields}
          {errorLine}
          <div className="dialog-actions">
            <button type="button" className="button" onClick={() => go("status")} disabled={busy} data-autofocus>
              {t("common.cancel")}
            </button>
            <button type="submit" className="button button-danger" disabled={busy || readOnly} title={readOnlyTitle} {...ro.a11y}>
              {busy ? <span className="spinner" aria-hidden="true" /> : null}
              {device.kind === "passkey"
                ? t(busy ? "passkey.remove.removing" : "passkey.remove.submit")
                : t(busy ? "security.action.removingDevice" : "security.action.removeDevice")}
            </button>
          </div>
        </form>
      ) : null}

      {mode === "deviceRemoved" && device !== null ? (
        <>
          <p className="small dialog-lead">
            {t(device.kind === "passkey" ? "passkey.removed.text" : "security.device.removed", { label: deviceName(device) })}
          </p>
          <p className="small">{t(device.kind === "passkey" ? "passkey.removed.rekeyAdvice" : "security.device.rekeyAdvice")}</p>
          <div className="dialog-actions">
            {onRekey !== undefined ? (
              <button type="button" className="button button-danger-ghost" onClick={onRekey}>
                {t("security.action.rekeyNow")}
              </button>
            ) : null}
            <button type="button" className="button button-primary" onClick={onClose} data-autofocus>
              {t("common.done")}
            </button>
          </div>
        </>
      ) : null}

      {mode === "addPasskey" ? (
        <form onSubmit={offerPasskey} noValidate className="form" aria-busy={busy}>
          <p className="small muted dialog-lead">{t("passkey.add.lead")}</p>
          <TextField
            label={t("passkey.add.name")}
            value={passkeyName}
            onChange={setPasskeyName}
            placeholder={t("passkey.add.namePlaceholder")}
            hint={t("passkey.add.nameHint")}
            maxLength={64}
            autoFocus
          />
          {reEntryFields}
          {errorLine}
          <div className="dialog-actions">
            <button type="button" className="button" onClick={() => go("status")} disabled={busy}>
              {t("common.back")}
            </button>
            <button type="submit" className="button button-primary" disabled={busy || readOnly} title={readOnlyTitle} {...ro.a11y}>
              {busy ? <span className="spinner" aria-hidden="true" /> : null}
              {busy ? t("passkey.add.checking") : t("passkey.add.next")}
            </button>
          </div>
        </form>
      ) : null}

      {mode === "createPasskey" ? (
        <>
          <p className="dialog-lead">{t(created === null ? "passkey.create.lead" : "passkey.create.confirmLead")}</p>
          {errorLine}
          {created !== null && !busy ? <p className="small muted">{t("passkey.create.leftover")}</p> : null}
          <div className="dialog-actions">
            <button type="button" className="button" onClick={cancelPasskey} disabled={busy}>
              {t("common.cancel")}
            </button>
            <button type="button" className="button button-primary" onClick={() => void addPasskey()} disabled={busy || readOnly} data-autofocus>
              {busy ? <span className="spinner" aria-hidden="true" /> : null}
              {t(busy ? "passkey.create.waiting" : created === null ? "passkey.create.submit" : "passkey.create.confirm")}
            </button>
          </div>
        </>
      ) : null}

      {mode === "removeMaster" ? (
        <form onSubmit={(e) => void removeMaster(e)} noValidate className="form" aria-busy={busy}>
          <p className="small dialog-lead">
            {t("passkey.master.removeLead")} {protectedByKey ? t("passkey.master.removeKeyFile") : null}
          </p>
          <p className="warning small">
            <AlertIcon /> {t("passkey.master.removeWarning")}
          </p>
          <p className="field-hint">{t("passkey.reEntry.hint")}</p>
          {errorLine}
          <div className="dialog-actions">
            <button type="button" className="button" onClick={() => go("status")} disabled={busy} data-autofocus>
              {t("common.cancel")}
            </button>
            <button type="submit" className="button button-danger" disabled={busy || readOnly} title={readOnlyTitle} {...ro.a11y}>
              {busy ? <span className="spinner" aria-hidden="true" /> : null}
              {busy ? t("passkey.reEntry.waiting") : t("passkey.master.remove")}
            </button>
          </div>
        </form>
      ) : null}

      {mode === "remove" ? (
        <form onSubmit={remove} noValidate className="form" aria-busy={busy}>
          <p className="warning small">
            <AlertIcon /> {t("security.remove.warning")}
          </p>
          <p className="small muted dialog-lead">{t("security.passwordsUnchanged")}</p>
          {masterField}
          {currentKeyFileField}
          {errorLine}
          <div className="dialog-actions">
            <button type="button" className="button" onClick={() => go("status")} disabled={busy} data-autofocus>
              {t("common.cancel")}
            </button>
            <button type="submit" className="button button-danger" disabled={busy || readOnly} title={readOnlyTitle} {...ro.a11y}>
              {busy ? <span className="spinner" aria-hidden="true" /> : null}
              {t("security.action.removeKeyFile")}
            </button>
          </div>
        </form>
      ) : null}
    </Dialog>
  );
}
