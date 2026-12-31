import { useCallback, useEffect, useId, useImperativeHandle, useRef, useState, type KeyboardEvent, type Ref } from "react";
import { api, isFatal, vaultFailure, vaultFailureMessage } from "../api/client";
import type { VaultList } from "../api/types";
import { useApp } from "../context";
import { useI18n } from "../i18n";
import { ConfirmDialog } from "./Dialog";
import { CheckIcon, ChevronIcon, EditIcon, PlusIcon, SyncIcon, VaultIcon } from "./Icons";
import { JoinVaultDialog } from "./JoinVaultDialog";
import { ManageVaultsDialog } from "./ManageVaultsDialog";
import { NewVaultDialog } from "./NewVaultDialog";

export interface SwitcherHandle {
  open: () => void;
}

interface VaultSwitcherProps {
  /** The current vault is unlocked: switching asks first and locks it. */
  unlocked: boolean;
  ref?: Ref<SwitcherHandle>;
  /** A conflict copy was merged into the open vault: its entries changed. */
  onMerged?: () => void;
}

/** Menu button showing the current vault; lists all vaults and offers "New vault…". */
export function VaultSwitcher({ unlocked, ref, onMerged }: VaultSwitcherProps) {
  const { info, clipboard, notify, handleError, reload } = useApp();
  const { t } = useI18n();
  const current = info.vault.name;
  const [open, setOpen] = useState(false);
  const [list, setList] = useState<VaultList | null>(null);
  const [confirm, setConfirm] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);
  const [joining, setJoining] = useState(false);
  const [managing, setManaging] = useState(false);
  const [busy, setBusy] = useState(false);
  const rootRef = useRef<HTMLDivElement>(null);
  const buttonRef = useRef<HTMLButtonElement>(null);
  const menuRef = useRef<HTMLUListElement>(null);
  const menuId = useId();

  const loadList = useCallback(async () => {
    try {
      setList(await api.listVaults());
    } catch (err) {
      setOpen(false);
      handleError(err);
    }
  }, [handleError]);

  const openMenu = useCallback(() => {
    setOpen(true);
    void loadList();
  }, [loadList]);

  useImperativeHandle(ref, () => ({ open: () => openMenu() }), [openMenu]);

  const close = (returnFocus: boolean) => {
    setOpen(false);
    if (returnFocus) buttonRef.current?.focus();
  };

  // Close on a click outside.
  useEffect(() => {
    if (!open) return;
    const onDown = (e: PointerEvent) => {
      if (!rootRef.current?.contains(e.target as Node)) setOpen(false);
    };
    document.addEventListener("pointerdown", onDown);
    return () => document.removeEventListener("pointerdown", onDown);
  }, [open]);

  // Focus the current vault (or the first item) when the menu opens or the list arrives.
  useEffect(() => {
    if (!open || !menuRef.current) return;
    const items = menuItems(menuRef.current);
    (items.find((el) => el.getAttribute("aria-checked") === "true") ?? items[0])?.focus();
  }, [open, list]);

  const onMenuKeyDown = (e: KeyboardEvent<HTMLUListElement>) => {
    if (!menuRef.current) return;
    const items = menuItems(menuRef.current);
    const index = items.indexOf(document.activeElement as HTMLElement);
    const focusAt = (i: number) => items[(i + items.length) % items.length]?.focus();
    switch (e.key) {
      case "ArrowDown":
        e.preventDefault();
        focusAt(index + 1);
        break;
      case "ArrowUp":
        e.preventDefault();
        focusAt(index - 1);
        break;
      case "Home":
        e.preventDefault();
        focusAt(0);
        break;
      case "End":
        e.preventDefault();
        focusAt(items.length - 1);
        break;
      case "Escape":
        e.preventDefault();
        e.stopPropagation();
        close(true);
        break;
      case "Tab":
        setOpen(false);
        break;
    }
  };

  const switchTo = async (name: string) => {
    setBusy(true);
    try {
      if (unlocked) await clipboard.flush();
      await api.openVault(name);
      setConfirm(null);
      await reload();
    } catch (err) {
      setConfirm(null);
      const failure = vaultFailure(err);
      if (failure === null) handleError(err);
      else notify(vaultFailureMessage(failure, name), "error");
      // The server may have changed state before failing: re-read state and list.
      if (!isFatal(err)) {
        void api.listVaults().then(setList, () => undefined);
        await reload();
      }
    } finally {
      setBusy(false);
    }
  };

  const choose = (name: string) => {
    close(true);
    if (name === current) return;
    if (unlocked) setConfirm(name);
    else void switchTo(name);
  };

  const vaults = list?.vaults ?? [{ name: current }];

  return (
    <div className="switcher" ref={rootRef}>
      <button
        ref={buttonRef}
        type="button"
        className="switcher-button"
        aria-haspopup="menu"
        aria-expanded={open}
        aria-controls={open ? menuId : undefined}
        aria-label={t("vault.switcher.button", { name: current })}
        aria-busy={busy || undefined}
        onClick={() => {
          if (busy) return;
          if (open) close(false);
          else openMenu();
        }}
        onKeyDown={(e) => {
          if (!open && !busy && (e.key === "ArrowDown" || e.key === "ArrowUp")) {
            e.preventDefault();
            openMenu();
          }
        }}
      >
        {busy ? <span className="spinner" aria-hidden="true" /> : <VaultIcon />}
        <span className="switcher-prefix">{t("vault.switcher.prefix")}</span>
        <span className="switcher-name">{current}</span>
        <ChevronIcon className="switcher-chevron" />
      </button>

      {open ? (
        <div className="switcher-popover">
          <ul id={menuId} ref={menuRef} role="menu" aria-label={t("vault.switcher.menu")} className="menu" onKeyDown={onMenuKeyDown}>
            {vaults.map((v) => (
              <li key={v.name} role="none">
                <button
                  type="button"
                  role="menuitemradio"
                  aria-checked={v.name === current}
                  tabIndex={-1}
                  className="menu-item"
                  onClick={() => choose(v.name)}
                >
                  <span className="menu-item-label">{v.name}</span>
                  {v.name === current ? <CheckIcon className="menu-check" /> : null}
                </button>
              </li>
            ))}
            {list === null ? (
              <li role="none" className="menu-loading">
                <span className="spinner" aria-hidden="true" /> {t("vault.switcher.loading")}
              </li>
            ) : null}
            <li role="separator" className="menu-separator" />
            <li role="none">
              <button
                type="button"
                role="menuitem"
                tabIndex={-1}
                className="menu-item"
                onClick={() => {
                  close(false);
                  setCreating(true);
                }}
              >
                <PlusIcon /> <span className="menu-item-label">{t("vault.switcher.newVault")}</span>
              </button>
            </li>
            <li role="none">
              <button
                type="button"
                role="menuitem"
                tabIndex={-1}
                className="menu-item"
                onClick={() => {
                  close(true);
                  setJoining(true);
                }}
              >
                <SyncIcon /> <span className="menu-item-label">{t("sync.join.menu")}</span>
              </button>
            </li>
            <li role="none">
              <button
                type="button"
                role="menuitem"
                tabIndex={-1}
                className="menu-item"
                onClick={() => {
                  close(true);
                  setManaging(true);
                }}
              >
                <EditIcon /> <span className="menu-item-label">{t("vault.switcher.manage")}</span>
              </button>
            </li>
          </ul>
          {list ? (
            <p className="menu-foot" title={list.directory}>
              {list.directory}
            </p>
          ) : null}
        </div>
      ) : null}

      {confirm !== null ? (
        <ConfirmDialog
          title={t("vault.switcher.confirmTitle", { name: confirm })}
          confirmLabel={t("vault.switcher.confirm")}
          onClose={() => setConfirm(null)}
          onConfirm={() => switchTo(confirm)}
        >
          <p>{t("vault.locksName", { name: current })}</p>
        </ConfirmDialog>
      ) : null}
      {managing ? <ManageVaultsDialog unlocked={unlocked} onClose={() => setManaging(false)} {...(onMerged ? { onMerged } : {})} /> : null}
      {joining ? <JoinVaultDialog existing={(list?.vaults ?? []).map((v) => v.name)} unlocked={unlocked} onClose={() => setJoining(false)} /> : null}
      {creating ? (
        <NewVaultDialog
          existing={(list?.vaults ?? []).map((v) => v.name)}
          unlocked={unlocked}
          onClose={() => setCreating(false)}
        />
      ) : null}
    </div>
  );
}

function menuItems(menu: HTMLElement): HTMLElement[] {
  return [...menu.querySelectorAll<HTMLElement>('[role="menuitem"], [role="menuitemradio"]')];
}
