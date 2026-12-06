import { useEffect, useId, useRef, useState, type KeyboardEvent, type ReactNode } from "react";
import { ChevronIcon } from "./Icons";

export interface MenuAction {
  label: string;
  icon?: ReactNode;
  onSelect: () => void;
  /** Shown but not selectable; `title` says why. */
  disabled?: boolean;
  title?: string;
  /** Id of the element that says why the item is disabled (aria-describedby). */
  describedBy?: string;
}

interface MenuButtonProps {
  label: ReactNode;
  /** Accessible name of the button and the menu. */
  name: string;
  items: readonly MenuAction[];
  className?: string;
}

/** Button that opens a small action menu (role="menu", arrow keys, Escape, click outside). */
export function MenuButton({ label, name, items, className = "button" }: MenuButtonProps) {
  const [open, setOpen] = useState(false);
  const rootRef = useRef<HTMLDivElement>(null);
  const buttonRef = useRef<HTMLButtonElement>(null);
  const menuRef = useRef<HTMLUListElement>(null);
  const menuId = useId();

  useEffect(() => {
    if (!open) return;
    const onDown = (e: PointerEvent) => {
      if (!rootRef.current?.contains(e.target as Node)) setOpen(false);
    };
    document.addEventListener("pointerdown", onDown);
    menuRef.current?.querySelector<HTMLElement>('[role="menuitem"]:not([disabled])')?.focus();
    return () => document.removeEventListener("pointerdown", onDown);
  }, [open]);

  const close = (returnFocus: boolean) => {
    setOpen(false);
    if (returnFocus) buttonRef.current?.focus();
  };

  const onMenuKeyDown = (e: KeyboardEvent<HTMLUListElement>) => {
    if (!menuRef.current) return;
    const nodes = [...menuRef.current.querySelectorAll<HTMLElement>('[role="menuitem"]:not([disabled])')];
    const index = nodes.indexOf(document.activeElement as HTMLElement);
    const focusAt = (i: number) => nodes[(i + nodes.length) % nodes.length]?.focus();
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
        focusAt(nodes.length - 1);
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

  return (
    <div className="menu-button" ref={rootRef}>
      <button
        ref={buttonRef}
        type="button"
        className={className}
        aria-haspopup="menu"
        aria-expanded={open}
        aria-controls={open ? menuId : undefined}
        onClick={() => (open ? close(false) : setOpen(true))}
        onKeyDown={(e) => {
          if (!open && (e.key === "ArrowDown" || e.key === "ArrowUp")) {
            e.preventDefault();
            setOpen(true);
          }
        }}
      >
        {label}
        <ChevronIcon className="menu-button-chevron" />
      </button>
      {open ? (
        <div className="menu-popover">
          <ul id={menuId} ref={menuRef} role="menu" aria-label={name} className="menu" onKeyDown={onMenuKeyDown}>
            {items.map((item) => (
              <li key={item.label} role="none">
                <button
                  type="button"
                  role="menuitem"
                  tabIndex={-1}
                  className="menu-item"
                  disabled={item.disabled}
                  aria-disabled={item.disabled || undefined}
                  title={item.title}
                  aria-describedby={item.describedBy}
                  onClick={() => {
                    close(true); // a dialog opened by the action returns focus to the button
                    item.onSelect();
                  }}
                >
                  {item.icon}
                  <span className="menu-item-label">{item.label}</span>
                </button>
              </li>
            ))}
          </ul>
        </div>
      ) : null}
    </div>
  );
}
