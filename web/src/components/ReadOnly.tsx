import { useId } from "react";
import type { ReadOnlyInfo, StateInfo } from "../api/types";
import { useApp } from "../context";
import { AlertIcon, CopyIcon } from "./Icons";

/** Title of a writing action that is disabled because the vault is read-only. */
export const READ_ONLY_HINT = "Not available: the vault is read-only.";

/** The title for a writing action: READ_ONLY_HINT on a read-only vault, else `otherwise`. */
export function writeTitle(info: StateInfo, otherwise?: string): string | undefined {
  return info.readOnly !== null ? READ_ONLY_HINT : otherwise;
}

/**
 * Accessibility of the controls a read-only vault disables: spread `a11y` onto each (it adds
 * aria-disabled and aria-describedby, the controls stay `disabled`), and render `reason` once in
 * the same component: a visually hidden element with the reason the description points to.
 */
export function useReadOnlyControl() {
  const { info } = useApp();
  const id = useId();
  const readOnly = info.readOnly !== null;
  const a11y: { "aria-disabled"?: true; "aria-describedby"?: string } = readOnly ? { "aria-disabled": true, "aria-describedby": id } : {};
  const reason = info.readOnly !== null ? (
    <span id={id} className="sr-only">
      {READ_ONLY_HINT} {info.readOnly.message}
    </span>
  ) : null;
  return { readOnly, a11y, reason, id: readOnly ? id : undefined };
}

/** The vault is open read-only (state.readOnly): shown on the lock screen and above the entries. */
export function ReadOnlyBanner({ readOnly }: { readOnly: ReadOnlyInfo | null }) {
  if (readOnly === null) return null;
  return (
    <section className="warning read-only-banner" aria-label="Read-only vault">
      <AlertIcon />
      <div>
        <p>
          <strong>Read-only.</strong> {readOnly.message}
        </p>
        <p className="small">You can show, copy and export passwords, but not change anything.</p>
      </div>
    </section>
  );
}

export interface CopyField {
  label: string;
  /** Read when the button is pressed (a password comes from its input, never from state). */
  value: () => string;
  /** A password: copied like one (cleared from the clipboard after 20 s). */
  secret?: boolean;
}

/**
 * A save the server refused with 409 VAULT_READ_ONLY (the vault became read-only while the form
 * was open): the form keeps its content; this shows why and a Copy button for each field, so
 * nothing typed is lost.
 */
export function ReadOnlyRefusal({ message, fields }: { message: string; fields: readonly CopyField[] }) {
  const { clipboard, notify } = useApp();
  const copy = async (field: CopyField) => {
    const value = field.value();
    if (value === "") {
      notify(`${field.label} is empty.`, "info");
      return;
    }
    try {
      if (field.secret) {
        await clipboard.copySecret(value);
        notify(`${field.label} copied. The clipboard clears in 20 s.`, "success");
      } else {
        await clipboard.copyText(value);
        notify(`${field.label} copied.`, "success");
      }
    } catch {
      notify("Could not copy to the clipboard.", "error");
    }
  };
  return (
    <div className="read-only-refusal">
      <p className="form-error" role="alert">
        {message}
      </p>
      <p className="small muted">Nothing was saved. Copy what you entered to keep it:</p>
      <div className="read-only-copy">
        {fields.map((field) => (
          <button key={field.label} type="button" className="button button-sm" onClick={() => void copy(field)} aria-label={`Copy ${field.label}`}>
            <CopyIcon /> {field.label}
          </button>
        ))}
      </div>
    </div>
  );
}
