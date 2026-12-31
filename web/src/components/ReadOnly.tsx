import { useId } from "react";
import { serverText } from "../api/serverMessages";
import type { ReadOnlyInfo, StateInfo } from "../api/types";
import { useApp } from "../context";
import { t, useI18n } from "../i18n";
import { AlertIcon, CopyIcon } from "./Icons";

/** Title of a writing action that is disabled because the vault is read-only, in the current language. */
export function readOnlyHint(): string {
  return t("app.readOnly.hint");
}


/** Why the vault is read-only, in the current language (the server's English text for an unknown reason). */
export function readOnlyText(readOnly: ReadOnlyInfo): string {
  return serverText("VAULT_READ_ONLY", { ...readOnly.data, readOnly: readOnly.reason }) ?? readOnly.message;
}

/** The title for a writing action: {@link readOnlyHint} on a read-only vault, else `otherwise`. */
export function writeTitle(info: StateInfo, otherwise?: string): string | undefined {
  return info.readOnly !== null ? readOnlyHint() : otherwise;
}

/**
 * Accessibility of the controls a read-only vault disables: spread `a11y` onto each (it adds
 * aria-disabled and aria-describedby, the controls stay `disabled`), and render `reason` once in
 * the same component: a visually hidden element with the reason the description points to.
 */
export function useReadOnlyControl() {
  const { info } = useApp();
  useI18n(); // the reason below follows a language switch
  const id = useId();
  const readOnly = info.readOnly !== null;
  const a11y: { "aria-disabled"?: true; "aria-describedby"?: string } = readOnly ? { "aria-disabled": true, "aria-describedby": id } : {};
  const reason = info.readOnly !== null ? (
    <span id={id} className="sr-only">
      {readOnlyHint()} {readOnlyText(info.readOnly)}
    </span>
  ) : null;
  return { readOnly, a11y, reason, id: readOnly ? id : undefined };
}

/** The vault is open read-only (state.readOnly): shown on the lock screen and above the entries. */
export function ReadOnlyBanner({ readOnly }: { readOnly: ReadOnlyInfo | null }) {
  const { t } = useI18n();
  if (readOnly === null) return null;
  return (
    <section className="warning read-only-banner" aria-label={t("app.readOnly.bannerLabel")}>
      <AlertIcon />
      <div>
        <p>
          <strong>{t("app.readOnly.bannerTitle")}</strong> {readOnlyText(readOnly)}
        </p>
        <p className="small">{t("app.readOnly.bannerText")}</p>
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
 * nothing typed is lost. `partly`: a step of the save was written before another one was refused.
 */
export function ReadOnlyRefusal({ message, partly = false, fields }: { message: string; partly?: boolean; fields: readonly CopyField[] }) {
  const { clipboard, notify } = useApp();
  const { t } = useI18n();
  const copy = async (field: CopyField) => {
    const value = field.value();
    if (value === "") {
      notify(t("app.readOnly.fieldEmpty", { label: field.label }), "info");
      return;
    }
    try {
      if (field.secret) {
        await clipboard.copySecret(value);
        notify(t("app.readOnly.copiedSecret", { label: field.label }), "success");
      } else {
        await clipboard.copyText(value);
        notify(t("app.readOnly.copied", { label: field.label }), "success");
      }
    } catch {
      notify(t("app.readOnly.copyFailed"), "error");
    }
  };
  return (
    <div className="read-only-refusal">
      <p className="form-error" role="alert">
        {message}
      </p>
      <p className="small muted">{t(partly ? "app.readOnly.partlySaved" : "app.readOnly.nothingSaved")}</p>
      <div className="read-only-copy">
        {fields.map((field) => (
          <button key={field.label} type="button" className="button button-sm" onClick={() => void copy(field)} aria-label={t("app.readOnly.copyField", { label: field.label })}>
            <CopyIcon /> {field.label}
          </button>
        ))}
      </div>
    </div>
  );
}
