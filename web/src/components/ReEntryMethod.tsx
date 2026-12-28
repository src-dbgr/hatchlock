import { useId, useState, type ReactNode } from "react";
import { useApp } from "../context";
import type { ReEntry } from "../api/types";
import { t, useI18n } from "../i18n";
import { askPasskey, passkeysSupported } from "../lib/passkey";

/**
 * What a re-entry is confirmed with (docs/concepts/unlock-and-recovery.md 5.3): the user chooses among the kinds the
 * vault has. `choice` is the radio group and the hint, null on a vault that has only a master passphrase (or in a
 * browser without passkeys); `passkey` says which form to show; `ask` runs the ceremony for one request.
 */
export function useReEntryMethod(): { passkey: boolean; choice: ReactNode; ask: () => Promise<ReEntry> } {
  const { info } = useApp();
  useI18n();
  const { master, passkeys } = info.slots;
  const both = master && passkeys > 0 && passkeysSupported();
  const [chosen, setChosen] = useState<"passkey" | "master">("passkey");
  const name = useId();
  const passkey = !master || (both && chosen === "passkey");
  const choice =
    both || !master ? (
      <>
        {both ? (
          <fieldset className="choice-list">
            <legend>{t("passkey.reEntry.legend")}</legend>
            {(["passkey", "master"] as const).map((method) => (
              <label className="check" key={method}>
                <input type="radio" name={name} checked={chosen === method} onChange={() => setChosen(method)} />
                <span>{t(`passkey.reEntry.${method}`)}</span>
              </label>
            ))}
          </fieldset>
        ) : null}
        {passkey ? <p className="field-hint">{t("passkey.reEntry.hint")}</p> : null}
      </>
    ) : null;
  return { passkey, choice, ask: async () => ({ passkey: await askPasskey() }) };
}
