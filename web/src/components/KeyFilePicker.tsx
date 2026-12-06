import { useId, useRef, useState, type ReactNode, type RefObject } from "react";
import { useApp } from "../context";
import { readKeyFileInput } from "../lib/keyFileInput";
import { keyFileName } from "./KeyFile";

export type KeyFileRead = { ok: true; bytes: Uint8Array<ArrayBuffer> | null } | { ok: false; message: string };

/**
 * The key file of a re-entry (docs/API.md "Re-entry"): a vault with a key file that was not given
 * at start (--keyfile) needs it with the master passphrase. `force()` shows the picker also for a
 * preloaded key file, after the server called it wrong or missing.
 */
export function useReEntryKeyFile() {
  const { info } = useApp();
  const inputRef = useRef<HTMLInputElement>(null);
  const [forced, setForced] = useState(false);
  const needed = (info.keyFile.required && !info.keyFile.preloaded) || forced;

  /** The chosen key file as trimmed bytes (the caller zeroes them); null if none is needed. */
  const read = async (): Promise<KeyFileRead> => {
    if (!needed) return { ok: true, bytes: null };
    const result = await readKeyFileInput(inputRef.current);
    if (result === "missing") return { ok: false, message: "Choose your key file." };
    if (result === "invalid") return { ok: false, message: "This does not look like a key file." };
    return { ok: true, bytes: result };
  };

  /** Clears the choice and shows the picker (a wrong or missing key file). */
  const force = () => {
    if (inputRef.current) inputRef.current.value = "";
    setForced(true);
  };

  return { needed, inputRef, read, force };
}

/** File input for a vault's key file, as on the unlock screen. */
export function KeyFilePicker({
  inputRef,
  disabled,
  invalid,
  onChange,
  hint,
  label = "Key file",
}: {
  inputRef: RefObject<HTMLInputElement | null>;
  disabled: boolean;
  invalid: boolean;
  onChange?: () => void;
  hint?: ReactNode;
  label?: string;
}) {
  const { info } = useApp();
  const id = useId();
  const hintId = useId();
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      <input
        ref={inputRef}
        id={id}
        className="input file-input"
        type="file"
        accept=".key,text/plain"
        disabled={disabled}
        aria-describedby={hintId}
        aria-invalid={invalid || undefined}
        onChange={onChange}
      />
      <p id={hintId} className="field-hint">
        {hint ?? (
          <>
            This vault is protected with a key file – choose its key file (saved as{" "}
            <span className="mono">{keyFileName(info.vault.name)}</span>).
          </>
        )}
      </p>
    </div>
  );
}
