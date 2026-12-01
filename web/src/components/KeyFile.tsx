import { useEffect, useId, useRef, useState } from "react";
import { api } from "../api/client";
import { useApp } from "../context";
import { downloadText } from "../lib/download";
import { CopyIcon, ImportIcon } from "./Icons";

/** Download name of a vault's key file: `<vault name>.key`. */
export const keyFileName = (vaultName: string): string => `${vaultName}.key`;

/** Short explanation plus an expandable "Learn more". Shared by the create screen and the Security dialog. */
export function KeyFileExplainer() {
  return (
    <div className="keyfile-explainer">
      <p>
        A key file is a second secret stored as a small file, for example on a USB stick. Without it, a stolen vault
        file is useless.
      </p>
      <details className="learn-more">
        <summary>Learn more</summary>
        <p>
          With a key file, nobody can test guesses of your master passphrase against a stolen vault file, no matter how
          much computing power they have. The price: without the key file the vault cannot be opened, so keep a backup –
          a second USB stick or the printed key text.
        </p>
        <p>
          Turning it on or off never changes any password; only the vault encryption changes. Without a key file, the
          vault is protected by your master passphrase and Argon2id alone.
        </p>
      </details>
    </div>
  );
}

interface KeyFileSetupProps {
  /** Called with the key text once the user confirmed saving it, and with null otherwise. */
  onReady: (keyText: string | null) => void;
  disabled?: boolean;
}

/**
 * Generates a key file (POST /api/keyfile/new), offers it as a download right away,
 * shows the text for a paper backup and asks the user to confirm saving it.
 * The text lives only while this component is mounted.
 */
export function KeyFileSetup({ onReady, disabled = false }: KeyFileSetupProps) {
  const { info, clipboard, notify, handleError } = useApp();
  const fileName = keyFileName(info.vault.name);
  const fileNameRef = useRef(fileName);
  fileNameRef.current = fileName;
  const [keyText, setKeyText] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const checkId = useId();
  const textId = useId();
  const onReadyRef = useRef(onReady);
  onReadyRef.current = onReady;

  useEffect(() => {
    let cancelled = false;
    api.newKeyFile().then(
      (text) => {
        if (cancelled) return;
        setKeyText(text);
        downloadText(fileNameRef.current, text);
      },
      (err: unknown) => {
        if (!cancelled) handleError(err);
      },
    );
    return () => {
      cancelled = true;
      onReadyRef.current(null);
    };
  }, [handleError]);

  useEffect(() => {
    onReadyRef.current(saved && keyText !== null ? keyText : null);
  }, [saved, keyText]);

  if (keyText === null) {
    return (
      <p className="loading-line small">
        <span className="spinner" aria-hidden="true" /> Creating key file…
      </p>
    );
  }

  const copy = async () => {
    try {
      await clipboard.copySecret(keyText.trim());
      notify("Key text copied. The clipboard clears in 20 s.", "success");
    } catch {
      notify("Could not copy to the clipboard.", "error");
    }
  };

  return (
    <div className="keyfile-setup">
      <p className="small">
        Your browser is saving <strong className="mono">{fileName}</strong>. Store it on a USB stick and keep a
        backup – for example this key text on paper.
      </p>
      <div className="keyfile-text">
        <code id={textId} aria-label="Key text">
          {keyText.trim()}
        </code>
        <div className="keyfile-text-actions">
          <button type="button" className="button button-sm" onClick={() => void copy()} disabled={disabled}>
            <CopyIcon /> Copy
          </button>
          <button
            type="button"
            className="button button-sm"
            onClick={() => downloadText(fileName, keyText)}
            disabled={disabled}
          >
            <ImportIcon /> Download again
          </button>
        </div>
      </div>
      <label className="check check-confirm" htmlFor={checkId}>
        <input
          id={checkId}
          type="checkbox"
          checked={saved}
          disabled={disabled}
          onChange={(e) => setSaved(e.target.checked)}
        />
        <span>I have saved the key file</span>
      </label>
    </div>
  );
}
