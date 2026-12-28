import { useEffect, useId, useRef, useState } from "react";
import { api } from "../api/client";
import { useApp } from "../context";
import { useI18n } from "../i18n";
import { downloadText } from "../lib/download";
import { CopyIcon, ImportIcon } from "./Icons";

/** Download name of a vault's key file: `<vault name>.key`. */
export const keyFileName = (vaultName: string): string => `${vaultName}.key`;

/** Short explanation plus an expandable "Learn more". Shared by the create screen and the Security dialog. */
export function KeyFileExplainer() {
  const { t } = useI18n();
  return (
    <div className="keyfile-explainer">
      <p>{t("auth.keyFile.explainer")}</p>
      <details className="learn-more">
        <summary>{t("auth.keyFile.learnMore")}</summary>
        <p>{t("auth.keyFile.learnMoreGuesses")}</p>
        <p>{t("auth.keyFile.learnMoreSwitch")}</p>
      </details>
    </div>
  );
}

interface KeyFileSetupProps {
  /** Called with the key text once the user confirmed saving it, and with null otherwise. */
  onReady: (keyText: string | null) => void;
  /** A key text the user already saved: shown again as saved instead of making a new one. */
  saved?: string | null;
  disabled?: boolean;
}

/**
 * Generates a key file (POST /api/keyfile/new), offers it as a download right away,
 * shows the text for a paper backup and asks the user to confirm saving it.
 * The text lives only while this component is mounted, unless the caller keeps it (`saved`).
 */
export function KeyFileSetup({ onReady, saved: savedText = null, disabled = false }: KeyFileSetupProps) {
  const { info, clipboard, notify, handleError } = useApp();
  const { t, rich } = useI18n();
  const fileName = keyFileName(info.vault.name);
  const fileNameRef = useRef(fileName);
  fileNameRef.current = fileName;
  const [keyText, setKeyText] = useState<string | null>(savedText);
  const [saved, setSaved] = useState(savedText !== null);
  const checkId = useId();
  const textId = useId();
  const onReadyRef = useRef(onReady);
  onReadyRef.current = onReady;

  const first = useRef(savedText);
  useEffect(() => {
    if (first.current !== null) return () => onReadyRef.current(null);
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
        <span className="spinner" aria-hidden="true" /> {t("auth.keyFile.creating")}
      </p>
    );
  }

  const copy = async () => {
    try {
      await clipboard.copySecret(keyText.trim());
      notify(t("auth.keyFile.copied"), "success");
    } catch {
      notify(t("auth.keyFile.copyFailed"), "error");
    }
  };

  return (
    <div className="keyfile-setup">
      <p className="small">{rich(first.current !== null ? "auth.keyFile.kept" : "auth.keyFile.saving", { fileName: <strong className="mono">{fileName}</strong> })}</p>
      <div className="keyfile-text">
        <code id={textId} aria-label={t("auth.keyFile.keyText")}>
          {keyText.trim()}
        </code>
        <div className="keyfile-text-actions">
          <button type="button" className="button button-sm" onClick={() => void copy()} disabled={disabled}>
            <CopyIcon /> {t("common.copy")}
          </button>
          <button
            type="button"
            className="button button-sm"
            onClick={() => downloadText(fileName, keyText)}
            disabled={disabled}
          >
            <ImportIcon /> {t("auth.keyFile.downloadAgain")}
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
        <span>{t("auth.keyFile.saved")}</span>
      </label>
    </div>
  );
}
