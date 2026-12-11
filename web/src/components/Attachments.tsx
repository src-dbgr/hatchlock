import { useEffect, useId, useRef, useState } from "react";
import { api, ApiError, isReadOnlyRefusal } from "../api/client";
import type { Attachment } from "../api/types";
import { useApp } from "../context";
import { useI18n } from "../i18n";
import { downloadBytes } from "../lib/download";
import { formatSize } from "../lib/entryModel";
import { formatDate } from "../lib/format";
import { ConfirmDialog } from "./Dialog";
import { DownloadIcon, PaperclipIcon, TrashIcon } from "./Icons";
import { useReadOnlyControl, writeTitle } from "./ReadOnly";
import { useReprompt } from "./Reprompt";

/** At most 1 MiB per file and 10 per entry (docs/API.md "Attachments"). */
export const MAX_ATTACHMENT_BYTES = 1024 * 1024;
export const MAX_ATTACHMENTS = 10;

/**
 * The attachments of an entry: listed with their size, uploaded (a file over 1 MiB is refused
 * before anything is sent), downloaded and deleted. A download is fetched with the session token,
 * saved from a Blob of type application/octet-stream through an <a download>, and zeroed; the page
 * never opens a blob: URL and never shows the content.
 */
export function Attachments({ entryId, title, writable, blockedReason }: { entryId: string; title: string; writable: boolean; /** Why the entry cannot be changed (a newer version wrote it). */ blockedReason?: string | undefined }) {
  const { t } = useI18n();
  const { info, notify, handleError, refreshInfo } = useApp();
  const reprompt = useReprompt();
  const ro = useReadOnlyControl();
  const [list, setList] = useState<Attachment[] | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [confirm, setConfirm] = useState<Attachment | null>(null);
  const inputId = useId();
  const hintId = useId();
  const inputRef = useRef<HTMLInputElement>(null);
  const canWrite = writable && info.readOnly === null;

  useEffect(() => {
    let cancelled = false;
    api.attachments(entryId).then(
      (items) => {
        if (!cancelled) setList(items);
      },
      (err: unknown) => {
        if (!cancelled) handleError(err);
      },
    );
    return () => {
      cancelled = true;
    };
  }, [entryId, handleError]);

  const failed = (err: unknown) => {
    if (isReadOnlyRefusal(err)) {
      setProblem(err.message);
      void refreshInfo();
    } else if (err instanceof ApiError && err.kind === "invalid") setProblem(err.message);
    else handleError(err);
  };

  const upload = async (input: HTMLInputElement) => {
    const file = input.files?.[0];
    input.value = "";
    if (!file) return;
    setProblem(null);
    if (file.size > MAX_ATTACHMENT_BYTES) {
      setProblem(t("fields.attachments.tooLarge", { name: file.name, size: formatSize(file.size) }));
      return;
    }
    setBusy("upload");
    let bytes: Uint8Array | null = null;
    try {
      bytes = new Uint8Array(await file.arrayBuffer());
      const added = await api.uploadAttachment(entryId, file.name, bytes);
      setList((items) => [...(items ?? []), added]);
      notify(t("fields.attachments.attached", { name: added.name, title }), "success");
    } catch (err) {
      failed(err);
    } finally {
      bytes?.fill(0);
      setBusy(null);
    }
  };

  const download = async (attachment: Attachment) => {
    if (busy !== null) return; // stays enabled (aria-disabled) so that it keeps the focus through a re-prompt
    setBusy(attachment.id);
    let bytes: Uint8Array<ArrayBuffer> | null = null;
    try {
      bytes = await reprompt(() => api.downloadAttachment(entryId, attachment.id)); // an entry with re-prompt asks first
      downloadBytes(attachment.name, bytes, "application/octet-stream");
    } catch (err) {
      failed(err);
    } finally {
      bytes?.fill(0);
      setBusy(null);
    }
  };

  const remove = async (attachment: Attachment) => {
    try {
      await api.deleteAttachment(entryId, attachment.id);
      setConfirm(null);
      setList((items) => (items ?? []).filter((a) => a.id !== attachment.id));
      inputRef.current?.focus();
      notify(t("fields.attachments.deleted", { name: attachment.name }), "success");
    } catch (err) {
      setConfirm(null);
      failed(err);
    }
  };

  const full = (list?.length ?? 0) >= MAX_ATTACHMENTS;

  return (
    <section className="attachments" aria-label={t("fields.attachments.of", { title })}>
      {/* below the h1 of the list: the entry cards have no heading of their own */}
      <h2 className="attachments-title">
        <PaperclipIcon className="icon-inline" /> {t("fields.attachments.title")}
      </h2>
      {list === null ? (
        <p className="muted small">{t("fields.attachments.loading")}</p>
      ) : list.length === 0 ? (
        <p className="muted small">{t("fields.attachments.none")}</p>
      ) : (
        <ul className="attachment-list">
          {list.map((a) => (
            <li key={a.id} className="attachment-row">
              <span className="attachment-name">{a.name}</span>
              <span className="muted small">
                {formatSize(a.size)} · {formatDate(a.created)}
              </span>
              <span className="detail-actions">
                <button type="button" className="button button-sm" onClick={() => void download(a)} aria-disabled={busy === a.id || undefined} aria-label={t("fields.attachments.download", { name: a.name })}>
                  {busy === a.id ? <span className="spinner" aria-hidden="true" /> : <DownloadIcon />} {t("fields.attachments.downloadButton")}
                </button>
                <button
                  type="button"
                  className="button button-sm button-danger-ghost"
                  onClick={() => setConfirm(a)}
                  disabled={!canWrite}
                  title={blockedReason ?? writeTitle(info)}
                  aria-label={t("fields.attachments.delete", { name: a.name })}
                  {...ro.a11y}
                >
                  <TrashIcon /> {t("common.delete")}
                </button>
              </span>
            </li>
          ))}
        </ul>
      )}
      {canWrite ? (
        <div className="field attachment-upload">
          <label htmlFor={inputId}>{t("fields.attachments.attach")}</label>
          <input
            ref={inputRef}
            id={inputId}
            className="input file-input"
            type="file"
            disabled={busy === "upload" || full || list === null}
            aria-describedby={hintId}
            onChange={(e) => void upload(e.currentTarget)}
          />
          <p id={hintId} className="field-hint">
            {full ? t("fields.attachments.full", { max: MAX_ATTACHMENTS }) : t("fields.attachments.hint")}
          </p>
        </div>
      ) : null}
      {problem !== null ? (
        <p className="form-error" role="alert">
          {problem}
        </p>
      ) : null}
      {busy === "upload" ? (
        <p className="muted small" role="status">
          {t("fields.attachments.attaching")}
        </p>
      ) : null}
      {confirm !== null ? (
        <ConfirmDialog title={t("fields.attachments.deleteQuestion", { name: confirm.name })} confirmLabel={t("common.delete")} tone="danger" onClose={() => setConfirm(null)} onConfirm={() => remove(confirm)}>
          <p>{t("fields.attachments.deleteText")}</p>
        </ConfirmDialog>
      ) : null}
    </section>
  );
}
