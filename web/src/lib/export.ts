// Text and naming logic of the export dialog. Pure functions, no DOM.
import { t } from "../i18n";

export type ExportFormat = "encrypted" | "plain";

/**
 * What the export holds: "json" is the complete export (every kind of entry, fields, tags, previous
 * passwords, as Bitwarden JSON; recommended), "csv" the Bitwarden CSV of logins and notes for other managers.
 */
export type ExportContent = "json" | "csv";

/** Shortest export passphrase, as the server requires (docs/API.md, POST /api/export/age). */
export const MIN_EXPORT_PASSPHRASE = 12;

/** "hatchlock-<vault>-<YYYY-MM-DD>.json.age" (encrypted) or ".json" (plain), ".csv…" for CSV, with the local date. */
export function exportFileName(vault: string, date: Date, format: ExportFormat, content: ExportContent = "csv"): string {
  const day = `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`;
  return `hatchlock-${vault}-${day}.${content}${format === "encrypted" ? ".age" : ""}`;
}

/** "hatchlock-<vault>-<YYYY-MM-DD>-selection.json.age": an export of selected entries, always encrypted and complete. */
export function selectionFileName(vault: string, date: Date): string {
  return exportFileName(vault, date, "encrypted", "json").replace(/\.json\.age$/, "-selection.json.age");
}

const pad = (n: number): string => String(n).padStart(2, "0");

/** Media type of the download. */
export function exportMediaType(format: ExportFormat, content: ExportContent = "csv"): string {
  if (format === "encrypted") return "application/octet-stream";
  return content === "json" ? "application/json" : "text/csv";
}

/** Toast after the download. */
export function exportedMessage(entries: number, fileName: string): string {
  return t("io.export.exported", { count: entries, fileName });
}

/** The typed vault name confirms a plain export only if it is exactly the vault's name (surrounding spaces ignored). */
export function confirmsVaultName(typed: string, vault: string): boolean {
  return typed.trim() === vault;
}

/**
 * Whether a 400 of the export is about the export passphrase (shown under its field) or about
 * something else (shown as a general form error), by its reason (docs/API.md, "Message codes").
 */
export function isExportPassphraseError(err: { reason: string | null; data: Readonly<Record<string, unknown>> }): boolean {
  return (
    err.reason === "EXPORT_PASSPHRASE_TOO_SHORT"
    || err.reason === "PASSPHRASE_BREACHED"
    || (err.reason === "VALUE_REQUIRED" && err.data["what"] === "exportPassphrase")
  );
}
