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
 * something else (shown as a general form error). The server's 400s carry no reason code
 * here; its passphrase messages name it ("The export passphrase is required", "The export
 * passphrase needs at least 12 characters…"). They are English server text, not UI text: match them as they come.
 */
export function isExportPassphraseError(message: string): boolean {
  return /\bexport passphrase\b/i.test(message);
}
