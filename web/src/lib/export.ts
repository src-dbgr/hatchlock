// Text and naming logic of the export dialog. Pure functions, no DOM.

export type ExportFormat = "encrypted" | "plain";

/** Shortest export passphrase, as the server requires (docs/API.md, POST /api/export/age). */
export const MIN_EXPORT_PASSPHRASE = 12;

/** "hatchlock-<vault>-<YYYY-MM-DD>.csv.age" (encrypted) or ".csv" (plain), with the local date. */
export function exportFileName(vault: string, date: Date, format: ExportFormat): string {
  const day = `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`;
  return `hatchlock-${vault}-${day}${format === "encrypted" ? ".csv.age" : ".csv"}`;
}

const pad = (n: number): string => String(n).padStart(2, "0");

/** Media type of the download. */
export function exportMediaType(format: ExportFormat): string {
  return format === "encrypted" ? "application/octet-stream" : "text/csv";
}

/** Toast after the download. */
export function exportedMessage(entries: number, fileName: string): string {
  return `Exported ${entries} ${entries === 1 ? "entry" : "entries"} to ${fileName} (in your downloads).`;
}

/** The typed vault name confirms a plain export only if it is exactly the vault's name (surrounding spaces ignored). */
export function confirmsVaultName(typed: string, vault: string): boolean {
  return typed.trim() === vault;
}

/**
 * Whether a 400 of the export is about the export passphrase (shown under its field) or about
 * something else (shown as a general form error). The server's 400s carry no reason code
 * here; its passphrase messages name it ("The export passphrase is required", "The export
 * passphrase needs at least 12 characters…").
 */
export function isExportPassphraseError(message: string): boolean {
  return /\bexport passphrase\b/i.test(message);
}
