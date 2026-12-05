// State and text logic of the CSV import dialog. Pure functions, no DOM.
import type { CsvImportResult, CsvPreview, DuplicateMode } from "../api/types";

export const MAX_CSV_BYTES = 5 * 1024 * 1024;
/**
 * An encrypted export holding up to 5 MiB of CSV: 5 MiB + 128 KiB, the same limit as the
 * server's (AgeFile.FILE_OVERHEAD_BYTES: room for the age header and the 16-byte tags). A file
 * within it whose content is still too large gets the server's AGE_TOO_LARGE.
 */
export const MAX_AGE_BYTES = MAX_CSV_BYTES + 128 * 1024;

const AGE_MAGIC = "age-encryption.org/";
const AGE_ARMOR = "-----BEGIN AGE ENCRYPTED FILE-----";

/** True if the bytes begin like an age file (binary, or ASCII armored after whitespace). */
export function isAgeFile(bytes: Uint8Array): boolean {
  const head = new TextDecoder("latin1").decode(bytes.subarray(0, 128));
  return head.startsWith(AGE_MAGIC) || head.trimStart().startsWith(AGE_ARMOR);
}

export const SUPPORTED_EXPORTS = [
  { name: "Bitwarden", how: "Tools → Export vault → File format .csv" },
  { name: "1Password", how: "File → Export → CSV" },
  { name: "Chrome, Edge, Brave", how: "Settings → Passwords → Export passwords" },
  { name: "Firefox", how: "Passwords → ⋯ → Export passwords" },
  { name: "Other", how: "a CSV with a header row containing name/site, url, username and password columns" },
] as const;

export type CsvState =
  | { step: "choose"; error: string | null }
  | { step: "reading"; fileName: string }
  /** An encrypted export: its passphrase is asked before the preview. */
  | { step: "passphrase"; fileName: string; error: string | null; checking: boolean }
  | { step: "preview"; fileName: string; preview: CsvPreview; duplicates: DuplicateMode; error: string | null }
  | { step: "importing"; fileName: string; preview: CsvPreview; duplicates: DuplicateMode };

export type CsvEvent =
  | { type: "fileChosen"; fileName: string }
  | { type: "encrypted" }
  | { type: "passphraseChecking" }
  | { type: "passphraseFailed"; message: string }
  | { type: "previewLoaded"; preview: CsvPreview }
  | { type: "failed"; message: string }
  | { type: "setDuplicates"; duplicates: DuplicateMode }
  | { type: "importStarted" }
  | { type: "reset" };

export const INITIAL_CSV_STATE: CsvState = { step: "choose", error: null };

export function csvReducer(state: CsvState, event: CsvEvent): CsvState {
  switch (event.type) {
    case "fileChosen":
      return { step: "reading", fileName: event.fileName };
    case "encrypted":
      if (state.step !== "reading") return state;
      return { step: "passphrase", fileName: state.fileName, error: null, checking: false };
    case "passphraseChecking":
      if (state.step !== "passphrase") return state;
      return { ...state, error: null, checking: true };
    case "passphraseFailed":
      if (state.step !== "passphrase") return state;
      return { ...state, error: event.message, checking: false };
    case "previewLoaded":
      if (state.step !== "reading" && state.step !== "passphrase") return state;
      return { step: "preview", fileName: state.fileName, preview: event.preview, duplicates: "skip", error: null };
    case "failed":
      // A failed import keeps the preview so the user can retry; anything else starts over.
      if (state.step === "importing") return { ...state, step: "preview", error: event.message };
      return { step: "choose", error: event.message };
    case "setDuplicates":
      if (state.step !== "preview") return state;
      return { ...state, duplicates: event.duplicates };
    case "importStarted":
      if (state.step !== "preview" || importCount(state.preview, state.duplicates) === 0) return state;
      return { step: "importing", fileName: state.fileName, preview: state.preview, duplicates: state.duplicates };
    case "reset":
      return INITIAL_CSV_STATE;
  }
}

/** Problem with the chosen file before it is read, or null. */
export function csvFileProblem(file: { name: string; size: number }): string | null {
  if (file.size === 0) return "The file is empty.";
  if (file.size > (/\.age$/i.test(file.name) ? MAX_AGE_BYTES : MAX_CSV_BYTES)) return "The file is larger than 5 MiB.";
  if (!/\.(csv|age)$/i.test(file.name)) return "Choose a .csv file (or an encrypted export, .age).";
  return null;
}

/** Number of entries the import will create. `count` includes the duplicates. */
export function importCount(preview: CsvPreview, duplicates: DuplicateMode): number {
  return Math.max(0, duplicates === "skip" ? preview.count - preview.duplicates : preview.count);
}

const plural = (n: number, one: string, many: string): string => `${n} ${n === 1 ? one : many}`;

/** "42 entries found · 3 already in the vault · 1 row skipped" */
export function previewSummary(preview: CsvPreview): string {
  const parts = [plural(preview.count, "entry found", "entries found")];
  if (preview.duplicates > 0) parts.push(`${preview.duplicates} already in the vault`);
  if (preview.skipped > 0) parts.push(`${plural(preview.skipped, "row", "rows")} skipped`);
  return parts.join(" · ");
}

export function importButtonLabel(preview: CsvPreview, duplicates: DuplicateMode): string {
  const n = importCount(preview, duplicates);
  return n === 0 ? "Nothing to import" : `Import ${plural(n, "entry", "entries")}`;
}

/** Toast after the import: "39 entries imported. 3 duplicates skipped, 1 row skipped." */
export function importResultMessage(result: CsvImportResult): string {
  const restored = result.generated > 0 ? ` (${result.generated} restored as generated)` : "";
  const head = `${plural(result.imported, "entry", "entries")} imported${restored}.`;
  const rest: string[] = [];
  if (result.duplicatesSkipped > 0) rest.push(`${plural(result.duplicatesSkipped, "duplicate", "duplicates")} skipped`);
  if (result.skipped > 0) rest.push(`${plural(result.skipped, "unusable row", "unusable rows")} skipped`);
  if (result.warnings.length > 0) rest.push(plural(result.warnings.length, "warning", "warnings"));
  return rest.length === 0 ? head : `${head} ${capitalise(rest.join(", "))}.`;
}

/** Marker text for a preview row. */
export function duplicateLabel(duplicate: boolean, duplicates: DuplicateMode): string | null {
  if (!duplicate) return null;
  return duplicates === "skip" ? "Duplicate – skipped" : "Duplicate – added again";
}

function capitalise(s: string): string {
  return s.length === 0 ? s : s[0]!.toUpperCase() + s.slice(1);
}
