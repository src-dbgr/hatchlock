// State and text logic of the CSV import dialog. Pure functions, no DOM.
import type { CsvImportResult, CsvPreview, DuplicateMode, NotImported } from "../api/types";
import { noticeText, serverText, type ServerNotice } from "../api/serverMessages";
import { t } from "../i18n";

export const MAX_CSV_BYTES = 5 * 1024 * 1024;
/**
 * An encrypted export holding up to 5 MiB of CSV: 5 MiB + 128 KiB, the same limit as the
 * server's (AgeFile.FILE_OVERHEAD_BYTES: room for the age header and the 16-byte tags). A file
 * within it whose content is still too large gets the server's AGE_TOO_LARGE.
 */
export const MAX_AGE_BYTES = MAX_CSV_BYTES + 128 * 1024;
/**
 * A password-protected Bitwarden export holding up to 5 MiB: its content is base64 (four thirds) inside
 * some JSON, the server's limit (BitwardenEncrypted.MAX_FILE_BYTES).
 */
export const MAX_ENCRYPTED_JSON_BYTES = Math.floor((MAX_CSV_BYTES + 16) / 3) * 4 + 64 * 1024;

const AGE_MAGIC = "age-encryption.org/";
const AGE_ARMOR = "-----BEGIN AGE ENCRYPTED FILE-----";

/** True if the bytes begin like an age file (binary, or ASCII armored after whitespace). */
export function isAgeFile(bytes: Uint8Array): boolean {
  const head = new TextDecoder("latin1").decode(bytes.subarray(0, 128));
  return head.startsWith(AGE_MAGIC) || head.trimStart().startsWith(AGE_ARMOR);
}

/** The encrypted file the import dialog asks a passphrase for. */
export type EncryptedKind = "age" | "bitwarden";

const PASSWORD_PROTECTED = new TextEncoder().encode('"passwordProtected"');

/**
 * True if the bytes are a password-protected Bitwarden export: JSON whose first 4 KiB have
 * `"passwordProtected": true` (Bitwarden writes it right after `"encrypted": true`). Compared on the bytes,
 * never decoded into a string: a plain export holds passwords, and a string cannot be wiped.
 */
export function isPasswordProtectedJson(bytes: Uint8Array): boolean {
  const end = Math.min(bytes.length, 4096);
  let start = 0;
  while (start < end && (bytes[start] === 0x20 || bytes[start] === 0x0a || bytes[start] === 0x0d || bytes[start] === 0x09 || bytes[start] === 0xef || bytes[start] === 0xbb || bytes[start] === 0xbf)) start++;
  if (bytes[start] !== 0x7b) return false; // "{"
  outer: for (let i = start; i + PASSWORD_PROTECTED.length < end; i++) {
    for (let j = 0; j < PASSWORD_PROTECTED.length; j++) if (bytes[i + j] !== PASSWORD_PROTECTED[j]) continue outer;
    let k = i + PASSWORD_PROTECTED.length;
    while (k < end && (bytes[k] === 0x20 || bytes[k] === 0x0a || bytes[k] === 0x0d || bytes[k] === 0x09)) k++;
    if (bytes[k] !== 0x3a) return false; // ":"
    k++;
    while (k < end && (bytes[k] === 0x20 || bytes[k] === 0x0a || bytes[k] === 0x0d || bytes[k] === 0x09)) k++;
    return bytes[k] === 0x74 && bytes[k + 1] === 0x72 && bytes[k + 2] === 0x75 && bytes[k + 3] === 0x65; // true
  }
  return false;
}

/** Where each app offers its export, for the dialog (in the current language). */
export function supportedExports(): readonly { id: string; name: string; how: string }[] {
  return [
    { id: "hatchlock", name: "Hatchlock", how: t("io.import.how.hatchlock") },
    { id: "bitwarden", name: "Bitwarden", how: t("io.import.how.bitwarden") },
    { id: "1password", name: "1Password", how: t("io.import.how.onePassword") },
    { id: "apple", name: "Apple Passwords, Safari", how: t("io.import.how.apple") },
    { id: "proton", name: "Proton Pass", how: t("io.import.how.proton") },
    { id: "chromium", name: "Chrome, Edge, Brave", how: t("io.import.how.chromium") },
    { id: "firefox", name: "Firefox", how: t("io.import.how.firefox") },
    { id: "other", name: t("io.import.source.other"), how: t("io.import.how.other") },
  ];
}

/** What a JSON import brings and what it leaves out, for the dialog. */
export function jsonImportNote(): string {
  return t("io.import.jsonNote");
}

export type CsvState =
  | { step: "choose"; error: string | null }
  | { step: "reading"; fileName: string }
  /** An encrypted export: its passphrase is asked before the preview. */
  | { step: "passphrase"; fileName: string; kind: EncryptedKind; error: string | null; checking: boolean }
  | { step: "preview"; fileName: string; preview: CsvPreview; duplicates: DuplicateMode; error: string | null }
  | { step: "importing"; fileName: string; preview: CsvPreview; duplicates: DuplicateMode };

export type CsvEvent =
  | { type: "fileChosen"; fileName: string }
  | { type: "encrypted"; kind: EncryptedKind }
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
      return { step: "passphrase", fileName: state.fileName, kind: event.kind, error: null, checking: false };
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
  if (file.size === 0) return t("io.import.fileEmpty");
  const limit = /\.age$/i.test(file.name) ? MAX_AGE_BYTES : /\.json$/i.test(file.name) ? MAX_ENCRYPTED_JSON_BYTES : MAX_CSV_BYTES;
  if (file.size > limit) return t("io.import.fileTooLarge");
  if (!/\.(csv|json|age)$/i.test(file.name)) return t("io.import.fileType");
  return null;
}

/** Number of entries the import will create. `count` includes the duplicates. */
export function importCount(preview: CsvPreview, duplicates: DuplicateMode): number {
  return Math.max(0, duplicates === "skip" ? preview.count - preview.duplicates : preview.count);
}

/** "42 entries found · 3 already in the vault · 1 row skipped" */
export function previewSummary(preview: CsvPreview): string {
  const parts = [t("io.import.summary.found", { count: preview.count })];
  if (preview.duplicates > 0) parts.push(t("io.import.summary.duplicates", { count: preview.duplicates }));
  if (preview.skipped > 0) parts.push(t("io.import.summary.skipped", { count: preview.skipped }));
  return parts.join(" · ");
}

/** One line of the "Not taken over" block: "Custom fields (column fields): 5 rows", in the current language. */
export function notImportedLine(n: NotImported): string {
  const what = serverText(n.reason, n.data ?? {}) ?? n.what;
  return n.unit === "item"
    ? t("io.import.notImportedLine.item", { what, count: n.count })
    : t("io.import.notImportedLine.row", { what, count: n.count });
}

/**
 * The name of the recognised format in the current language: the formats the server names in words of its own
 * (docs/API.md, "Import") are translated, the names of other apps stay as they are.
 */
export function formatName(format: string): string {
  if (format === "Generic CSV") return t("io.import.format.generic");
  if (format === "Hatchlock (complete export)") return t("io.import.format.hatchlock");
  return format;
}

/** The warnings of a preview or an import in the current language (the English ones for unknown codes). */
export function warningTexts(result: { warnings: string[]; warningDetails?: ServerNotice[] }): string[] {
  return result.warningDetails?.map(noticeText) ?? result.warnings;
}

export function importButtonLabel(preview: CsvPreview, duplicates: DuplicateMode): string {
  const n = importCount(preview, duplicates);
  return n === 0 ? t("io.import.nothing") : t("io.import.button", { count: n });
}

/** Toast after the import: "39 entries imported. 3 duplicates skipped, 1 row skipped." */
export function importResultMessage(result: CsvImportResult): string {
  const restored = result.generated > 0 ? t("io.import.result.restored", { count: result.generated }) : "";
  const head = t("io.import.result.imported", { count: result.imported, restored });
  const rest: string[] = [];
  if (result.duplicatesSkipped > 0) rest.push(t("io.import.result.duplicatesSkipped", { count: result.duplicatesSkipped }));
  if (result.skipped > 0) rest.push(t("io.import.result.rowsSkipped", { count: result.skipped }));
  if (result.warnings.length > 0) rest.push(t("io.warnings", { count: result.warnings.length }));
  return rest.length === 0 ? head : `${head} ${capitalise(rest.join(", "))}.`;
}

/** Marker text for a preview row. */
export function duplicateLabel(duplicate: boolean, duplicates: DuplicateMode): string | null {
  if (!duplicate) return null;
  return duplicates === "skip" ? t("io.import.duplicateSkipped") : t("io.import.duplicateAdded");
}

function capitalise(s: string): string {
  return s.length === 0 ? s : s[0]!.toUpperCase() + s.slice(1);
}
