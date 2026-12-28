// State and text logic of the CSV import dialog. Pure functions, no DOM.
import type { CsvImportResult, CsvPreview, DuplicateMode, KeePassProgress, NotImported } from "../api/types";
import { noticeText, serverText, type ServerNotice } from "../api/serverMessages";
import { t } from "../i18n";

export const MAX_CSV_BYTES = 5 * 1024 * 1024;
/**
 * An encrypted export: up to 64 MiB + 128 KiB, the server's limit (ImportFile.MAX_FILE_BYTES: Hatchlock's complete
 * export with 16 MiB of entries and 48 MiB of attachments, and room for the age header and the 16-byte tags). A file
 * within it whose content is still too large for what it holds (more than 5 MiB of CSV) gets the server's
 * AGE_TOO_LARGE or IMPORT_FILE_TOO_LARGE.
 */
export const MAX_AGE_BYTES = 64 * 1024 * 1024 + 128 * 1024;
/**
 * A password-protected Bitwarden export holding up to 5 MiB: its content is base64 (four thirds) inside
 * some JSON, the server's limit (BitwardenEncrypted.MAX_FILE_BYTES).
 */
export const MAX_ENCRYPTED_JSON_BYTES = Math.floor((MAX_CSV_BYTES + 16) / 3) * 4 + 64 * 1024;

/**
 * A Proton Pass export (a ZIP archive, or its encrypted form) or a 1Password export (.1pux): up to 16 MiB, the
 * server's limit for this app's complete export (BitwardenJson.MAX_OWN_EXPORT_BYTES), which both share.
 */
export const MAX_PROTON_BYTES = 16 * 1024 * 1024;

/** A KeePass database (KDBX 4): up to 40 MiB, the server's limit (32 MiB of attachments plus the XML). */
export const MAX_KEEPASS_BYTES = 40 * 1024 * 1024;
/** A KeePass key file: any file, read up to 1 MiB. */
export const MAX_KEEPASS_KEY_FILE_BYTES = 1024 * 1024;

const KEEPASS_SIGNATURE = [0x03, 0xd9, 0xa2, 0x9a] as const;

/**
 * True if the bytes begin with the signature of a KeePass database: KDBX of any version (`67 FB 4B B5`), a
 * pre-release (`66`) or KeePass 1 (`65`). The server reads the version and refuses what it does not read.
 */
export function isKeePass(bytes: Uint8Array): boolean {
  if (bytes.length < 8) return false;
  for (let i = 0; i < 4; i++) if (bytes[i] !== KEEPASS_SIGNATURE[i]) return false;
  return (bytes[4] === 0x67 || bytes[4] === 0x66 || bytes[4] === 0x65) && bytes[5] === 0xfb && bytes[6] === 0x4b && bytes[7] === 0xb5;
}

/** The share of the key derivation done, 0 to 95 (the estimate can be short; the rest shows as "reading"). */
export function keePassPercent(progress: KeePassProgress): number {
  if (progress.phase === "reading") return 100;
  if (progress.phase !== "key" || progress.estimateMillis <= 0) return 0;
  return Math.min(95, Math.round((progress.elapsedMillis / progress.estimateMillis) * 100));
}

/** Seconds of the estimate, at least 1. */
export function keePassSeconds(progress: KeePassProgress): number {
  return Math.max(1, Math.round(progress.estimateMillis / 1000));
}

const AGE_MAGIC = "age-encryption.org/";
const AGE_ARMOR = "-----BEGIN AGE ENCRYPTED FILE-----";

/** True if the bytes begin like an age file (binary, or ASCII armored after whitespace). */
export function isAgeFile(bytes: Uint8Array): boolean {
  const head = new TextDecoder("latin1").decode(bytes.subarray(0, 128));
  return head.startsWith(AGE_MAGIC) || head.trimStart().startsWith(AGE_ARMOR);
}

/** The encrypted file the import dialog asks a passphrase for. */
export type EncryptedKind = "age" | "bitwarden" | "proton" | "keepass";

const PGP_ARMOR = "-----BEGIN PGP MESSAGE-----";
const PROTON_PGP_ENTRY = "Proton Pass/data.pgp";
const PROTON_JSON_ENTRY = "Proton Pass/data.json";

/**
 * True if the bytes are an encrypted Proton Pass export: an OpenPGP message (armored, or binary starting with a
 * passphrase packet), or a ZIP archive whose central directory lists `Proton Pass/data.pgp` and no
 * `Proton Pass/data.json`. Only the archive's names are read, never its content; the server decides in the end.
 */
export function isProtonPassEncrypted(bytes: Uint8Array): boolean {
  const head = new TextDecoder("latin1").decode(bytes.subarray(0, 128));
  if (head.trimStart().startsWith(PGP_ARMOR)) return true;
  if (isBinaryPgp(bytes)) return true;
  const names = zipNames(bytes);
  return names !== null && names.includes(PROTON_PGP_ENTRY) && !names.includes(PROTON_JSON_ENTRY);
}

/**
 * True if the bytes begin with a binary OpenPGP passphrase packet (SKESK version 4 or 6) or a marker packet, with a
 * one- or two-octet length (as the server checks it: a CSV starting with "É", 0xC3, is no message).
 */
function isBinaryPgp(bytes: Uint8Array): boolean {
  if (bytes.length < 6) return false;
  const h = bytes[0]!;
  if (!(h & 0x80)) return false;
  const tag = h & 0x40 ? h & 0x3f : (h >> 2) & 0x0f;
  const body = h & 0x40 ? (bytes[1]! < 192 ? 2 : bytes[1]! < 224 ? 3 : -1) : (h & 3) === 0 ? 2 : (h & 3) === 1 ? 3 : -1;
  if (body < 0) return false;
  if (tag === 3) return bytes[body] === 4 || bytes[body] === 6;
  return tag === 10 && bytes[body] === 0x50 && bytes[body + 1] === 0x47 && bytes[body + 2] === 0x50;
}

/** The file names in a ZIP archive's central directory; null if the bytes are no readable ZIP archive. */
export function zipNames(bytes: Uint8Array): string[] | null {
  if (bytes.length < 22 || bytes[0] !== 0x50 || bytes[1] !== 0x4b) return null;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let end = -1;
  for (let i = bytes.length - 22; i >= Math.max(0, bytes.length - 22 - 0xffff); i--) {
    if (view.getUint32(i, true) === 0x06054b50) {
      end = i;
      break;
    }
  }
  if (end < 0) return null;
  const count = view.getUint16(end + 10, true);
  let at = view.getUint32(end + 16, true);
  const names: string[] = [];
  const decoder = new TextDecoder();
  for (let i = 0; i < count; i++) {
    if (at + 46 > end || view.getUint32(at, true) !== 0x02014b50) return null;
    const nameLength = view.getUint16(at + 28, true);
    const skip = nameLength + view.getUint16(at + 30, true) + view.getUint16(at + 32, true);
    if (at + 46 + nameLength > end) return null;
    names.push(decoder.decode(bytes.subarray(at + 46, at + 46 + nameLength)));
    at += 46 + skip;
  }
  return names;
}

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
    { id: "keepass", name: "KeePass, KeePassXC", how: t("io.import.how.keepass") },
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
  | {
      step: "passphrase";
      fileName: string;
      kind: EncryptedKind;
      error: string | null;
      checking: boolean;
      /** A KeePass database being opened: the progress of its job. */
      progress: KeePassProgress | null;
    }
  | { step: "preview"; fileName: string; preview: CsvPreview; duplicates: DuplicateMode; error: string | null }
  | {
      step: "importing";
      fileName: string;
      preview: CsvPreview;
      duplicates: DuplicateMode;
      /** A KeePass database being imported: the progress of its job. */
      progress: KeePassProgress | null;
    };

export type CsvEvent =
  | { type: "fileChosen"; fileName: string }
  | { type: "encrypted"; kind: EncryptedKind }
  | { type: "passphraseChecking" }
  | { type: "passphraseFailed"; message: string }
  | { type: "previewLoaded"; preview: CsvPreview }
  | { type: "failed"; message: string }
  | { type: "setDuplicates"; duplicates: DuplicateMode }
  | { type: "importStarted" }
  | { type: "keePassProgress"; progress: KeePassProgress }
  /** A KeePass job was cancelled: back to the password, or to the preview. */
  | { type: "cancelled" }
  | { type: "reset" };

export const INITIAL_CSV_STATE: CsvState = { step: "choose", error: null };

export function csvReducer(state: CsvState, event: CsvEvent): CsvState {
  switch (event.type) {
    case "fileChosen":
      return { step: "reading", fileName: event.fileName };
    case "encrypted":
      if (state.step !== "reading") return state;
      return { step: "passphrase", fileName: state.fileName, kind: event.kind, error: null, checking: false, progress: null };
    case "passphraseChecking":
      if (state.step !== "passphrase") return state;
      return { ...state, error: null, checking: true, progress: null };
    case "passphraseFailed":
      if (state.step !== "passphrase") return state;
      return { ...state, error: event.message, checking: false, progress: null };
    case "previewLoaded":
      if (state.step !== "reading" && state.step !== "passphrase") return state;
      return { step: "preview", fileName: state.fileName, preview: event.preview, duplicates: "skip", error: null };
    case "failed":
      // A failed import keeps the preview so the user can retry; anything else starts over.
      if (state.step === "importing") {
        return { step: "preview", fileName: state.fileName, preview: state.preview, duplicates: state.duplicates, error: event.message };
      }
      return { step: "choose", error: event.message };
    case "setDuplicates":
      if (state.step !== "preview") return state;
      return { ...state, duplicates: event.duplicates };
    case "importStarted":
      if (state.step !== "preview" || importCount(state.preview, state.duplicates) === 0) return state;
      return { step: "importing", fileName: state.fileName, preview: state.preview, duplicates: state.duplicates, progress: null };
    case "keePassProgress":
      if (state.step === "passphrase" && state.checking) return { ...state, progress: event.progress };
      if (state.step === "importing") return { ...state, progress: event.progress };
      return state;
    case "cancelled":
      if (state.step === "passphrase") return { ...state, checking: false, progress: null, error: null };
      if (state.step === "importing") {
        return { step: "preview", fileName: state.fileName, preview: state.preview, duplicates: state.duplicates, error: null };
      }
      return state;
    case "reset":
      return INITIAL_CSV_STATE;
  }
}

/** Problem with the chosen file before it is read, or null. */
export function csvFileProblem(file: { name: string; size: number }): string | null {
  if (file.size === 0) return t("io.import.fileEmpty");
  if (/\.1pux$/i.test(file.name)) return file.size > MAX_PROTON_BYTES ? t("io.import.fileTooLargeOnePassword") : null;
  if (/\.kdbx?$/i.test(file.name)) return file.size > MAX_KEEPASS_BYTES ? t("io.import.fileTooLargeKeePass") : null;
  if (/\.(zip|pgp)$/i.test(file.name)) return file.size > MAX_PROTON_BYTES ? t("io.import.fileTooLargeProton") : null;
  if (/\.age$/i.test(file.name)) return file.size > MAX_AGE_BYTES ? t("io.import.fileTooLargeAge") : null;
  const limit = /\.json$/i.test(file.name) ? MAX_ENCRYPTED_JSON_BYTES : MAX_CSV_BYTES;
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
