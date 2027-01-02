/**
 * The texts of what the server reports, in the user's language: every error, warning and "not taken over"
 * line comes with a stable code (`reason`) and the values it names (docs/API.md, "Message codes"). The
 * server's English message is shown only for a code this version does not know.
 *
 * A code's text is the catalog message `server.<CODE>`; for the codes in {@link VARIANTS} it is
 * `server.<CODE>.<value>` by the value of a field (e.g. `server.KEY_FILE_INVALID.checksum`). Placeholders
 * are filled from the data: numbers for the locale, lists as "2 and 5", kinds of entries by their name,
 * `{cause}` with the text of a nested code, `{where}` with the item of an import file.
 */
import { en } from "../i18n/en";
import { formatList, formatNumber, t, type MessageKey } from "../i18n";

/** The values of a message as the server sends them. */
export type MessageData = Readonly<Record<string, unknown>>;

/**
 * The codes whose text depends on fields of the data, in this order (docs/API.md lists their values).
 * `server.<CODE>.<value of the first field>.<value of the second>…`; a field without a value in the data
 * is left out.
 */
export const VARIANTS: Readonly<Record<string, Readonly<Record<string, readonly string[]>>>> = {
  VALUE_REQUIRED: {
    what: [
      "master",
      "newMaster",
      "exportPassphrase",
      "kind",
      "fieldKind",
      "keyFile",
      "files",
      "order",
      "enabled",
      "breachFile",
      "characterClasses",
      "policy",
      "file",
      "sha256",
      "folder",
      "exchange",
    ],
  },
  SYNC_FOLDER_INVALID: { problem: ["network", "relative", "path"] },
  SYNC_SETUP_REFUSED: {
    problem: [
      "LABEL",
      "FOLDER",
      "NO_ANSWER",
      "BUSY",
      "VAULT_IN_FOLDER",
      "EXCHANGE",
      "EXCHANGE_TAKEN",
      "REGISTRY_FULL",
      "NO_ROOM",
      "DAMAGED_STATE",
      "NO_SNAPSHOT",
      "NOT_DOWNLOADED",
      "DAMAGED_SNAPSHOT",
      "NAME_A_FILE",
      "NOT_ALL_TRIED",
      "REMOVED",
    ],
  },
  MERGE_REFUSED: {
    problem: ["other-key", "damaged", "unfinished", "too-large", "attachment-limit", "keyring-conflict", "keyring-full"],
  },
  VAULT_READ_ONLY: { readOnly: ["BACKUP_COPY", "NOT_WRITABLE", "NEWER_SLOT"], what: ["file", "folder"] },
  NEWER_SLOT: { slot: ["master", "recovery"] },
  KEY_FILE_INVALID: { problem: ["notKeyFile", "characters", "incomplete", "checksum"] },
  SLOT_POLICY: { problem: ["unknownSlot", "tooMany", "noRecovery", "noMaster"] },
  REKEY_WHILE_SYNCING: { problem: ["LOCAL_FILES"] },
  SYNC_REKEY_REFUSED: {
    problem: [
      "FORMER_MASTER",
      "FORMER_KEY_FILE_NEEDED",
      "WAITING_MASTER",
      "NOT_THIS_VAULT",
      "TOO_FAR_BEHIND",
      "CHANGED_MEANWHILE",
      "ANOTHER_SNAPSHOT",
      "GONE",
    ],
  },
  SYNC_DEVICE_REFUSED: { problem: ["NOT_SYNCED", "GONE", "REMOVED", "LEAVING", "REMOVED_FULL"] },
  SLOT_CHANGE_REFUSED: { problem: ["GONE", "NOT_POSSIBLE", "REMOVED_FULL", "REMOVED", "LEAVING"] },
  SLOT_NOT_REMOVABLE: { kind: ["master", "recovery", "passkey", "newer"] },
  RE_ENTRY_REQUIRED: { purpose: ["reprompt", "recoveryCode", "browser"] },
  RECOVERY_CODE_TYPO: { problem: ["LENGTH", "CHARACTER", "CHECKSUM"], letterU: ["letterU"], group: ["group"] },
  TEXT_TOO_LONG: { what: ["site", "url", "username", "notes"] },
  TEXT_LENGTH: { what: ["title", "username", "url", "notes", "label", "textValue", "hint", "tag", "value"] },
  TOO_MANY: { what: ["urls", "history", "fields", "attachments", "tags"] },
  DATE_INVALID: { what: ["expiry", "field"] },
  WHITE_SPACE_AROUND: { what: ["title", "username", "url", "tag"] },
  ENTRY_TOO_LARGE: { part: ["notes", "fields", "urls", "tags", "title", "username", "attachments", "ext"] },
  INVALID_TOKEN: { problem: ["prefix", "characters", "length", "checksum", "version", "parameters"] },
  TAG_EMPTY: { what: ["tag", "newName"] },
  ATTACHMENT_NAME_INVALID: { problem: ["dots", "character", "control", "reserved"] },
  BREACH_FILE_INVALID: { problem: ["notAFile", "ntlm", "format", "incomplete", "path", "unreadable"] },
  CSV_INVALID: { problem: ["utf8", "afterQuote", "openQuote", "longField", "longRow", "manyFields", "manyRows"] },
  JSON_INVALID: {
    problem: ["notAnObject", "dataAfterEnd", "syntax", "tooManyValues", "tooDeep", "longKey", "duplicateKey", "unreadable"],
  },
  ROW_TRUNCATED: { what: ["site", "url", "username", "notes"] },
  ROW_SHORTENED: { what: ["site", "url", "username", "notes"] },
  ITEM_SHORTENED: { what: ["title", "username"] },
  EXPORT_VALUE_TOO_LONG: { what: ["password", "previousPassword"] },
  LOST_ITEM_TYPE: { type: ["note", "card", "identity", "alias", "sshKey", "wifi", "other"] },
  LOST_KNOWN_COLUMNS: { kind: ["autofill", "times", "realms", "formAddresses", "usageTimes", "other"] },
  LOST_CUSTOM_FIELDS: { column: ["column"] },
  ITEM_IN_TRASH: { app: ["protonPass", "onePassword"] },
  ITEM_ATTACHMENTS: { app: ["protonPass"] },
  LOST_IN_TRASH: { app: ["protonPass", "onePassword"] },
  LOST_ATTACHMENTS: { app: ["protonPass"] },
  ITEM_ATTACHMENT_LEFT_OUT: { problem: ["missing", "tooLarge", "beyond", "vaultFull", "damaged"] },
  LOST_ATTACHMENT_FILES: { problem: ["missing", "tooLarge", "beyond", "vaultFull", "damaged"] },
  ZIP_INVALID: { problem: ["damaged", "zip64", "split", "encrypted", "method", "tooManyFiles", "twice", "path"] },
  PGP_UNSUPPORTED: { problem: ["noIntegrity", "publicKey", "signed", "notPassphrase", "algorithm"] },
  HOSTS_INSTALLATION_REFUSED: { os: ["mac", "windows", "linux"] },
  INSTALLATION_PATH: {
    problem: [
      "notAbsolute",
      "notInApplications",
      "relayMissing",
      "cannotCheck",
      "notRealFolder",
      "notRealFile",
      "missing",
      "link",
      "tooManyFiles",
      "specialFile",
      "linkLeaves",
      "owner",
      "everyoneWrites",
      "groupWrites",
      "acl",
      "othersRename",
      "noSecurityInfo",
      "otherAccount",
      "othersChange",
      "othersReplace",
      "othersRemove",
      "noAccessList",
      "unknownAccessEntry",
    ],
  },
  HOST_REMOVED_AT_START: { problem: ["unreadable", "notRelay", "foreignManifest", "placeholderIds", "refused", "checkFailed"] },
};

/**
 * Fields whose presence (not their value) picks the variant: `server.<CODE>.<field>` (e.g. a recovery code
 * typo with a group, custom fields of a named column).
 */
const PRESENCE_FIELDS: ReadonlySet<string> = new Set(["group", "column", "letterU"]);

/** Every code with a text of its own (the keys `server.<CODE>` and `server.<CODE>.…` of the catalog). */
export const KNOWN_REASONS: ReadonlySet<string> = new Set(
  Object.keys(en)
    .filter((key) => key.startsWith("server.") && key !== "server.where" && !key.startsWith("server.where."))
    .map((key) => key.split(".")[1]!),
);

const ENTRY_KINDS = ["login", "note", "card", "identity", "other"] as const;

function has(key: string): key is MessageKey {
  return Object.hasOwn(en, key);
}

/** The catalog key for a code and its data, or null if this version has no text for it. */
export function messageKey(reason: string, data: MessageData): MessageKey | null {
  let key = `server.${reason}`;
  const variants = VARIANTS[reason];
  if (variants !== undefined) {
    for (const field of Object.keys(variants)) {
      const value = data[field];
      if (value === undefined || value === null || value === false) continue;
      key += PRESENCE_FIELDS.has(field) ? `.${field}` : `.${String(value)}`;
    }
  }
  // a value this version has no text for: the text of the variant without it, else of the code alone
  for (; key.length >= `server.${reason}`.length; key = key.slice(0, key.lastIndexOf("."))) {
    if (has(key)) return key;
  }
  return null;
}

function isData(value: unknown): value is MessageData {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

/** A value of the data as the text shows it; null for a nested code this version has no text for. */
function shown(name: string, value: unknown): string | number | null {
  if (typeof value === "number") return value;
  if (Array.isArray(value)) return formatList(value.map((v) => (typeof v === "number" ? formatNumber(v) : String(v))));
  if ((name === "kind" || name === "from" || name === "to") && (ENTRY_KINDS as readonly unknown[]).includes(value)) {
    return t(`fields.kind.${value as (typeof ENTRY_KINDS)[number]}`);
  }
  if (isData(value)) return serverText(value["reason"], value);
  return String(value ?? "");
}

/**
 * The parameters of a message: every value of the data, and the derived `{where}`, `{count}` of a list. Null if a
 * nested code has no text in this version: the whole message then falls back to the server's English text, which
 * names the reason, rather than leaving it out.
 */
function params(data: MessageData): Record<string, string | number> | null {
  const result: Record<string, string | number> = {};
  for (const [name, value] of Object.entries(data)) {
    const text = shown(name, value);
    if (text === null) return null;
    result[name] = text;
  }
  if (typeof data["item"] === "number") {
    result["where"] =
      typeof data["title"] === "string" && data["title"] !== ""
        ? t("server.where.title", { item: data["item"], title: data["title"] })
        : t("server.where", { item: data["item"] });
  }
  if (Array.isArray(data["groups"]) && result["count"] === undefined) result["count"] = data["groups"].length;
  if (result["cause"] === undefined) result["cause"] = "";
  return result;
}

const translate = t as (key: MessageKey, params?: Record<string, string | number>) => string;

/**
 * The text of a code in the current language, or null for a code this version does not know (the caller
 * then shows the server's English message).
 */
export function serverText(reason: unknown, data: MessageData = {}): string | null {
  if (typeof reason !== "string") return null;
  const key = messageKey(reason, data);
  if (key === null) return null;
  const values = params(data);
  if (values === null) return null;
  const text = translate(key, values).trim();
  // a value the text names is missing (an older server): its English message says more than a gap would
  return /\{\w+\}/.test(text) ? null : text;
}

/** A warning or "not taken over" line of the server: its code, values and English text. */
export interface ServerNotice {
  reason: string;
  data?: MessageData;
  message: string;
}

/** The text of a notice, or its English message for a code this version does not know. */
export function noticeText(notice: ServerNotice): string {
  return serverText(notice.reason, notice.data ?? {}) ?? notice.message;
}

/**
 * The text of a status the server sends in English and, from a version on, also with its code (`…Detail`):
 * the coded one if there is one, else the English text.
 */
export function codedText(detail: ServerNotice | null | undefined, english: string | null): string | null {
  return detail != null ? noticeText(detail) : english;
}

/** The same for a list: the coded lines if the server sent them, else the English ones. */
export function codedTexts(details: readonly ServerNotice[] | undefined, english: readonly string[]): string[] {
  return details !== undefined && details.length === english.length ? details.map(noticeText) : [...english];
}
