import { t } from "../i18n";
import { noticeText, serverText, type MessageData, type ServerNotice } from "./serverMessages";
import type {
  SlotInfo,
  HeldSlot,
  JoinRequest,
  JoinResult,
  NewDevice,
  SyncDetails,
  Attachment,
  BrowserHostsReport,
  BrowsersInfo,
  EntryContent,
  EntryDetails,
  EntryField,
  MergeResult,
  TagRename,
  PasswordHealth,
  FieldSpec,
  NewField,
  NewKindEntry,
  NewLogin,
  OneTimeCode,
  CsvImportResult,
  CsvPreview,
  DuplicateMode,
  Entry,
  ExportFile,
  EntryFields,
  ImportEntry,
  KeyFileChoice,
  LeakCheck,
  NewEntry,
  PassphraseSuggestion,
  Policy,
  PolicyStrength,
  ReEntry,
  RecoveryOffer,
  RekeyAnswer,
  RekeyOutcome,
  RekeyRunning,
  RotationList,
  ForgetOutcome,
  StateInfo,
  VaultList,
} from "./types";
import { fieldState } from "../lib/entryModel";
import { breachFileChanged, breachFileFromState, rememberedBreachFile } from "../lib/breachFile";
import { buildSecretFrame, type FrameField } from "../lib/secretFrame";
import { buildUnlockFrame } from "../lib/unlockFrame";
import { newNonce, PROOF_NONCE_HEADER, PROOF_PATH, verifyPageProof } from "../lib/instanceProof";
import type { GoneReason } from "../lib/stopped";

/** How the UI should react to a failed request. */
export type ErrorKind =
  | "invalid" // 400, 404, 409, 413: show the message
  | "wrongPassphrase" // 401
  | "session" // 403: token/Host/Origin invalid
  | "locked" // 423
  | "shutdown" // 503
  | "network" // server not reachable
  | "unverified" // the app did not prove itself (lib/instanceProof): nothing was sent
  | "other";

export class ApiError extends Error {
  readonly status: number;
  readonly kind: ErrorKind;
  /** Machine-readable `reason` from the error body, if any (e.g. "WRONG_KEY_FILE"). */
  readonly reason: string | null;
  /** The values the error names (the other fields of the body, e.g. `{ "group": 3 }`). */
  readonly data: MessageData;
  /** The server's English message, as sent. */
  readonly serverMessage: string;
  /** False if the request itself never went out, because the server had not proved itself (proveInstance). */
  sent = true;
  /**
   * True if the request is out of date, since the session token was replaced: it was given up, or its failure is one of
   * the app that ran before. Nothing to report, and it says nothing of the session of now.
   */
  superseded = false;

  /**
   * `message` is the text of the `reason` in the current language (api/serverMessages.ts); the server's
   * English message only for a reason this version does not know, or none.
   */
  constructor(status: number, message: string, reason: string | null = null, data: MessageData = {}) {
    super(serverText(reason, data) ?? message);
    this.name = "ApiError";
    this.status = status;
    this.kind = kindForStatus(status);
    this.reason = reason;
    this.data = data;
    this.serverMessage = message;
  }
}

export type UnlockFailure = "keyFileRequired" | "wrongKeyFile" | "wrongMaster";

/** Maps the unlock error reasons; a 401 without a reason counts as a wrong passphrase. None of an earlier session counts. */
export function unlockFailure(err: unknown): UnlockFailure | null {
  if (!(err instanceof ApiError) || err.superseded) return null;
  if (err.reason === "KEY_FILE_REQUIRED") return "keyFileRequired";
  if (err.reason === "WRONG_KEY_FILE") return "wrongKeyFile";
  if (err.reason === "WRONG_MASTER" || err.status === 401) return "wrongMaster";
  return null;
}

/**
 * True if the error ends this tab's session (invalid session, app not reachable, shutting down
 * or not proving itself): App shows a full-page message, so re-reading state makes no sense.
 */
export function isFatal(err: unknown): boolean {
  return (
    err instanceof ApiError &&
    (err.kind === "session" || err.kind === "network" || err.kind === "shutdown" || err.kind === "unverified")
  );
}

/** True if the error carries this machine-readable `reason` (docs/API.md "Errors"). */
export function hasReason(err: unknown, reason: string): boolean {
  return err instanceof ApiError && err.reason === reason;
}

/**
 * 409 VAULT_READ_ONLY: the vault is open read-only (state.readOnly); the message says why.
 * Every writing endpoint answers it, also when the vault became read-only while a form was open.
 */
export function isReadOnlyRefusal(err: unknown): err is ApiError {
  return err instanceof ApiError && err.reason === "VAULT_READ_ONLY";
}

/** 409 ENTRY_CHANGED: the entry is not the one the edit began with; nothing was saved, and the list is out of date. */
export function isEntryChanged(err: unknown): err is ApiError {
  return err instanceof ApiError && err.reason === "ENTRY_CHANGED";
}

/** POST /api/entries/import answers 400 MASTER_REQUIRED for a token made outside this vault. */
export function needsMasterForImport(err: unknown): boolean {
  return err instanceof ApiError && err.status === 400 && err.reason === "MASTER_REQUIRED";
}

export type VaultFailure = "inUse" | "noSuchVault" | "exists" | "invalidName" | "currentVault" | "unfinished";

/** Maps errors of the /api/vaults endpoints (open, new, rename, delete, backup). */
export function vaultFailure(err: unknown): VaultFailure | null {
  if (!(err instanceof ApiError)) return null;
  if (err.reason === "VAULT_IN_USE") return "inUse";
  if (err.reason === "CURRENT_VAULT") return "currentVault";
  if (err.reason === "UNFINISHED_TRANSACTION") return "unfinished";
  if (err.reason === "NO_SUCH_VAULT" || err.status === 404) return "noSuchVault";
  if (err.reason === "VAULT_EXISTS") return "exists";
  if (err.status === 400) return "invalidName";
  return null;
}

export function vaultFailureMessage(failure: VaultFailure, name: string): string {
  return t(`app.vaultFailure.${failure}`, { name });
}

/** The text of each unlock failure, read in the current language (`UNLOCK_FAILURE_MESSAGES[failure]`). */
export const UNLOCK_FAILURE_MESSAGES: Readonly<Record<UnlockFailure, string>> = {
  get keyFileRequired() {
    return t("app.unlockFailure.keyFileRequired");
  },
  get wrongKeyFile() {
    return t("app.unlockFailure.wrongKeyFile");
  },
  get wrongMaster() {
    return t("app.unlockFailure.wrongMaster");
  },
};

/**
 * Status of the refusal this client makes itself, without sending anything, when the app did not
 * prove that it knows the token (421 Misdirected Request: the request would reach the wrong server).
 */
export const UNVERIFIED_STATUS = 421;

export function kindForStatus(status: number): ErrorKind {
  switch (status) {
    case 0:
      return "network";
    case 401:
      return "wrongPassphrase";
    case 403:
      return "session";
    case 423:
      return "locked";
    case 503:
      return "shutdown";
    case UNVERIFIED_STATUS:
      return "unverified";
    case 400:
    case 404:
    case 409:
    case 413:
      return "invalid";
    default:
      return "other";
  }
}

/** Statuses with their own text for an error response without a message. */
const FALLBACK_STATUSES = [0, 400, 401, 403, 404, 409, 413, UNVERIFIED_STATUS, 423, 429, 503] as const;
type FallbackStatus = (typeof FALLBACK_STATUSES)[number];

function fallbackMessage(status: number): string {
  return (FALLBACK_STATUSES as readonly number[]).includes(status)
    ? t(`app.http.${status as FallbackStatus}`)
    : t("app.http.other", { status: String(status) });
}

/** Reads `{"error": "...", "reason": "...", ...data}` from an error response; never throws. */
async function errorFromResponse(res: Response): Promise<ApiError> {
  let message = "";
  let reason: string | null = null;
  let data: MessageData = {};
  try {
    const body: unknown = await res.json();
    if (body !== null && typeof body === "object" && !Array.isArray(body)) {
      const { error, reason: r, ...rest } = body as { error?: unknown; reason?: unknown } & Record<string, unknown>;
      if (typeof error === "string") message = error;
      if (typeof r === "string") reason = r;
      data = rest;
    }
  } catch {
    // not JSON: use the fallback below
  }
  return new ApiError(res.status, message.trim() || fallbackMessage(res.status), reason, data);
}

/** How long a verified page proof also covers a GET without a body; every other request gets a fresh one. */
export const PROOF_REUSE_MS = 1000;
/** Waits before the proof is asked for again after a 429 (the server allows 32 a second). */
export const PROOF_BUSY_RETRIES_MS: readonly number[] = [250, 500, 1000];
/** A proof that has not arrived after this many seconds awake counts as no answer. */
export const PROOF_TIMEOUT_SECONDS = 10;
/**
 * A lock that has not been answered after this many seconds awake counts as no answer, so that it is asked for
 * again. Behind a long operation the server itself closes the connection after about 10 seconds; this limit is for
 * an app that cannot do that either, for example a suspended one. It counts ticks, which browsers slow down in a
 * hidden tab, so there it can take much longer.
 */
export const LOCK_TIMEOUT_SECONDS = 60;

let sessionToken: string | null = null;
/**
 * When the page proof for `sessionToken` was last verified, on both clocks; null: ask before the next
 * request. The monotonic clock may stop while the computer sleeps, the wall clock may be set back, so
 * a proof is fresh only if it is on both.
 */
let verifiedAt: { monotonic: number; wall: number } | null = null;

export function setSessionToken(token: string | null): void {
  sessionToken = token;
  verifiedAt = null;
}

/** The next request asks for a fresh page proof (the tab came back to the foreground). */
export function forgetProof(): void {
  verifiedAt = null;
}

function proofIsFresh(): boolean {
  if (verifiedAt === null) return false;
  const ages = [performance.now() - verifiedAt.monotonic, Date.now() - verifiedAt.wall];
  return ages.every((age) => age >= 0 && age < PROOF_REUSE_MS);
}

/** An error of this client itself, before the request was sent: always its own text, nothing of an answer. */
function notSent(status: number): ApiError {
  const err = new ApiError(status, fallbackMessage(status));
  err.sent = false;
  return err;
}

const unverified = (): ApiError => notSent(UNVERIFIED_STATUS);

/**
 * `token` is no longer this tab's: forgotten (then nothing is sent any more), or replaced by the one of
 * a second start, which is no alarm: the request may simply be repeated.
 */
function superseded(): ApiError {
  if (sessionToken === null) return unverified();
  const err = notSent(0);
  err.superseded = true;
  return err;
}

/** True if a second start has handed over another token than `token` since. */
const replaced = (token: string): boolean => sessionToken !== null && sessionToken !== token;

/**
 * `err` as the failure of a request that was sent with `token`. If that one was replaced since, only this is said:
 * whoever looks at the status, the kind or the reason would take an answer of the app that ran before for one of now.
 */
function ofSession(token: string, err: ApiError): ApiError {
  if (!replaced(token)) return err;
  const late = new ApiError(0, fallbackMessage(0));
  late.superseded = true;
  return late;
}

/**
 * Aborts `signal` after `limit` seconds, when `end` is called, or with the next tick once `over` is true. The
 * limit counts ticks of a timer, which stand still while the computer sleeps, so a tab that wakes up does not
 * find it over.
 */
function timeLimit(limit: number, over: () => boolean = () => false): { signal: AbortSignal; end: () => void } {
  const abort = new AbortController();
  let seconds = 0;
  const timer = setInterval(() => {
    if (++seconds >= limit || over()) abort.abort();
  }, 1000);
  return {
    signal: abort.signal,
    end: () => {
      clearInterval(timer);
      abort.abort();
    },
  };
}

/**
 * One request for a page proof: the status and, of a 200, the `proof`; null if no answer came within
 * PROOF_TIMEOUT_SECONDS. Whoever answers is not proven yet, so nothing else of the answer is read.
 */
async function requestProof(nonce: string): Promise<{ status: number; proof: unknown } | null> {
  const limit = timeLimit(PROOF_TIMEOUT_SECONDS);
  let text: string;
  try {
    const res = await fetch(PROOF_PATH, {
      method: "GET",
      headers: { [PROOF_NONCE_HEADER]: nonce },
      cache: "no-store",
      credentials: "same-origin",
      redirect: "error",
      referrerPolicy: "no-referrer",
      signal: limit.signal,
    });
    if (res.status !== 200) return { status: res.status, proof: null };
    text = await res.text();
  } catch {
    return null;
  } finally {
    limit.end(); // also a body that was not read
  }
  try {
    const body: unknown = JSON.parse(text);
    if (body !== null && typeof body === "object") return { status: 200, proof: (body as { proof?: unknown }).proof };
  } catch {
    // not JSON: no proof
  }
  return { status: 200, proof: null };
}

/**
 * Makes sure the server knows `token` before anything carrying it, or a secret, is sent
 * (lib/instanceProof, docs/API.md `GET /api/proof`): a fresh nonce, the answer checked with the
 * token, which is never sent here. `reuse`: a proof verified less than PROOF_REUSE_MS ago is
 * enough (a GET without a body). Otherwise it throws, and nothing is sent:
 * - no answer: "network";
 * - 429 (too many requests), also after a few more attempts, and 503 (shutting down): that status,
 *   with this client's own text;
 * - anything else, a wrong proof or any other status: "unverified". The token is forgotten in this
 *   client at once, so that nothing in this document can send it again; the caller (App) then shows
 *   that the app has stopped.
 */
async function proveInstance(token: string, reuse: boolean): Promise<void> {
  if (reuse && proofIsFresh()) return;
  verifiedAt = null;
  for (let attempt = 0; ; attempt++) {
    const nonce = newNonce();
    const answer = await requestProof(nonce);
    if (sessionToken !== token) throw superseded();
    if (answer === null) throw notSent(0);
    const wait = PROOF_BUSY_RETRIES_MS[attempt];
    if (answer.status === 429 && wait !== undefined) {
      await new Promise((resolve) => setTimeout(resolve, wait));
      if (sessionToken !== token) throw superseded();
      continue;
    }
    if (answer.status === 429 || answer.status === 503) throw notSent(answer.status);
    const proven = await verifyPageProof(token, nonce, globalThis.location?.origin ?? "", answer.proof);
    if (sessionToken !== token) throw superseded();
    if (!proven) {
      sessionToken = null;
      throw unverified();
    }
    verifiedAt = { monotonic: performance.now(), wall: Date.now() };
    return;
  }
}

type Body =
  | { kind: "none" }
  | { kind: "json"; value: unknown }
  | { kind: "bytes"; value: Uint8Array<ArrayBuffer> };

/**
 * The single place that talks to the server. Nothing is sent without a session token, and nothing
 * before the server has proved that it knows it (proveInstance). `wanted` is asked once more after the
 * proof, right before sending: false if the request is out of date by then. `signal` gives up waiting for
 * the answer, which then counts as none ("network").
 */
async function request(
  method: string,
  path: string,
  body: Body = { kind: "none" },
  extra: Record<string, string> = {},
  wanted: () => boolean = () => true,
  signal: AbortSignal | null = null,
): Promise<Response> {
  const token = sessionToken;
  if (token === null) throw unverified();
  await proveInstance(token, method === "GET" && body.kind === "none");
  if (sessionToken !== token || !wanted()) throw superseded();
  const headers = new Headers(extra);
  headers.set("Authorization", `Bearer ${token}`);
  let payload: BodyInit | undefined;
  if (body.kind === "json") {
    headers.set("Content-Type", "application/json");
    payload = JSON.stringify(body.value);
  } else if (body.kind === "bytes") {
    headers.set("Content-Type", "application/octet-stream");
    payload = body.value;
  }

  let res: Response;
  try {
    res = await fetch(path, {
      method,
      headers,
      body: payload ?? null,
      cache: "no-store",
      credentials: "same-origin",
      redirect: "error",
      referrerPolicy: "no-referrer",
      signal,
    });
  } catch {
    verifiedAt = null; // no answer: the next request asks for a proof again
    throw ofSession(token, new ApiError(0, fallbackMessage(0)));
  }
  if (!res.ok) throw ofSession(token, await errorFromResponse(res));
  return res;
}

async function json<T>(res: Response): Promise<T> {
  return (await res.json()) as T;
}

/** Sends secret bytes and wipes them afterwards (also on failure). */
async function sendSecret(method: string, path: string, bytes: Uint8Array<ArrayBuffer>, extra: Record<string, string> = {}): Promise<Response> {
  try {
    return await request(method, path, { kind: "bytes", value: bytes }, extra);
  } finally {
    bytes.fill(0);
  }
}

/**
 * The header that has the server check a new master or export passphrase against the remembered Pwned Passwords
 * file (docs/API.md, "Leak check of a new passphrase"); none without a remembered file.
 */
function leakCheckHeaders(): Record<string, string> {
  const file = rememberedBreachFile();
  return file === "" ? {} : { "X-Breach-File": encodeURIComponent(file) };
}

/** What the server says about the leak check of a new passphrase (X-Breach-Check). */
export function leakCheckOf(res: Response): LeakCheck {
  const check = res.headers.get("X-Breach-Check");
  if (check === "checked") return { kind: "checked" };
  if (check === "skipped") {
    return { kind: "skipped", problem: res.headers.get("X-Breach-Check-Problem") ?? "unreadable", file: rememberedBreachFile() };
  }
  return { kind: "none" };
}

/** Reads a binary export response into an owned array. */
async function exportFile(res: Response): Promise<ExportFile> {
  const bytes = new Uint8Array(await res.arrayBuffer());
  const entries = Number(res.headers.get("X-Export-Entries") ?? "0");
  return {
    bytes,
    entries: Number.isFinite(entries) ? entries : 0,
    skipped: skippedValues(res.headers.get("X-Export-Skipped")),
    warnings: exportWarnings(res.headers.get("X-Export-Notices"), res.headers.get("X-Export-Warnings")),
    leakCheck: leakCheckOf(res),
  };
}

/**
 * The warnings of a complete export in the current language: from X-Export-Notices (with their codes), else
 * the English texts of X-Export-Warnings.
 */
export function exportWarnings(notices: string | null, warnings: string | null): string[] {
  const parsed = notices ? noticeList(notices) : null;
  return parsed !== null ? parsed.map(noticeText) : skippedValues(warnings);
}

function noticeList(header: string): ServerNotice[] | null {
  try {
    const parsed: unknown = JSON.parse(decodeURIComponent(header));
    return Array.isArray(parsed) ? parsed.filter(isNotice) : null;
  } catch {
    return null;
  }
}

/** A warning or "not taken over" line as the server sends it (`reason`, `data`, `message`). */
export function isNotice(value: unknown): value is ServerNotice {
  if (value === null || typeof value !== "object") return false;
  const { reason, message, data } = value as Record<string, unknown>;
  return typeof reason === "string" && typeof message === "string"
    && (data === undefined || (data !== null && typeof data === "object" && !Array.isArray(data)));
}

/** X-Export-Skipped: a percent-encoded JSON array of strings (docs/API.md, "Export"); anything else counts as none. */
export function skippedValues(header: string | null): string[] {
  if (!header) return [];
  try {
    const parsed: unknown = JSON.parse(decodeURIComponent(header));
    return Array.isArray(parsed) ? parsed.filter((item): item is string => typeof item === "string") : [];
  } catch {
    return [];
  }
}

/** Sends the unlock frame (docs/API.md "Unlock body"). The caller zeroes `keyFile`. */
async function postUnlockFrame(path: string, passphrase: string, keyFile: Uint8Array | null): Promise<void> {
  await sendSecret("POST", path, buildUnlockFrame(passphrase, keyFile));
}

const entryPath = (id: string): string => `/api/entries/${encodeURIComponent(id)}`;
const fieldPath = (id: string, fieldId: string): string => `${entryPath(id)}/fields/${encodeURIComponent(fieldId)}`;

function jsonBytes(value: unknown): Uint8Array {
  return new TextEncoder().encode(JSON.stringify(value));
}

/** The frame fields of the hidden and TOTP values of new fields, in their order (text and date have none). */
const fieldSecrets = (fields: readonly NewField[]): string[] =>
  fields.filter((f) => f.spec.kind === "hidden" || f.spec.kind === "totp").map((f) => f.secret ?? "");

/** Reads an offered recovery code: the code in the body, its groups and number in headers. */
async function recoveryOffer(res: Response): Promise<RecoveryOffer> {
  const groups = (res.headers.get("X-Recovery-Groups") ?? "").split(",").map(Number);
  const sequence = Number(res.headers.get("X-Recovery-Sequence"));
  const code = await res.text();
  const [first, second] = groups;
  const valid =
    groups.length === 2 && first !== undefined && second !== undefined && Number.isInteger(first) && Number.isInteger(second)
    && first >= 1 && second <= 11 && first < second && Number.isInteger(sequence) && sequence >= 1
    && /^spmr1:([0-9A-Z]{5}-){10}[0-9A-Z]{5}$/.test(code);
  if (!valid) throw new ApiError(500, t("app.http.badAnswer"));
  return { code, groups: [first, second], sequence };
}

/** Kind byte of a master re-entry (docs/API.md "Re-entry"). */
const RE_ENTRY_MASTER = 1;

/** The three fields of a master re-entry: kind, key file text (empty: none or the preloaded one), passphrase. */
function reEntryFields(reEntry: ReEntry): FrameField[] {
  return [Uint8Array.of(RE_ENTRY_MASTER), reEntry.keyFile, reEntry.master];
}

/** The key file of a master slot spec: the choice byte (0 none, 1 this file, 2 preloaded), then the text. */
function keyFileChoiceFields(choice: KeyFileChoice): FrameField[] {
  switch (choice.kind) {
    case "none":
      return [Uint8Array.of(0), null];
    case "file":
      return [Uint8Array.of(1), choice.bytes];
    case "preloaded":
      return [Uint8Array.of(2), null];
  }
}

export const api = {
  state: async (): Promise<StateInfo> => {
    const take = breachFileFromState();
    const info = await json<StateInfo>(await request("GET", "/api/state"));
    take(info.breachFile);
    return info;
  },
  /**
   * Why the app is gone, or null if it is still there: the retry after a request that got no answer
   * (lib/stopped). Asks only for a fresh page proof, which the app answers even while a long operation
   * holds the vault; any other request would wait for its end.
   */
  goneReason: async (): Promise<GoneReason | null> => {
    try {
      await api.verifyInstance();
      return null;
    } catch (err) {
      if (!(err instanceof ApiError)) return null;
      return err.kind === "network" || err.kind === "unverified" || err.kind === "shutdown" ? err.kind : null;
    }
  },
  /**
   * Asks the app for a fresh page proof, without sending anything else: the tab came back to the
   * foreground (lib/instanceProof). Throws like any request, "unverified" if the proof is wrong.
   */
  verifyInstance: async (): Promise<void> => {
    const token = sessionToken;
    if (token === null) throw unverified();
    await proveInstance(token, false);
  },

  /**
   * Creates the vault with the recovery code offered before (newRecoveryCode). Secret frame: key file
   * text (empty: none), master passphrase, the two groups as typed. `keyFile`: trimmed key file text
   * bytes, or null; the caller zeroes it.
   */
  createVault: async (passphrase: string, keyFile: Uint8Array | null, groups: [string, string]): Promise<LeakCheck> =>
    leakCheckOf(await sendSecret("POST", "/api/vault", buildSecretFrame([keyFile, passphrase, groups[0], groups[1]]), leakCheckHeaders())),

  /**
   * A new recovery code to show: before the vault exists without a re-entry (`null`), else to
   * replace the current code (re-entry). Not saved until committed.
   */
  newRecoveryCode: async (reEntry: ReEntry | null): Promise<RecoveryOffer> =>
    recoveryOffer(
      reEntry === null
        ? await request("POST", "/api/slots/recovery/new")
        : await sendSecret("POST", "/api/slots/recovery/new", buildSecretFrame(reEntryFields(reEntry))),
    ),

  /** Saves the code offered last, confirmed by its two groups as typed. */
  commitRecoveryCode: async (groups: [string, string]): Promise<void> => {
    await sendSecret("POST", "/api/slots/recovery", buildSecretFrame(groups));
  },

  /** "Forgot your master passphrase?": the recovery code opens the restricted state RECOVERING; answers the new code. */
  recoverStart: async (code: string): Promise<RecoveryOffer> =>
    recoveryOffer(await sendSecret("POST", "/api/recover/start", buildSecretFrame([code]))),

  /**
   * Ends the recover flow: the new master slot (key file choice, new master) and the two groups of
   * the new recovery code, saved together; then the vault is unlocked.
   */
  recoverFinish: async (keyFile: KeyFileChoice, master: string, groups: [string, string]): Promise<LeakCheck> =>
    leakCheckOf(
      await sendSecret("POST", "/api/recover/finish", buildSecretFrame([...keyFileChoiceFields(keyFile), master, groups[0], groups[1]]),
        leakCheckHeaders()),
    ),

  unlock: (passphrase: string, keyFile: Uint8Array | null = null): Promise<void> =>
    postUnlockFrame("/api/unlock", passphrase, keyFile),

  /** Generates a new key file text. Does not change the vault. */
  newKeyFile: async (): Promise<string> => (await request("POST", "/api/keyfile/new")).text(),

  /**
   * Writes a new master slot (PUT /api/vault/master): every change of the master passphrase or
   * the key file. Secret frame: re-entry (current master, current key file), key file choice
   * (one byte), key file text (only with choice 1), new master passphrase (the current one to
   * change only the key file). The key file is kept only if `keyFile` names it. The frame is
   * zeroed after sending; the caller zeroes the key file bytes. A new master is checked against the remembered
   * Pwned Passwords file (the server skips that when the master stays the same).
   */
  setMaster: async (reEntry: ReEntry, keyFile: KeyFileChoice, master: string): Promise<LeakCheck> =>
    leakCheckOf(
      await sendSecret("PUT", "/api/vault/master", buildSecretFrame([...reEntryFields(reEntry), ...keyFileChoiceFields(keyFile), master]),
        leakCheckHeaders()),
    ),

  /**
   * The first step of a re-key (POST /api/vault/rekey/new): checks the re-entry, the new master slot spec and the
   * consent to remove passkey and device slots, and answers the new recovery code. Writes nothing.
   */
  offerRekey: async (reEntry: ReEntry, keyFile: KeyFileChoice, master: string, removeOtherSlots: boolean): Promise<RecoveryOffer> => {
    const res = await sendSecret("POST", "/api/vault/rekey/new",
      buildSecretFrame([...reEntryFields(reEntry), ...keyFileChoiceFields(keyFile), master, Uint8Array.of(removeOtherSlots ? 1 : 0)]),
      leakCheckHeaders());
    return { ...(await recoveryOffer(res)), leakCheck: leakCheckOf(res) };
  },

  /** The re-key (POST /api/vault/rekey): the fields of offerRekey and the two groups of the offered code. */
  rekey: async (reEntry: ReEntry, keyFile: KeyFileChoice, master: string, removeOtherSlots: boolean, groups: [string, string]): Promise<RekeyOutcome | RekeyRunning> =>
    json<RekeyOutcome | RekeyRunning>(
      await sendSecret("POST", "/api/vault/rekey",
        buildSecretFrame([...reEntryFields(reEntry), ...keyFileChoiceFields(keyFile), master, Uint8Array.of(removeOtherSlots ? 1 : 0), groups[0], groups[1]]),
        leakCheckHeaders()),
    ),

  /** What became of a re-key that goes on; an error if it failed. */
  rekeyOutcome: async (job: string): Promise<RekeyOutcome | RekeyRunning> =>
    json<RekeyOutcome | RekeyRunning>(await request("GET", `/api/vault/rekey/${encodeURIComponent(job)}`)),

  /** Every key slot of the unlocked vault: master, passkeys, recovery code, devices (GET /api/slots). */
  slots: async (): Promise<SlotInfo[]> => json<SlotInfo[]>(await request("GET", "/api/slots")),

  /** Removes a device slot (POST /api/slots/remove) with a re-entry; answers the slot removed. */
  removeDeviceSlot: async (reEntry: ReEntry, id: string): Promise<SlotInfo> =>
    json<SlotInfo>(await sendSecret("POST", "/api/slots/remove", buildSecretFrame([...reEntryFields(reEntry), id]))),

  /** How this computer syncs the vault. Costs the app memory: when a dialog opens or after a change, never regularly. */
  syncDetails: async (): Promise<SyncDetails> => json<SyncDetails>(await request("GET", "/api/sync")),

  /** Syncs the open vault through a folder from now on; the first sync follows in the background. */
  setUpSync: async (folder: string, exchange: string, label: string): Promise<void> => {
    await request("POST", "/api/sync", { kind: "json", value: { folder, exchange, label } });
  },

  syncNow: async (): Promise<void> => {
    await request("POST", "/api/sync/now");
  },

  /** Lets the sync go on without a file that pauses it, as long as its content stays the same. */
  ignoreSyncFile: async (id: string): Promise<"DONE" | "GONE" | "RUNNING"> =>
    (await json<{ result: "DONE" | "GONE" | "RUNNING" }>(await request("POST", "/api/sync/ignore", { kind: "json", value: { id } }))).result,

  /** Stops the sync on this computer; false: at once, without bringing the last changes to the others. */
  leaveSync: async (tellOthers: boolean): Promise<"LEFT" | "FAILED" | "RUNNING"> =>
    (await json<{ result: "LEFT" | "FAILED" | "RUNNING" }>(await request("POST", "/api/sync/leave", { kind: "json", value: { tellOthers } }))).result,

  /** Makes a vault from the files in a sync folder and opens it. RUNNING: ask joinResult; it may open the vault later. */
  joinVault: async (join: JoinRequest, keyFile: Uint8Array | null, master: string): Promise<JoinResult> =>
    json<JoinResult>(await sendSecret("POST", "/api/sync/join",
      buildSecretFrame([join.name, join.folder, join.file, join.epoch, join.label, keyFile, master]))),

  /**
   * Looks at the re-key of another computer and changes nothing. `file`: its name, or "". `keyFile` and `master`: those chosen
   * at the re-key; `ownKeyFile`: that of this vault. RUNNING: ask rekeyResult.
   */
  previewRekey: async (file: string, keyFile: Uint8Array | null, ownKeyFile: Uint8Array | null, master: string): Promise<RekeyAnswer> =>
    json<RekeyAnswer>(await sendSecret("POST", "/api/sync/rekey/preview", buildSecretFrame([file, keyFile, ownKeyFile, master]))),

  /** Takes over what previewRekey found, or keeps this computer's own re-key. RUNNING: ask rekeyResult. */
  decideRekey: async (decision: "take" | "keep", reEntry: ReEntry, id: string, keyFile: Uint8Array | null, master: string): Promise<RekeyAnswer> =>
    json<RekeyAnswer>(await sendSecret("POST", `/api/sync/rekey/${decision}`, buildSecretFrame([...reEntryFields(reEntry), id, keyFile, master]))),

  /** What became of one of the two; an error if it failed. No activity for the auto-lock. */
  rekeyResult: async (job: string): Promise<RekeyAnswer> => json<RekeyAnswer>(await request("GET", `/api/sync/rekey/${encodeURIComponent(job)}`)),

  /** What became of the last join; an error if it failed. No activity for the auto-lock. */
  joinResult: async (): Promise<JoinResult> => json<JoinResult>(await request("GET", "/api/sync/join")),

  /** The other computers that the user has not seen yet; asked again when `slotNews` changes. */
  newDevices: async (): Promise<NewDevice[]> => json<NewDevice[]>(await request("GET", "/api/sync/new-devices")),

  /** The user knows these computers: they are no longer announced here. */
  seenDevices: async (ids: readonly string[]): Promise<void> => {
    await request("POST", "/api/sync/new-devices/seen", { kind: "json", value: { ids } });
  },

  /** The unlock methods of other computers that wait for the user; asked again when `slotNews` changes. */
  heldSlots: async (): Promise<HeldSlot[]> => json<HeldSlot[]>(await request("GET", "/api/sync/slots")),

  /** Takes a new master passphrase of another computer over, by typing it. */
  takeOverMaster: async (token: string, keyFile: Uint8Array | null, master: string): Promise<void> => {
    await sendSecret("POST", "/api/sync/slots/master", buildSecretFrame([token, keyFile, master]));
  },

  /** Takes any other change over ("confirm"), or keeps the own one in a conflict ("keep"). */
  decideSlot: async (decision: "confirm" | "keep", reEntry: ReEntry, token: string): Promise<void> => {
    await sendSecret("POST", `/api/sync/slots/${decision}`, buildSecretFrame([...reEntryFields(reEntry), token]));
  },

  /** Removes another computer from the sync for good; `anyway`: also if changes of it may be missing here. */
  removeSyncDevice: async (reEntry: ReEntry, id: string, anyway: boolean): Promise<void> => {
    await sendSecret("POST", "/api/sync/devices/remove", buildSecretFrame([...reEntryFields(reEntry), id, anyway ? "anyway" : ""]));
  },

  /** The open rotation list of the last re-key; 409 NO_ROTATION without one. */
  rotation: async (): Promise<RotationList> => json<RotationList>(await request("GET", "/api/rotation")),

  /** Checks an entry off the rotation list ("Changed at the site"). */
  rotationDone: async (id: string): Promise<void> => {
    await request("POST", `/api/rotation/${encodeURIComponent(id)}/done`);
  },

  /**
   * The forget step: removes the previous passwords from before the re-key and closes the list. It removes passwords
   * for good, so it brings a re-entry, like an export.
   */
  forgetBeforeRekey: async (reEntry: ReEntry): Promise<ForgetOutcome> =>
    json<ForgetOutcome>(await sendSecret("POST", "/api/rotation/forget", buildSecretFrame(reEntryFields(reEntry)))),

  /** Keep-alive: counts as activity for the server's idle lock. */
  ping: async (): Promise<void> => {
    await request("POST", "/api/ping");
  },

  listVaults: async (): Promise<VaultList> => json<VaultList>(await request("GET", "/api/vaults")),

  /** Locks the current vault and opens another existing one. */
  openVault: async (name: string): Promise<void> => {
    await request("POST", "/api/vaults/open", { kind: "json", value: { name } });
  },

  /** Switches to a new, not yet created vault (state UNINITIALIZED). */
  newVault: async (name: string): Promise<void> => {
    await request("POST", "/api/vaults", { kind: "json", value: { name } });
  },

  /**
   * Locks the vault; not sent if `wanted` says after the server's proof that it is out of date. Without an
   * answer it fails after LOCK_TIMEOUT_SECONDS, or soon after a second start: the app that runs now is to be asked.
   */
  lock: async (wanted?: () => boolean): Promise<void> => {
    const token = sessionToken;
    const limit = timeLimit(LOCK_TIMEOUT_SECONDS, () => token !== null && replaced(token));
    try {
      await request("POST", "/api/lock", { kind: "none" }, {}, wanted, limit.signal);
    } finally {
      limit.end();
    }
  },

  quit: async (): Promise<void> => {
    await request("POST", "/api/quit");
  },

  listEntries: async (): Promise<Entry[]> => json<Entry[]>(await request("GET", "/api/entries")),

  createEntry: async (entry: NewEntry): Promise<Entry> =>
    json<Entry>(await request("POST", "/api/entries", { kind: "json", value: entry })),

  importEntry: async (entry: ImportEntry): Promise<Entry> =>
    json<Entry>(await request("POST", "/api/entries/import", { kind: "json", value: entry })),

  /** New entry with an existing password (secret frame: JSON fields, password). */
  createStoredEntry: async (fields: EntryFields, password: string): Promise<Entry> =>
    json<Entry>(await sendSecret("POST", "/api/entries/stored", buildSecretFrame([jsonBytes(fields), password]))),

  /** Replaces the password of a STORED entry; the previous one moves into the history. */
  changeStoredPassword: async (id: string, password: string): Promise<Entry> =>
    json<Entry>(await sendSecret("PUT", `${entryPath(id)}/password`, new TextEncoder().encode(password))),

  /** Repeats an import that answered MASTER_REQUIRED, with a re-entry (secret frame: JSON, re-entry). */
  importEntryWithMaster: async (entry: ImportEntry, reEntry: ReEntry): Promise<Entry> =>
    json<Entry>(await sendSecret("POST", "/api/entries/import-with-master", buildSecretFrame([jsonBytes(entry), ...reEntryFields(reEntry)]))),

  /**
   * CSV import. `csv` is NOT zeroed here (preview and import send the same file);
   * the caller wipes it after the last request.
   */
  previewCsv: async (csv: Uint8Array<ArrayBuffer>, duplicates: DuplicateMode): Promise<CsvPreview> =>
    json<CsvPreview>(await request("POST", `/api/import/csv?mode=preview&duplicates=${duplicates}`, { kind: "bytes", value: csv })),

  importCsv: async (csv: Uint8Array<ArrayBuffer>, duplicates: DuplicateMode): Promise<CsvImportResult> =>
    json<CsvImportResult>(await request("POST", `/api/import/csv?mode=import&duplicates=${duplicates}`, { kind: "bytes", value: csv })),

  /**
   * Import of an encrypted file: an age file (Hatchlock's encrypted export) or a password-protected
   * Bitwarden export. Secret frame: passphrase, file. The frame is zeroed after sending; `file` is NOT
   * (preview and import send it), the caller wipes it.
   */
  previewAge: async (file: Uint8Array<ArrayBuffer>, passphrase: string, duplicates: DuplicateMode): Promise<CsvPreview> =>
    json<CsvPreview>(await sendSecret("POST", `/api/import/encrypted?mode=preview&duplicates=${duplicates}`, buildSecretFrame([passphrase, file]))),

  importAge: async (file: Uint8Array<ArrayBuffer>, passphrase: string, duplicates: DuplicateMode): Promise<CsvImportResult> =>
    json<CsvImportResult>(await sendSecret("POST", `/api/import/encrypted?mode=import&duplicates=${duplicates}`, buildSecretFrame([passphrase, file]))),

  /**
   * Encrypted export (age file with the export passphrase). Secret frame: re-entry (checked
   * first, 401 WRONG_MASTER / WRONG_KEY_FILE), export passphrase. The caller zeroes the returned bytes.
   */
  exportEncrypted: async (reEntry: ReEntry, passphrase: string, content: "json" | "csv" = "csv"): Promise<ExportFile> =>
    exportFile(
      await sendSecret("POST", content === "json" ? "/api/export/json-age" : "/api/export/age", buildSecretFrame([...reEntryFields(reEntry), passphrase]),
        leakCheckHeaders()),
    ),

  /**
   * Encrypted complete export of the chosen entries only (POST /api/export/selected). Secret frame: re-entry,
   * export passphrase, the entry ids separated by commas. Always encrypted. The caller zeroes the returned bytes.
   */
  exportSelected: async (reEntry: ReEntry, passphrase: string, ids: readonly string[]): Promise<ExportFile> =>
    exportFile(await sendSecret("POST", "/api/export/selected", buildSecretFrame([...reEntryFields(reEntry), passphrase, ids.join(",")]),
      leakCheckHeaders())),

  /** Unencrypted export (the complete Bitwarden JSON, or Bitwarden CSV, in plain text). Secret frame: re-entry. */
  exportPlain: async (reEntry: ReEntry, content: "json" | "csv" = "csv"): Promise<ExportFile> =>
    exportFile(await sendSecret("POST", content === "json" ? "/api/export/json" : "/api/export/csv", buildSecretFrame(reEntryFields(reEntry)))),

  /**
   * Copies of the open vault that still open with an earlier master passphrase and key file
   * (its backups). Unlocked vault only.
   */
  oldCopies: async (): Promise<string[]> => (await json<{ files: string[] }>(await request("GET", "/api/vault/backups"))).files,

  /** Moves these copies (paths from oldCopies) into the trash folder; returns their new paths. */
  trashOldCopies: async (files: readonly string[]): Promise<string[]> =>
    (await json<{ trashed: string[] }>(await request("POST", "/api/vault/backups/trash", { kind: "json", value: { files } }))).trashed,

  renameVault: async(from: string, to: string): Promise<void> => {
    await request("POST", "/api/vaults/rename", { kind: "json", value: { from, to } });
  },

  /** Moves a vault (not the current one) into the trash folder; returns the new path. */
  deleteVault: async (name: string): Promise<string> =>
    (await json<{ trashedTo: string }>(await request("POST", "/api/vaults/delete", { kind: "json", value: { name } }))).trashedTo,

  /** Merges a file of `conflictCopies` (GET /api/vaults) into the open vault (concept folder-sync 8.4). */
  mergeCopy: async (file: string): Promise<MergeResult> =>
    json<MergeResult>(await request("POST", "/api/vault/merge", { kind: "json", value: { file } })),

  /** Moves a file of `conflictCopies` into the trash folder, if it is still the one merged (`sha256`); returns the new path. */
  trashConflictCopy: async (file: string, sha256: string): Promise<string> =>
    (await json<{ trashedTo: string }>(await request("POST", "/api/vault/merge/trash", { kind: "json", value: { file, sha256 } }))).trashedTo,

  /** Keep this version of a conflict copy: the entry it was split from becomes it; the copy is purged. */
  keepConflictVersion: async (id: string): Promise<EntryDetails> =>
    json<EntryDetails>(await request("POST", `${entryPath(id)}/keep-version`)),

  /** Delete this version of a conflict copy: it is purged. */
  deleteConflictVersion: async (id: string): Promise<void> => {
    await request("POST", `${entryPath(id)}/delete-version`);
  },

  /** Writes a backup copy; returns its path. */
  backupVault: async (name: string): Promise<string> =>
    (await json<{ file: string }>(await request("POST", "/api/vaults/backup", { kind: "json", value: { name } }))).file,

  /** `was`: the fields the edit began with (see isEntryChanged). */
  updateEntry: async (id: string, fields: EntryFields, was: EntryFields): Promise<Entry> =>
    json<Entry>(await request("PUT", entryPath(id), { kind: "json", value: { ...fields, was } })),

  rotateEntry: async (id: string, policy: Policy): Promise<Entry> =>
    json<Entry>(await request("POST", `${entryPath(id)}/rotate`, { kind: "json", value: { policy } })),

  deleteEntry: async (id: string): Promise<void> => {
    await request("DELETE", entryPath(id));
  },

  /**
   * Fetches a password. `history` = index of a previous password (0 = most recent).
   * The caller must not keep the result longer than needed.
   */
  password: async (id: string, history?: number): Promise<string> => {
    const query = history === undefined ? "" : `?history=${history}`;
    const res = await request("POST", `${entryPath(id)}/password${query}`);
    return res.text();
  },

  /**
   * A suggested master passphrase of random words (works without an unlocked vault). The
   * strength comes in headers; the body is the passphrase, like a revealed password.
   */
  suggestPassphrase: async (words?: number): Promise<PassphraseSuggestion> => {
    const res = await request("POST", `/api/passphrase${words === undefined ? "" : `?words=${words}`}`);
    const count = Number(res.headers.get("X-Passphrase-Words"));
    const bits = Number(res.headers.get("X-Passphrase-Bits"));
    const passphrase = await res.text();
    if (!Number.isInteger(count) || count <= 0 || !Number.isFinite(bits) || bits <= 0 || passphrase === "") {
      throw new ApiError(500, t("app.http.badAnswer"));
    }
    return { passphrase, words: count, bits };
  },

  policyStrength: async (policy: Policy): Promise<PolicyStrength> =>
    json<PolicyStrength>(await request("POST", "/api/policy", { kind: "json", value: policy })),

  // ---- vault format 7: kinds, fields, codes, re-prompt, attachments, trash ----

  entryDetails: async (id: string): Promise<EntryDetails> => json<EntryDetails>(await request("GET", entryPath(id))),

  /** A note, card, identity or other entry. Secret frame: the JSON, then the value of each hidden or TOTP field in order. */
  createKindEntry: async (entry: NewKindEntry): Promise<EntryDetails> => {
    const { fields, ...content } = entry;
    const body = { ...content, fields: fields.map((f) => f.spec) };
    return json<EntryDetails>(await sendSecret("POST", "/api/entries/kinds", buildSecretFrame([jsonBytes(body), ...fieldSecrets(fields)])));
  },

  /**
   * A login with tags, favourite, expiry and fields in one transaction (vault format 7). Secret frame: the JSON,
   * the password ("" for a generated one, `policy` set), then the value of each hidden or TOTP field in order.
   */
  createLogin: async (entry: NewLogin, password: string): Promise<Entry> => {
    const { fields, ...content } = entry;
    const body = { ...content, fields: fields.map((f) => f.spec) };
    return json<Entry>(await sendSecret("POST", "/api/entries/login", buildSecretFrame([jsonBytes(body), password, ...fieldSecrets(fields)])));
  },

  /**
   * Kind, title, username (logins), websites, notes, tags, favourite, expiry and re-prompt; fields and passwords stay.
   * `was`: the entry the edit began with (see isEntryChanged).
   */
  editContent: async (id: string, content: EntryContent, was: EntryDetails): Promise<EntryDetails> => {
    const { kind, title, username, urls, notes, tags, favorite, expires, reprompt } = was;
    const value = { ...content, was: { kind, title, username, urls, notes, tags, favorite, expires, reprompt } };
    return json<EntryDetails>(await request("PUT", `${entryPath(id)}/content`, { kind: "json", value }));
  },

  /** Weak and reused passwords, computed on the server in memory; no password or hash comes back. */
  passwordHealth: async (breachFile?: string): Promise<PasswordHealth> => {
    if (breachFile === undefined) return json<PasswordHealth>(await request("GET", "/api/health"));
    const report = await json<PasswordHealth>(await request("POST", "/api/health", { kind: "json", value: { breachFile } }));
    breachFileChanged(report.breachFile ?? null); // the next new passphrase is checked against it
    return report;
  },

  /** Forgets the remembered Pwned Passwords file (the file itself stays). */
  forgetBreachFile: async (): Promise<void> => {
    await request("DELETE", "/api/health/breach-file");
    breachFileChanged(null);
  },

  /** Renames a tag, ignoring case, on every entry in one transaction; entries that cannot change are named. */
  renameTag: async (from: string, to: string): Promise<TagRename> =>
    json<TagRename>(await request("POST", "/api/tags/rename", { kind: "json", value: { from, to } })),

  /** Secret frame: the field as JSON, then the hidden or TOTP value ("" for text and date). */
  addField: async (id: string, spec: FieldSpec, secret: string): Promise<EntryDetails> =>
    json<EntryDetails>(await sendSecret("POST", `${entryPath(id)}/fields`, buildSecretFrame([jsonBytes(spec), secret]))),

  /**
   * As addField; an empty secret keeps the current hidden or TOTP value (same kind only). `was`: the field the edit
   * began with, from EntryDetails and not from the list, which has no `secretId` (see isEntryChanged).
   */
  updateField: async (id: string, was: EntryField, spec: FieldSpec, secret: string): Promise<EntryDetails> =>
    json<EntryDetails>(await sendSecret("PUT", fieldPath(id, was.id), buildSecretFrame([jsonBytes({ ...spec, was: fieldState(was) }), secret]))),

  /** `was`: the ids in the order the change began with (see isEntryChanged). */
  reorderFields: async (id: string, order: string[], was: string[]): Promise<EntryDetails> =>
    json<EntryDetails>(await request("PUT", `${entryPath(id)}/fields`, { kind: "json", value: { order, was } })),

  /** `was`: the field the user was asked about, as for updateField. */
  removeField: async (id: string, was: EntryField): Promise<EntryDetails> =>
    json<EntryDetails>(await request("DELETE", fieldPath(id, was.id), { kind: "json", value: { was: fieldState(was) } })),

  /** A hidden value, or the otpauth:// URI of a TOTP field: only on an explicit click; drop it right after use. */
  fieldValue: async (id: string, fieldId: string): Promise<string> =>
    (await request("POST", `${entryPath(id)}/fields/${encodeURIComponent(fieldId)}/value`)).text(),

  /** The current one-time code; does not count as activity (ask at most once per period while it is shown). */
  oneTimeCode: async (id: string, fieldId: string): Promise<OneTimeCode> =>
    json<OneTimeCode>(await request("GET", `${entryPath(id)}/fields/${encodeURIComponent(fieldId)}/code`)),

  /** A re-entry opens the entries with re-prompt for two minutes. */
  openReprompt: async (reEntry: ReEntry): Promise<void> => {
    await sendSecret("POST", "/api/reprompt", buildSecretFrame(reEntryFields(reEntry)));
  },

  attachments: async (id: string): Promise<Attachment[]> => json<Attachment[]>(await request("GET", `${entryPath(id)}/attachments`)),

  /** Secret frame: the file name, the content. `content` is NOT zeroed here; the caller wipes it. */
  uploadAttachment: async (id: string, name: string, content: Uint8Array): Promise<Attachment> =>
    json<Attachment>(await sendSecret("POST", `${entryPath(id)}/attachments`, buildSecretFrame([name, content]))),

  /** The content as bytes; the caller saves it (download.ts) and zeroes it. */
  downloadAttachment: async (id: string, attachmentId: string): Promise<Uint8Array<ArrayBuffer>> =>
    new Uint8Array(await (await request("POST", `${entryPath(id)}/attachments/${encodeURIComponent(attachmentId)}/content`)).arrayBuffer()),

  deleteAttachment: async (id: string, attachmentId: string): Promise<void> => {
    await request("DELETE", `${entryPath(id)}/attachments/${encodeURIComponent(attachmentId)}`);
  },

  /** Moves an entry to the trash (restorable for 30 days). */
  trashEntry: async (id: string): Promise<Entry> => json<Entry>(await request("POST", `${entryPath(id)}/trash`)),

  restoreEntry: async (id: string): Promise<Entry> => json<Entry>(await request("POST", `${entryPath(id)}/restore`)),

  listTrash: async (): Promise<Entry[]> => json<Entry[]>(await request("GET", "/api/trash")),

  // ---- browsers (the browser bridge, docs/API.md "Browsers") ----

  browsers: async (): Promise<BrowsersInfo> => json<BrowsersInfo>(await request("GET", "/api/browsers")),

  /** The vault setting: off answers every request of a browser for this vault with NO_ACCESS. */
  setBrowserAccess: async (enabled: boolean): Promise<boolean> =>
    (await json<{ browserAccess: boolean }>(await request("PUT", "/api/settings/browser-access", { kind: "json", value: { enabled } })))
      .browserAccess,

  /** "May save logins" of one pairing. */
  setPairingWrite: async (id: string, enabled: boolean): Promise<boolean> =>
    (await json<{ write: boolean }>(await request("PUT", `/api/browsers/pairings/${encodeURIComponent(id)}/write`, { kind: "json", value: { enabled } })))
      .write,

  /** "May fill identities" of one pairing. */
  setPairingIdentities: async (id: string, enabled: boolean): Promise<boolean> =>
    (await json<{ identities: boolean }>(await request("PUT", `/api/browsers/pairings/${encodeURIComponent(id)}/identities`, { kind: "json", value: { enabled } })))
      .identities,

  removePairing: async (id: string): Promise<void> => {
    await request("DELETE", `/api/browsers/pairings/${encodeURIComponent(id)}`);
  },

  /** The registration of the browser connection per browser of the user. */
  browserHosts: async (): Promise<BrowserHostsReport> => json<BrowserHostsReport>(await request("GET", "/api/browsers/hosts")),

  setUpBrowserHosts: async (): Promise<BrowserHostsReport> =>
    json<BrowserHostsReport>(await request("POST", "/api/browsers/hosts/setup")),

  removeBrowserHosts: async (): Promise<BrowserHostsReport> =>
    json<BrowserHostsReport>(await request("POST", "/api/browsers/hosts/remove")),

  removeAllPairings: async (): Promise<number> =>
    (await json<{ removed: number }>(await request("POST", "/api/browsers/pairings/remove-all"))).removed,

  cancelPairing: async (): Promise<void> => {
    await request("POST", "/api/browsers/pairing/cancel");
  },

  /** Marks notices as seen: these ids, or every one (null). */
  seenNotices: async (ids: string[] | null): Promise<void> => {
    await request("POST", "/api/browsers/notices/seen", { kind: "json", value: { ids } });
  },

  /** "Allow once"; 409 TOO_EARLY if the request was shown less than a second ago. */
  allowBrowserRequest: async (id: string): Promise<void> => {
    await request("POST", `/api/browsers/confirmations/${encodeURIComponent(id)}/allow`);
  },

  refuseBrowserRequest: async (id: string): Promise<void> => {
    await request("POST", `/api/browsers/confirmations/${encodeURIComponent(id)}/refuse`);
  },

  /** Removes the pairing of the browser that made this request. */
  removePairingOfRequest: async (id: string): Promise<void> => {
    await request("POST", `/api/browsers/confirmations/${encodeURIComponent(id)}/remove-pairing`);
  },

  /**
   * "Search in Hatchlock": the login the user chose for the browser's page, and whether its website is added; 409
   * TOO_EARLY if the picker was shown less than a second ago, 404 if it is gone (cancelled, expired, ended).
   */
  choosePick: async (id: string, entry: string, addWebsite: boolean, otherSite: boolean): Promise<void> => {
    await request("POST", `/api/browsers/picks/${encodeURIComponent(id)}/choose`, { kind: "json", value: { entry, addWebsite, otherSite } });
  },

  /** The sites of a login's saved websites, and whether the picker's page is one of them (400 VALUE_REQUIRED "otherSite" otherwise when adding). */
  pickSites: async (id: string, entry: string): Promise<{ sites: string[]; related: boolean }> =>
    json<{ sites: string[]; related: boolean }>(await request("POST", `/api/browsers/picks/${encodeURIComponent(id)}/sites`, { kind: "json", value: { entry } })),

  /** Closes the picker without a choice: the browser gets nothing. */
  cancelPick: async (id: string): Promise<void> => {
    await request("POST", `/api/browsers/picks/${encodeURIComponent(id)}/cancel`);
  },

  /** The password check a browser asked for is shown: other tabs do not open it again (404 once it is gone). */
  healthFocusShown: async (id: string): Promise<void> => {
    await request("POST", `/api/browsers/health/${encodeURIComponent(id)}/shown`);
  },

  /** A re-entry in the app for an entry with re-prompt: a grant for one fill in that browser on that site. */
  grantBrowserReprompt: async (id: string, reEntry: ReEntry): Promise<void> => {
    await sendSecret("POST", `/api/browsers/confirmations/${encodeURIComponent(id)}/reprompt`, buildSecretFrame(reEntryFields(reEntry)));
  },
};

/** 400 RE_ENTRY_REQUIRED: the entry asks for the master passphrase first (POST /api/reprompt, then repeat). */
export function needsReprompt(err: unknown): err is ApiError {
  return err instanceof ApiError && err.reason === "RE_ENTRY_REQUIRED";
}
