import type {
  Entry,
  EntryFields,
  ImportEntry,
  NewEntry,
  Policy,
  PolicyStrength,
  StateInfo,
} from "./types";

/** How the UI should react to a failed request. */
export type ErrorKind =
  | "invalid" // 400, 404, 409, 413: show the message
  | "wrongPassphrase" // 401
  | "session" // 403: token/Host/Origin invalid
  | "locked" // 423
  | "shutdown" // 503
  | "network" // server not reachable
  | "other";

export class ApiError extends Error {
  readonly status: number;
  readonly kind: ErrorKind;

  constructor(status: number, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.kind = kindForStatus(status);
  }
}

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
    case 400:
    case 404:
    case 409:
    case 413:
      return "invalid";
    default:
      return "other";
  }
}

const FALLBACK_MESSAGES: Record<number, string> = {
  0: "The app is not reachable. Restart the app.",
  400: "Invalid input.",
  401: "Wrong master passphrase.",
  403: "Session invalid – restart the app.",
  404: "Entry not found.",
  409: "Conflict with the current vault state.",
  413: "The request is too large.",
  423: "The vault is locked.",
  503: "Restart the app.",
};

function fallbackMessage(status: number): string {
  return FALLBACK_MESSAGES[status] ?? `Unexpected error (HTTP ${status}).`;
}

/** Reads `{"error": "..."}` from an error response; never throws. */
async function errorFromResponse(res: Response): Promise<ApiError> {
  let message = "";
  try {
    const body: unknown = await res.json();
    if (body !== null && typeof body === "object" && "error" in body) {
      const value = (body as { error: unknown }).error;
      if (typeof value === "string") message = value;
    }
  } catch {
    // not JSON: use the fallback below
  }
  return new ApiError(res.status, message.trim() || fallbackMessage(res.status));
}

let sessionToken: string | null = null;

export function setSessionToken(token: string | null): void {
  sessionToken = token;
}

type Body =
  | { kind: "none" }
  | { kind: "json"; value: unknown }
  | { kind: "bytes"; value: Uint8Array<ArrayBuffer> };

/** The single place that talks to the server. */
async function request(method: string, path: string, body: Body = { kind: "none" }): Promise<Response> {
  const headers = new Headers();
  if (sessionToken !== null) headers.set("Authorization", `Bearer ${sessionToken}`);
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
    });
  } catch {
    throw new ApiError(0, fallbackMessage(0));
  }
  if (!res.ok) throw await errorFromResponse(res);
  return res;
}

async function json<T>(res: Response): Promise<T> {
  return (await res.json()) as T;
}

/** Sends a passphrase as raw UTF-8 bytes and wipes the byte copy afterwards. */
async function postSecret(path: string, passphrase: string): Promise<void> {
  const bytes = new TextEncoder().encode(passphrase);
  try {
    await request("POST", path, { kind: "bytes", value: bytes });
  } finally {
    bytes.fill(0);
  }
}

const entryPath = (id: string): string => `/api/entries/${encodeURIComponent(id)}`;

export const api = {
  state: async (): Promise<StateInfo> => json<StateInfo>(await request("GET", "/api/state")),

  createVault: (passphrase: string): Promise<void> => postSecret("/api/vault", passphrase),

  unlock: (passphrase: string): Promise<void> => postSecret("/api/unlock", passphrase),

  lock: async (): Promise<void> => {
    await request("POST", "/api/lock");
  },

  quit: async (): Promise<void> => {
    await request("POST", "/api/quit");
  },

  listEntries: async (): Promise<Entry[]> => json<Entry[]>(await request("GET", "/api/entries")),

  createEntry: async (entry: NewEntry): Promise<Entry> =>
    json<Entry>(await request("POST", "/api/entries", { kind: "json", value: entry })),

  importEntry: async (entry: ImportEntry): Promise<Entry> =>
    json<Entry>(await request("POST", "/api/entries/import", { kind: "json", value: entry })),

  updateEntry: async (id: string, fields: EntryFields): Promise<Entry> =>
    json<Entry>(await request("PUT", entryPath(id), { kind: "json", value: fields })),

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

  policyStrength: async (policy: Policy): Promise<PolicyStrength> =>
    json<PolicyStrength>(await request("POST", "/api/policy", { kind: "json", value: policy })),
};
