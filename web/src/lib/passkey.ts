import { api, ApiError } from "../api/client";
import type { PasskeyAssertion, PasskeyOffer, PasskeyOptions } from "../api/types";
import { t } from "../i18n";

/**
 * The WebAuthn ceremonies with the PRF extension (docs/API.md "Passkeys"; docs/concepts/unlock-and-recovery.md 7.2).
 * Hatchlock always names the credentials it asks for, always requires user verification, and starts a ceremony only
 * after a click of the user.
 */

export type PasskeyProblem = "cancelled" | "exists" | "failed" | "inconsistent" | "noPrf" | "unsupported";

/** A ceremony that gave no answer to send: shown inline like a refusal of the server. */
export class PasskeyError extends ApiError {
  constructor(readonly problem: PasskeyProblem) {
    super(400, t(`passkey.error.${problem}`));
    this.name = "PasskeyError";
  }
}

const TIMEOUT_MS = 120_000;
/** ES256, EdDSA, RS256: whatever the authenticator offers; the key is not used. */
const ALGORITHMS = [-7, -8, -257];

/** Whether this browser can ask for passkeys on this page. Says nothing about the PRF extension, which no flag tells reliably. */
export function passkeysSupported(): boolean {
  return window.isSecureContext && typeof window.PublicKeyCredential === "function" && navigator.credentials !== undefined;
}

export function fromBase64Url(text: string): Uint8Array<ArrayBuffer> {
  const binary = atob(text.replaceAll("-", "+").replaceAll("_", "/"));
  return Uint8Array.from(binary, (c) => c.charCodeAt(0));
}

export function toBase64Url(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes)).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
}

/** Asks for one of the vault's passkeys, or only for the one of `slot`. */
export async function askPasskey(slot?: string): Promise<PasskeyAssertion> {
  if (!passkeysSupported()) throw new PasskeyError("unsupported");
  const options = await api.passkeyOptions();
  return assertion(slot === undefined ? options : { ...options, credentials: options.credentials.filter((c) => c.slot === slot) });
}

/**
 * What create() gave: the new credential and, if the authenticator computed a PRF output already, the SHA-256 of it. The
 * output itself is overwritten at once: it is only compared, and the user may leave before the second step.
 */
export interface CreatedPasskey {
  credentialId: string;
  transports: string[];
  prfDigest: Uint8Array | null;
}

/** Creates the offered passkey. It opens nothing yet: confirmPasskey asks for it once. */
export async function createPasskey(offer: PasskeyOffer, vaultName: string): Promise<CreatedPasskey> {
  if (!passkeysSupported()) throw new PasskeyError("unsupported");
  const name = `Hatchlock · ${vaultName}`;
  const credential = await ceremony(() =>
    navigator.credentials.create({
      publicKey: {
        rp: { id: offer.rpId, name: "Hatchlock" },
        user: { id: fromBase64Url(offer.userId), name, displayName: name },
        challenge: fromBase64Url(offer.challenge),
        pubKeyCredParams: ALGORITHMS.map((alg) => ({ type: "public-key", alg })),
        authenticatorSelection: { userVerification: "required", residentKey: "discouraged", requireResidentKey: false },
        excludeCredentials: offer.existing.map((id) => ({ type: "public-key", id: fromBase64Url(id) })),
        attestation: "none",
        timeout: TIMEOUT_MS,
        extensions: { prf: { eval: { first: fromBase64Url(offer.prfSalt) } } },
      },
    }),
  );
  const response = credential.response as AuthenticatorAttestationResponse;
  return {
    credentialId: toBase64Url(new Uint8Array(credential.rawId)),
    transports: typeof response.getTransports === "function" ? response.getTransports() : [],
    prfDigest: await digestOf(prfOutput(credential)),
  };
}

async function digestOf(prf: Uint8Array | null): Promise<Uint8Array | null> {
  if (prf === null) return null;
  try {
    return new Uint8Array(await crypto.subtle.digest("SHA-256", prf as Uint8Array<ArrayBuffer>));
  } finally {
    prf.fill(0);
  }
}

/**
 * Asks for the new passkey as an unlock will: only this answer makes the slot. If create() gave an output too, both
 * must be equal, else the passkey would not open the vault reliably. May be repeated after "cancelled".
 */
export async function confirmPasskey(offer: PasskeyOffer, created: CreatedPasskey): Promise<PasskeyAssertion> {
  const answer = await assertion({
    challenge: offer.challenge,
    rpId: offer.rpId,
    credentials: [{ slot: "", id: created.credentialId, prfSalt: offer.prfSalt, transports: created.transports }],
  });
  if (created.prfDigest !== null) {
    const answered = await crypto.subtle.digest("SHA-256", answer.prf as Uint8Array<ArrayBuffer>).catch((err: unknown) => {
      answer.prf.fill(0);
      throw err;
    });
    if (toBase64Url(new Uint8Array(answered)) !== toBase64Url(created.prfDigest)) {
      answer.prf.fill(0);
      throw new PasskeyError("inconsistent");
    }
  }
  return answer;
}

async function assertion(options: PasskeyOptions): Promise<PasskeyAssertion> {
  // never an open question: an empty list would let the user pick a passkey of another app on localhost
  if (options.credentials.length === 0) throw new PasskeyError("failed");
  const credential = await ceremony(() =>
    navigator.credentials.get({
      publicKey: {
        challenge: fromBase64Url(options.challenge),
        rpId: options.rpId,
        allowCredentials: options.credentials.map((c) => ({
          type: "public-key",
          id: fromBase64Url(c.id),
          ...(c.transports.length > 0 ? { transports: c.transports as AuthenticatorTransport[] } : {}),
        })),
        userVerification: "required",
        timeout: TIMEOUT_MS,
        extensions: {
          prf: { evalByCredential: Object.fromEntries(options.credentials.map((c) => [c.id, { first: fromBase64Url(c.prfSalt) }])) },
        },
      },
    }),
  );
  const response = credential.response as AuthenticatorAssertionResponse;
  const prf = prfOutput(credential);
  if (prf === null) throw new PasskeyError("noPrf");
  return {
    credentialId: new Uint8Array(credential.rawId),
    authenticatorData: new Uint8Array(response.authenticatorData),
    clientDataJSON: new Uint8Array(response.clientDataJSON),
    prf,
  };
}

/** The PRF output as a view of the browser's own buffer, so that zeroing it leaves no copy here. */
function prfOutput(credential: PublicKeyCredential): Uint8Array | null {
  const first = credential.getClientExtensionResults().prf?.results?.first;
  if (first === undefined) return null;
  return ArrayBuffer.isView(first) ? new Uint8Array(first.buffer, first.byteOffset, first.byteLength) : new Uint8Array(first);
}

async function ceremony(run: () => Promise<Credential | null>): Promise<PublicKeyCredential> {
  let credential: Credential | null;
  try {
    credential = await run();
  } catch (err) {
    throw new PasskeyError(problemOf(err));
  }
  if (credential === null) throw new PasskeyError("failed");
  return credential as PublicKeyCredential;
}

function problemOf(err: unknown): PasskeyProblem {
  switch ((err as { name?: unknown } | null)?.name) {
    // the user closed the prompt, let it time out, or has none of the passkeys here: browsers do not say which
    case "NotAllowedError":
    case "AbortError":
      return "cancelled";
    case "InvalidStateError":
      return "exists";
    case "NotSupportedError":
    case "ConstraintError":
    case "SecurityError":
      return "unsupported";
    default:
      return "failed";
  }
}
