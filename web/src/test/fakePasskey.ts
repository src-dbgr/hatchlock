import { createHash, createHmac, randomBytes } from "node:crypto";
import { vi } from "vitest";

/**
 * A browser with one passkey authenticator, for component tests: `navigator.credentials` answers create() and get()
 * as a browser with the PRF extension does (PRF output = HMAC-SHA-256 of the hashed salt under a secret per
 * credential and, as CTAP2 `hmac-secret` does, per user verification). Behaviours can be switched per test.
 */
export function installPasskeys() {
  const credentials = new Map<string, { withUv: Buffer; withoutUv: Buffer }>();
  const fake = {
    /** create() returns the PRF output already, as newer authenticators do. */
    prfAtCreate: false,
    /** create() returns another output than get(). */
    inconsistent: false,
    /** The provider ignores the PRF extension. */
    prf: true,
    /** The user is verified (fingerprint, face, PIN). */
    userVerified: true,
    /** The next ceremonies fail with these DOMException names. */
    failures: [] as string[],
    credentials,
    /** Every PRF output handed to the page: the page must overwrite them. */
    outputs: [] as ArrayBuffer[],
    create: vi.fn((options: CredentialCreationOptions) => ceremony(() => create(options.publicKey!))),
    get: vi.fn((options: CredentialRequestOptions) => ceremony(() => get(options.publicKey!))),
  };
  const ceremony = async (run: () => unknown): Promise<unknown> => {
    const failure = fake.failures.shift();
    if (failure !== undefined) throw new DOMException("fake", failure);
    return run();
  };
  const bytes = (source: BufferSource): Buffer =>
    ArrayBuffer.isView(source) ? Buffer.from(source.buffer, source.byteOffset, source.byteLength) : Buffer.from(source);
  const buffer = (b: Buffer): ArrayBuffer => Uint8Array.from(b).buffer;
  const prf = (id: string, salt: BufferSource): Buffer => {
    const secret = credentials.get(id)!;
    const hashed = createHash("sha256").update("WebAuthn PRF\0").update(bytes(salt)).digest();
    return createHmac("sha256", fake.userVerified ? secret.withUv : secret.withoutUv).update(hashed).digest();
  };
  const results = (output: Buffer | null) => () => {
    if (output === null || !fake.prf) return {};
    const first = buffer(output);
    fake.outputs.push(first);
    return { prf: { enabled: true, results: { first } } };
  };

  function create(options: PublicKeyCredentialCreationOptions) {
    if ((options.excludeCredentials ?? []).some((c) => credentials.has(bytes(c.id).toString("base64url")))) {
      throw new DOMException("fake", "InvalidStateError");
    }
    const rawId = randomBytes(16);
    const id = rawId.toString("base64url");
    credentials.set(id, { withUv: randomBytes(32), withoutUv: randomBytes(32) });
    const output = fake.prfAtCreate ? prf(id, options.extensions!.prf!.eval!.first) : null;
    if (fake.inconsistent && output !== null) output[0]! ^= 1;
    return { id, rawId: buffer(rawId), type: "public-key", response: { getTransports: () => ["internal"] }, getClientExtensionResults: results(output) };
  }

  function get(options: PublicKeyCredentialRequestOptions) {
    const id = options.allowCredentials!.map((c) => bytes(c.id).toString("base64url")).find((known) => credentials.has(known));
    if (id === undefined) throw new DOMException("fake", "NotAllowedError");
    const authenticatorData = Buffer.concat([
      createHash("sha256").update(options.rpId!).digest(),
      Buffer.from([fake.userVerified ? 5 : 1, 0, 0, 0, 1]),
    ]);
    const client = {
      type: "webauthn.get",
      challenge: bytes(options.challenge).toString("base64url"),
      origin: window.location.origin,
      crossOrigin: false,
    };
    return {
      id,
      rawId: buffer(Buffer.from(id, "base64url")),
      type: "public-key",
      response: { authenticatorData: buffer(authenticatorData), clientDataJSON: buffer(Buffer.from(JSON.stringify(client))) },
      getClientExtensionResults: results(prf(id, options.extensions!.prf!.evalByCredential![id]!.first)),
    };
  }

  vi.stubGlobal("PublicKeyCredential", class PublicKeyCredential {});
  vi.stubGlobal("isSecureContext", true);
  Object.defineProperty(navigator, "credentials", { configurable: true, value: { create: fake.create, get: fake.get } });
  return fake;
}

/** Undoes installPasskeys (the globals are undone by setup.ts). */
export function removePasskeys(): void {
  Reflect.deleteProperty(navigator, "credentials");
}
