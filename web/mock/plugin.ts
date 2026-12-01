import type { IncomingMessage, ServerResponse } from "node:http";
import type { Plugin } from "vite";
import { entropyBits } from "./entropy.ts";
import { parseSecretFrame } from "../src/lib/secretFrame.ts";
import { parseUnlockFrame } from "../src/lib/unlockFrame.ts";
import { DEV_KEY_FILE, HttpError, newKeyFileText, validatePolicy } from "./vault.ts";
import { VaultDirectory } from "./vaults.ts";

/**
 * In-memory mock of docs/API.md as a Vite dev-server middleware.
 * `apply: "serve"` keeps it out of `vite build` entirely.
 *
 * Environment variables:
 *   MOCK_TOKEN  session token to accept (default "dev")
 *   MOCK_STATE  state of the vault "vault": unlocked (default) | locked | uninitialized
 *   MOCK_IDLE   idleLockSeconds (default 600)
 *   MOCK_KEYFILE  required | preloaded – "vault" is protected with DEV_KEY_FILE
 *               (preloaded = as if started with --keyfile); implies MOCK_STATE=locked if unset
 * Further vaults: "work" (locked, key file DEV_KEY_FILE), "busy" (always VAULT_IN_USE).
 * Token import: tokens this vault never made answer 400 MASTER_REQUIRED ("other salt").
 * Sample master passphrase: "correct horse battery staple"
 */
export function mockApi(): Plugin {
  return {
    name: "spm-mock-api",
    apply: "serve",
    configureServer(server) {
      const token = process.env.MOCK_TOKEN ?? "dev";
      const idle = Number(process.env.MOCK_IDLE ?? 600);
      const dir = new VaultDirectory(Number.isFinite(idle) && idle > 0 ? idle : 600, 12);
      const keyFileMode = (process.env.MOCK_KEYFILE ?? "").toLowerCase();
      const withKeyFile = keyFileMode === "required" || keyFileMode === "preloaded";
      const initial = (process.env.MOCK_STATE ?? (withKeyFile ? "locked" : "unlocked")).toLowerCase();
      if (initial === "locked" || initial === "unlocked") {
        dir.current.seed("correct horse battery staple", initial === "unlocked");
        if (withKeyFile) dir.current.setSeedKeyFile(DEV_KEY_FILE, keyFileMode === "preloaded");
      }
      const work = dir.make();
      work.seed("correct horse battery staple", false);
      work.setSeedKeyFile(DEV_KEY_FILE, false);
      dir.add("work", work);
      const busy = dir.make();
      busy.seed("correct horse battery staple", false);
      dir.add("busy", busy);
      let lastRequest = Date.now();
      let quit = false;

      const printUrls = server.printUrls.bind(server);
      server.printUrls = () => {
        printUrls();
        const address = server.httpServer?.address();
        const port = typeof address === "object" && address ? address.port : 5173;
        server.config.logger.info(
          `\n  Mock API active (vault "${dir.currentName}": ${dir.current.state}${withKeyFile ? `, key file ${keyFileMode}` : ""}). Open http://127.0.0.1:${port}/#token=${token}\n`,
        );
      };

      server.middlewares.use((req, res, next) => {
        const url = new URL(req.url ?? "/", "http://mock.invalid");
        if (!url.pathname.startsWith("/api/") && url.pathname !== "/api") return next();
        if (quit) {
          // The real server is gone after /api/quit; simulate a refused connection.
          req.socket.destroy();
          return;
        }
        void handle(req, res, url).catch((err: unknown) => {
          if (err instanceof HttpError) return sendError(res, err.status, err.message, err.reason);
          server.config.logger.error(`mock api: ${String(err)}`);
          sendError(res, 500, "internal error");
        });
      });

      async function handle(req: IncomingMessage, res: ServerResponse, url: URL): Promise<void> {
        const method = req.method ?? "GET";
        if (method === "OPTIONS") return sendError(res, 403, "forbidden");
        if (req.headers.authorization !== `Bearer ${token}`) return sendError(res, 403, "missing or invalid token");

        const vault = dir.current;
        // Auto-lock after idleLockSeconds without API requests.
        const now = Date.now();
        if (now - lastRequest > vault.idleLockSeconds * 1000) vault.lock();
        lastRequest = now;

        const path = url.pathname;
        const route = `${method} ${path}`;
        const body = await readBody(req, route === "POST /api/import/csv" ? CSV_LIMIT : BODY_LIMIT);
        checkContentType(route, req.headers["content-type"], body.length);

        if (route === "GET /api/state") return sendJson(res, 200, dir.info());
        if (route === "GET /api/vaults") return sendJson(res, 200, dir.list());
        if (route === "POST /api/vaults/open") {
          dir.open(parseJson(body));
          return sendEmpty(res);
        }
        if (route === "POST /api/vaults") {
          dir.create(parseJson(body));
          return sendEmpty(res);
        }
        if (route === "POST /api/vaults/rename") {
          dir.rename(parseJson(body));
          return sendEmpty(res);
        }
        if (route === "POST /api/vaults/delete") return sendJson(res, 200, { trashedTo: dir.delete(parseJson(body)) });
        if (route === "POST /api/vaults/backup") {
          await delay(400);
          return sendJson(res, 200, { file: dir.backup(parseJson(body)) });
        }
        if (route === "POST /api/vault/master") {
          if (vault.state === "UNINITIALIZED") throw new HttpError(409, "vault does not exist yet");
          vault.requireUnlocked();
          const [keyFile, current, next] = frameFields(body, 3);
          const strings = [ascii(keyFile!), utf8(current!), utf8(next!)] as const;
          body.fill(0);
          await delay(3000); // two Argon2id runs
          vault.changeMaster(...strings);
          return sendEmpty(res);
        }
        if (route === "POST /api/vault" || route === "POST /api/unlock") {
          let frame;
          try {
            frame = parseUnlockFrame(body);
          } catch {
            throw new HttpError(400, "invalid unlock body");
          }
          const keyFile = Buffer.from(frame.keyFile).toString("ascii");
          const master = Buffer.from(frame.passphrase).toString("utf8");
          body.fill(0);
          await delay(route === "POST /api/vault" ? 1500 : 1000);
          if (route === "POST /api/vault") vault.createVault(master, keyFile);
          else vault.unlock(master, keyFile);
          return sendEmpty(res);
        }
        if (route === "POST /api/keyfile/new") {
          securityHeaders(res);
          res.statusCode = 200;
          res.setHeader("Content-Type", "text/plain; charset=utf-8");
          res.end(newKeyFileText());
          return;
        }
        if (route === "PUT /api/vault/keyfile") {
          if (vault.state === "UNINITIALIZED") throw new HttpError(409, "vault does not exist yet");
          vault.requireUnlocked();
          const text = body.toString("ascii").trim();
          body.fill(0);
          await delay(1500); // re-encryption needs the master key derivation
          vault.protectWithKeyFile(text);
          return sendEmpty(res);
        }
        if (route === "DELETE /api/vault/keyfile") {
          if (vault.state === "UNINITIALIZED") throw new HttpError(409, "vault does not exist yet");
          await delay(1500);
          vault.removeKeyFile();
          return sendEmpty(res);
        }
        if (route === "POST /api/lock") {
          vault.lock();
          return sendEmpty(res);
        }
        if (route === "POST /api/quit") {
          quit = true;
          return sendEmpty(res);
        }
        if (route === "POST /api/policy") {
          const policy = validatePolicy(parseJson(body));
          const bits = entropyBits(policy.length, policy.classes);
          return sendJson(res, 200, { entropyBits: round1(bits), groverBits: round1(bits / 2), recommended: bits >= 128 });
        }
        if (route === "GET /api/entries") return sendJson(res, 200, vault.list().map(roundEntry));
        if (route === "POST /api/entries") return sendJson(res, 201, roundEntry(vault.create(parseJson(body))));
        if (route === "POST /api/entries/import") {
          return sendJson(res, 201, roundEntry(vault.importToken(parseJson(body))));
        }
        if (route === "POST /api/entries/import-with-master") {
          const [json, master] = frameFields(body, 2);
          const parsed = parseJson(Buffer.from(json!));
          const pass = utf8(master!);
          body.fill(0);
          await delay(1000); // derives the key of the foreign token
          return sendJson(res, 201, roundEntry(vault.importTokenWithMaster(parsed, pass)));
        }
        if (route === "POST /api/entries/stored") {
          const [json, password] = frameFields(body, 2);
          const parsed = parseJson(Buffer.from(json!));
          const pass = utf8(password!);
          body.fill(0);
          return sendJson(res, 201, roundEntry(vault.createStored(parsed, pass)));
        }
        if (route === "POST /api/import/csv") {
          const mode = url.searchParams.get("mode");
          const duplicates = url.searchParams.get("duplicates") ?? "skip";
          if (mode !== "preview" && mode !== "import") throw new HttpError(400, "mode must be preview or import");
          if (duplicates !== "skip" && duplicates !== "add") throw new HttpError(400, "duplicates must be skip or add");
          try {
            await delay(mode === "import" ? 800 : 300);
            return sendJson(res, 200, vault.csv(body, mode, duplicates));
          } finally {
            body.fill(0);
          }
        }

        const m = /^\/api\/entries\/([^/]+)(\/rotate|\/password)?$/.exec(path);
        if (m) {
          const id = decodeURIComponent(m[1]!);
          const sub = m[2] ?? "";
          if (method === "PUT" && sub === "") return sendJson(res, 200, roundEntry(vault.update(id, parseJson(body))));
          if (method === "DELETE" && sub === "") {
            vault.remove(id);
            return sendEmpty(res);
          }
          if (method === "POST" && sub === "/rotate") return sendJson(res, 200, roundEntry(vault.rotate(id, parseJson(body))));
          if (method === "PUT" && sub === "/password") {
            const pass = utf8(body);
            body.fill(0);
            return sendJson(res, 200, roundEntry(vault.changePassword(id, pass)));
          }
          if (method === "POST" && sub === "/password") {
            const password = vault.password(id, url.searchParams.get("history"));
            securityHeaders(res);
            res.statusCode = 200;
            res.setHeader("Content-Type", "text/plain; charset=utf-8");
            res.end(password);
            return;
          }
        }
        sendError(res, 404, "not found");
      }
    },
  };
}

const BODY_LIMIT = 64 * 1024;
const CSV_LIMIT = 5 * 1024 * 1024;

function readBody(req: IncomingMessage, limit: number): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    req.on("data", (chunk: Buffer) => {
      size += chunk.length;
      if (size > limit) {
        reject(new HttpError(413, "request body too large"));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
  });
}

function parseJson(body: Buffer): unknown {
  try {
    return JSON.parse(body.toString("utf8"));
  } catch {
    throw new HttpError(400, "invalid JSON");
  }
}

function frameFields(body: Buffer, n: number): Uint8Array[] {
  try {
    return parseSecretFrame(body, n);
  } catch {
    throw new HttpError(400, "invalid secret frame");
  }
}

const utf8 = (b: Uint8Array): string => Buffer.from(b).toString("utf8");
const ascii = (b: Uint8Array): string => Buffer.from(b).toString("ascii");

function delay(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

const round1 = (v: number): number => Math.round(v * 10) / 10;

function roundEntry<T extends { entropyBits: number | null }>(e: T): T {
  return { ...e, entropyBits: e.entropyBits === null ? null : round1(e.entropyBits) };
}

function securityHeaders(res: ServerResponse): void {
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Cross-Origin-Opener-Policy", "same-origin");
  res.setHeader("Cross-Origin-Resource-Policy", "same-origin");
}

function sendJson(res: ServerResponse, status: number, value: unknown): void {
  securityHeaders(res);
  res.statusCode = status;
  res.setHeader("Content-Type", "application/json");
  res.end(JSON.stringify(value));
}

function sendEmpty(res: ServerResponse): void {
  securityHeaders(res);
  res.statusCode = 204;
  res.end();
}

function sendError(res: ServerResponse, status: number, message: string, reason: string | null = null): void {
  sendJson(res, status, reason === null ? { error: message } : { error: message, reason });
}

const OCTET_ROUTES = new Set([
  "POST /api/vault",
  "POST /api/unlock",
  "PUT /api/vault/keyfile",
  "POST /api/vault/master",
  "POST /api/entries/stored",
  "POST /api/entries/import-with-master",
  "POST /api/import/csv",
]);

const isOctetRoute = (route: string): boolean => OCTET_ROUTES.has(route) || /^PUT \/api\/entries\/[^/]+\/password$/.test(route);

/** 415 like the real server: octet-stream for secrets, JSON for JSON endpoints with a body. */
function checkContentType(route: string, header: string | undefined, bodyLength: number): void {
  const type = (header ?? "").split(";")[0]!.trim().toLowerCase();
  if (isOctetRoute(route)) {
    if (type !== "application/octet-stream") throw new HttpError(415, "expected application/octet-stream");
  } else if (bodyLength > 0 && type !== "application/json") {
    throw new HttpError(415, "expected application/json");
  }
}
