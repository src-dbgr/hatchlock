import type { IncomingMessage, ServerResponse } from "node:http";
import type { Plugin } from "vite";
import { HttpError, type ReadOnlyReason } from "./vault.ts";

const READ_ONLY_REASONS: readonly ReadOnlyReason[] = ["BACKUP_COPY", "NOT_WRITABLE", "NEWER_SLOT"];
import { error, isApiPath, MockServer, type MockResponse } from "./server.ts";

/**
 * In-memory mock of docs/API.md as a Vite dev-server middleware (the logic lives in
 * server.ts, which the component tests use too). `apply: "serve"` keeps it out of
 * `vite build` entirely.
 *
 * Environment variables:
 *   MOCK_TOKEN  session token to accept (default "dev")
 *   MOCK_STATE  state of the vault "vault": unlocked (default) | locked | uninitialized
 *   MOCK_IDLE   idleLockSeconds (default 300)
 *   MOCK_KEYFILE  required | preloaded – "vault" is protected with DEV_KEY_FILE
 *               (preloaded = as if started with --keyfile); implies MOCK_STATE=locked if unset
 *   MOCK_READONLY  BACKUP_COPY | NOT_WRITABLE | NEWER_SLOT – "vault" is open read-only for this reason
 *   MOCK_BRIDGE  demo – paired browsers, a notice and a request of the browser bridge; off – the bridge is not running
 *   MOCK_SYNC    demo – the vault syncs, another computer is new, and two unlock methods were changed on one;
 *               rekeyed – another computer re-keyed the vault, and so did this one (its passphrase: "a new master passphrase")
 * Further vaults: "work" (locked, key file DEV_KEY_FILE), "busy" (always VAULT_IN_USE),
 *   "unfinished" (rename/delete answer 409 UNFINISHED_TRANSACTION).
 * Token import: tokens this vault never made answer 400 MASTER_REQUIRED ("other salt").
 * Sample master passphrase: "correct horse battery staple"
 */
export function mockApi(): Plugin {
  return {
    name: "hatch-mock-api",
    apply: "serve",
    configureServer(server) {
      const keyFileMode = (process.env.MOCK_KEYFILE ?? "").toLowerCase();
      const state = (process.env.MOCK_STATE ?? "").toLowerCase();
      const readOnly = (process.env.MOCK_READONLY ?? "").toUpperCase();
      const mock = new MockServer({
        token: process.env.MOCK_TOKEN ?? "dev",
        idleLockSeconds: Number(process.env.MOCK_IDLE ?? 300),
        keyFile: keyFileMode === "required" || keyFileMode === "preloaded" ? keyFileMode : "",
        ...(state === "locked" || state === "unlocked" || state === "uninitialized" ? { initial: state } : {}),
        ...(READ_ONLY_REASONS.includes(readOnly as ReadOnlyReason) ? { readOnly: readOnly as ReadOnlyReason } : {}),
        ...(process.env.MOCK_BRIDGE === "demo" || process.env.MOCK_BRIDGE === "off" ? { bridge: process.env.MOCK_BRIDGE } : {}),
        ...(process.env.MOCK_SYNC === "demo" || process.env.MOCK_SYNC === "rekeyed" ? { sync: process.env.MOCK_SYNC } : {}),
      });

      const printUrls = server.printUrls.bind(server);
      server.printUrls = () => {
        printUrls();
        const address = server.httpServer?.address();
        const port = typeof address === "object" && address ? address.port : 5173;
        server.config.logger.info(
          `\n  Mock API active (vault "${mock.dir.currentName}": ${mock.dir.current.state}${keyFileMode ? `, key file ${keyFileMode}` : ""}). Open http://127.0.0.1:${port}/#token=${mock.token}\n`,
        );
      };

      server.middlewares.use((req, res, next) => {
        const url = new URL(req.url ?? "/", "http://mock.invalid");
        if (!isApiPath(url.pathname)) return next();
        if (mock.quit) {
          // The real server is gone after /api/quit; simulate a refused connection.
          req.socket.destroy();
          return;
        }
        const method = req.method ?? "GET";
        void readBody(req, mock.bodyLimit(method, url.pathname))
          .then((body) =>
            mock.handle({
              method,
              url: req.url ?? "/",
              headers: {
                authorization: req.headers.authorization,
                "content-type": req.headers["content-type"],
                host: req.headers.host,
                "x-hatchlock-proof-nonce": headerValue(req.headers["x-hatchlock-proof-nonce"]),
              },
              body,
            }),
          )
          .then(
            (response) => send(res, response),
            (err: unknown) => {
              if (err instanceof HttpError) return send(res, error(err.status, err.message, err.reason));
              server.config.logger.error(`mock api: ${String(err)}`);
              send(res, error(500, "internal error"));
            },
          );
      });
    },
  };
}

function headerValue(value: string | string[] | undefined): string | undefined {
  return Array.isArray(value) ? undefined : value;
}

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

function send(res: ServerResponse, response: MockResponse): void {
  res.statusCode = response.status;
  for (const [name, value] of Object.entries(response.headers)) res.setHeader(name, value);
  res.end(response.status === 204 ? undefined : response.body);
}
