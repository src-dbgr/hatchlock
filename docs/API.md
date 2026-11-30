# Local HTTP API (v1)

The backend listens on `127.0.0.1` only, on a random port. It serves the
frontend (static files) and this JSON API under `/api`.

## Security rules (enforced by the server)

- **Session token.** On start the server opens
  `http://127.0.0.1:<port>/#token=<token>`, where `<token>` is 43 base64url
  characters (256 random bits). The frontend:
  - reads the token from `location.hash`,
  - keeps it in `sessionStorage` under `spm-token`,
  - removes it from the address bar with
    `history.replaceState(null, "", location.pathname)`,
  - sends `Authorization: Bearer <token>` with **every** `/api` request.

  Requests without a valid token get `403`.
- **Host and Origin.** `Host` must be `127.0.0.1:<port>`; this blocks DNS
  rebinding. If `Origin` is present it must be `http://127.0.0.1:<port>`.
  Other requests get `403`.
- **No CORS.** The server never sends CORS headers. `OPTIONS` returns `403`.
- **Body limit.** Request bodies are limited to 64 KiB; larger bodies get
  `413`.
- **Content types.** JSON endpoints require `Content-Type: application/json`.
  The passphrase endpoints require `application/octet-stream`. Anything else
  gets `415`.
- **Slow clients.** A request whose line and headers are not complete within
  10 s is disconnected. At most 32 connections and 50 headers per request are
  allowed.
- **Headers on every response:**
  - `Cache-Control: no-store`
  - `X-Content-Type-Options: nosniff`
  - `Referrer-Policy: no-referrer`
  - `Cross-Origin-Opener-Policy: same-origin`
  - `Cross-Origin-Resource-Policy: same-origin`
  - `X-Frame-Options: DENY`
  - for HTML, additionally:
    `Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`

  The frontend must therefore work without inline scripts, inline styles in
  HTML, `eval` or external resources (no CDN, no web fonts from elsewhere).
- **Auto-lock.** After `idleLockSeconds` without API requests the vault locks
  itself. Entry endpoints then answer `423`.

## Errors

Error responses have the body `{"error": "<human readable message>"}`.

| Status | Meaning |
|---|---|
| 400 | invalid input (message says what) |
| 401 | wrong master passphrase |
| 403 | missing/invalid token, Host or Origin |
| 404 | entry or previous password not found, unknown path |
| 405 | method not allowed for this path |
| 409 | vault already exists / does not exist yet (also for entry endpoints before the vault is created) |
| 413 | body too large |
| 415 | wrong `Content-Type` |
| 423 | vault is locked |
| 500 | vault data failed its integrity check, the database cannot be accessed, or an internal error (no details are returned) |
| 503 | server is shutting down (memory budget exhausted); the user must restart the app |

Responses that the JDK HTTP server generates by itself, before our code runs
(e.g. for a malformed request line), carry none of the headers above.

## Types

```jsonc
// Policy: password length and character classes
{ "length": 32, "classes": "luds" }   // l=lower, u=upper, d=digits, s=symbols, any non-empty subset

// Entry (never contains a password)
{
  "id": "0b6f…-uuid",
  "site": "github.com",
  "url": "https://github.com/login",   // "" if absent
  "username": "samuel",                 // "" if absent
  "notes": "",                           // "" if absent
  "token": "spm1:AQAQ…",
  "policy": { "length": 32, "classes": "luds" },
  "entropyBits": 207.7,
  "historyCount": 1,                     // number of previous tokens (0..5)
  "created": "2026-11-30T21:00:00Z",
  "updated": "2026-11-30T21:00:00Z"
}
```

Field limits: `site` 1–200 characters (required); `url` ≤ 2000; `username` ≤ 200;
`notes` ≤ 4000. `length` 8–128.

## Endpoints

### `GET /api/state`
```json
{ "state": "UNINITIALIZED" | "LOCKED" | "UNLOCKED",
  "kdf": { "memoryMiB": 1024, "iterations": 2, "parallelism": 4 },
  "idleLockSeconds": 600,
  "minMasterLength": 12,
  "keyFile": { "required": false, "preloaded": false },
  "vault": { "name": "vault" } }
```
- `vault.name`: the vault that is currently open (see "Vaults" below). `state`
  and `keyFile` always refer to this vault.
- `keyFile.required`: the vault is protected with a key file. Always `false`
  for an uninitialized vault.
- `keyFile.preloaded`: the app was started with `--keyfile <file>`. The server
  then uses that file whenever a request does not bring its own, so the
  frontend does not need to ask for it.

### Unlock body (used by `POST /api/vault` and `POST /api/unlock`)

`Content-Type: application/octet-stream`. This is a small binary frame rather
than JSON, so the server never turns secrets into strings:

```
2 bytes   length n of the key file text (unsigned, big endian; 0 = no key file)
n bytes   key file text, ASCII (the content of the .key file, e.g. "spmk1:…")
rest      master passphrase, UTF-8
```

The frontend reads a chosen key file with `File.arrayBuffer()`, removes
surrounding whitespace, builds the frame in a `Uint8Array`, and overwrites the
buffers with zeros after sending.

### `POST /api/vault` – create the vault
Body: unlock body (key file optional). The frontend asks for the passphrase
twice and compares the two locally. If the user chose a key file, the
frontend gets it from `POST /api/keyfile/new` first and lets the user save it.
→ `204` (vault created and unlocked) · `400` too short / invalid key file ·
`409` exists. Argon2id takes about 1.5 s.

### `POST /api/unlock`
Body: unlock body.
→ `204`
· `400 {"error": "This vault needs its key file", "reason": "KEY_FILE_REQUIRED"}`
· `401 {"error": "Wrong key file", "reason": "WRONG_KEY_FILE"}`
· `401 {"error": "Wrong master passphrase", "reason": "WRONG_MASTER"}`
· `409` no vault yet.
Takes about 1.5 s.

### `POST /api/keyfile/new` – generate a key file
No body. → `200`, `text/plain`, body = a new random key file text
(`spmk1:` + 48 characters, followed by a line break). This does **not** change
the vault. The frontend offers it as a download named `seed-perm.key`
(`Blob` + `<a download>`), shows the text for a paper backup, and drops it from
memory afterwards.

### `PUT /api/vault/keyfile` – protect the vault with a key file
Vault must be unlocked. Body: the key file text as raw bytes,
`application/octet-stream`. Re-encrypts the vault for this key file, which
replaces an existing one. **No password changes.** → `204` · `400` invalid key
file · `423` locked.

### `DELETE /api/vault/keyfile` – remove key file protection
Vault must be unlocked. Re-encrypts the vault without a key file. No password
changes. → `204` · `409` the vault has no key file · `423` locked.

### Vaults

Each vault is one file `<name>.db` in the vault directory (default
`~/.seed-perm-pw-mgr/`), with its own master passphrase and optional key file.
The app has exactly one vault open at a time. Names are 1–40 characters from
`a-z`, `0-9`, `-` and `_`, and start with a letter or digit. The first vault
is called `vault`.

#### `GET /api/vaults`
```json
{ "current": "vault",
  "vaults": [ { "name": "vault" }, { "name": "work" } ],
  "directory": "/Users/sam/.seed-perm-pw-mgr" }
```
`vaults` lists every existing vault in the directory, sorted by name. The
current vault is included even if it has not been created yet.

#### `POST /api/vaults/open` – switch to another vault
Body: `{ "name": "work" }`. Locks the current vault (wiping its keys) and
opens another **existing** vault, which is then `LOCKED`. Opening the current
vault again does nothing. Allowed in every state. If the vault is unlocked, the frontend
asks first ("This locks …").
→ `204`
· `400` invalid name
· `404 {"error": "…", "reason": "NO_SUCH_VAULT"}` the vault does not exist
· `409 {"error": "…", "reason": "VAULT_IN_USE"}` another instance has it open.
In the 409 case the previous vault stays open.

#### `POST /api/vaults` – start a new vault
Body: `{ "name": "work" }`. Switches to a vault with this name that does not
exist yet. The state becomes `UNINITIALIZED`, and the frontend shows the
"Create vault" screen. Nothing is written until the vault is created with
`POST /api/vault`, so cancelling leaves no file behind.
→ `204` · `400` invalid name · `409 {"reason": "VAULT_EXISTS"}` ·
`409 {"reason": "VAULT_IN_USE"}`, which happens when another instance is
creating a vault with this name right now.

### `POST /api/lock` → `204`
### `POST /api/quit` → `204`, then the server stops. The frontend shows a "closed, you can close this tab" screen.

### `GET /api/entries` → `200 [Entry, …]` sorted by site, then username

### `POST /api/entries` – new entry with a generated password
Body: `{ "site", "url", "username", "notes", "policy": Policy }` → `201 Entry`

### `POST /api/entries/import` – entry for an existing `spm1:` token
Body: `{ "site", "url", "username", "notes", "token": "spm1:…" }` → `201 Entry` · `400` invalid token

### `PUT /api/entries/{id}` – edit fields
Body: `{ "site", "url", "username", "notes" }` → `200 Entry`

### `POST /api/entries/{id}/rotate` – new password
Body: `{ "policy": Policy }` → `200 Entry` (previous token moves into history)

### `DELETE /api/entries/{id}` → `204`

### `POST /api/entries/{id}/password` – reveal a password
Optional query `?history=<n>` (0 = most recent previous password).
→ `200`, `Content-Type: text/plain; charset=utf-8`, body = the password, nothing else.
POST (not GET) so that nothing caches or prefetches it. The frontend should
request it only on an explicit click ("Copy" / "Show"), copy it with
`navigator.clipboard.writeText`, and drop every reference right away.
Hide a shown password again after 10 s. Clear the clipboard after 20 s, but only
if it still holds that password.

### `POST /api/policy` – strength of a policy (for live display)
Body: `Policy` → `200 { "entropyBits": 207.7, "groverBits": 103.9, "recommended": true }` · `400` invalid policy
(`recommended` = at least 128 bits).
