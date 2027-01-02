# Local HTTP API (v1)

The backend is served at `http://localhost:<port>`, on a random port. It
listens on both loopback addresses, `127.0.0.1:<port>` and `[::1]:<port>` (on
Linux without any IPv6 stack on `127.0.0.1` only), never on any other address.
It serves the frontend (static files) and this JSON API under `/api`.

## Security rules (enforced by the server)

- **Session token.** On start the server opens
  `http://localhost:<port>/#token=<token>`, where `<token>` is 43 base64url
  characters (256 random bits). The frontend:
  - reads the token from `location.hash`,
  - keeps it in `sessionStorage` under `hatch-token`,
  - removes it from the address bar with
    `history.replaceState(null, "", location.pathname)`,
  - sends `Authorization: Bearer <token>` with **every** `/api` request,
  - before it does, has the server prove that it knows the token, without
    sending it (`GET /api/proof`, below): before every request with a body
    (where secrets travel) and every other request but a `GET` with a fresh
    nonce; a `GET` may rely on a proof verified less than a second earlier; and again whenever
    the tab becomes visible, is restored or gets the focus. Whoever answers is
    not proven yet, so of an answer without a valid proof only the status is
    used, never a text or a `reason`. A wrong or missing proof, or any status
    but `200`, `429` and `503`, sends nothing: the tab forgets the token, shows
    "Hatchlock has stopped" and after a few seconds leaves for `about:blank`
    with `location.replace`. After a `429` it asks three more times within two
    seconds, then says that nothing was done; a `503` counts as below; no
    proof within 10 seconds counts as no answer,
  - after a request that got no answer at all, asks for one more
    proof after five seconds; if that gets no answer either,
    it removes the token from `sessionStorage` and shows a static "Hatchlock
    has stopped" message, with no further request and no automatic reload; a
    wrong proof or a `503` on that retry counts as anywhere else. A proof never
    waits for the vault, so a long operation is not mistaken for an app that is gone,
  - after `POST /api/quit`, and after a `503` (the app is shutting down),
    shows a message for a few seconds and then leaves for `about:blank` with
    `location.replace`.

  Requests without a valid token get `403` (except `GET /api/proof` and
  `POST /api/instance`, below).
- **Requests without a valid token are cheap and rate limited.** A rejected
  request (`403`) is answered with a constant body and `Connection: close`;
  its body is never read. Requests without a valid token have three budgets:
  64 at once and 16 per second for rejected requests, the same for static
  files and `POST /api/instance`, and 64 at once and 32 per second for
  `GET /api/proof` with a well-formed nonce. A request to `/api/proof` with
  another method or without such a nonce, which is all that another website can
  send there, counts as rejected, and so does a static file that the browser
  says another page is loading (`Sec-Fetch-Site: cross-site` or `same-site`, unless it
  opens the app in a tab). So a flood of wrong tokens or of requests from
  a website never uses up the budget of an open tab, and a flood of wrong tokens never blocks a
  page load or a second start. Beyond its budget a request gets `429` without
  a body, with `Connection: close` and without any work. Requests with the
  token have no rate limit, but while a long operation holds the vault at most
  six of them wait, plus one `POST /api/lock` and one `POST /api/quit`; any
  other gets the same `429` at once. The frontend asks for a proof before
  them, so a local process that floods `GET /api/proof` with well-formed nonces can
  keep an open tab from sending anything while it does (availability only).
- **Host and Origin.** `Host` must be exactly `localhost:<port>`; this blocks
  DNS rebinding. If `Origin` is present it must be exactly
  `http://localhost:<port>`. Comparisons are exact (no case folding, no trailing
  dot): `127.0.0.1:<port>`, `[::1]:<port>`, `LOCALHOST:<port>`, `localhost.:<port>`,
  `localhost` without the port and any other name (`evil.localhost` included)
  get `403`. The only exception is `POST /api/instance` (below);
  `GET /api/proof` follows these rules but needs no token.
- **No CORS.** The server never sends CORS headers. `OPTIONS` returns `403`.
- **Body limit.** Request bodies are limited to 64 KiB; larger bodies get
  `413`. Only the import of a file accepts more (`POST /api/import/csv`: 5 MiB of CSV or JSON,
  16 MiB for a Proton Pass ZIP archive or a 1PUX file, 64 MiB for Hatchlock's own complete export: 16 MiB of
  entries and 48 MiB of attachments), and the import of an encrypted file (`POST /api/import/encrypted`, alias
  `/api/import/age`) 64 MiB + 128 KiB (an age file of Hatchlock's complete export with attachments) plus 4 KiB
  for the frame; an age file whose content is too large for what it holds gets `400 AGE_TOO_LARGE` or
  `400 IMPORT_FILE_TOO_LARGE`. Before the body of `POST /api/import/csv` is read, the heap check refuses it with
  `409 MEMORY_LOW` if the used heap plus four times its length would pass 80 %; `POST /api/import/encrypted` never
  holds its body: it streams the file into a private temporary file and an age file is decrypted from there as a
  stream (DESIGN.md 9.10). The upload of an attachment
  (`POST /api/entries/{id}/attachments`) accepts 1 MiB + 4 KiB (the file and its
  frame). Whenever the server answers
  without reading the whole request body (`413`, `415`, early `4xx`), it sends
  `Connection: close` and closes the connection, so a keep-alive client never
  sends its next request into the unread rest of the old body. For a request
  with a valid token it first reads and discards that rest (up to 24 MiB and
  2 s), so the client receives the answer instead of a connection reset.
  The body of a request without a valid token is never read.
- **Content types.** JSON endpoints require `Content-Type: application/json`.
  The passphrase endpoints (secret frames, the CSV import, the export) require
  `application/octet-stream`. Anything else
  gets `415`.
- **Slow clients.** A request whose line and headers are not complete within
  10 s is disconnected. At most 32 connections per listening address (64 in
  all) and 50 headers per request are allowed.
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
- **Auto-lock.** After `idleLockSeconds` (default 300) without activity the
  vault locks itself. Entry endpoints then answer `423`. Every authenticated
  request counts as activity except those that a page makes without its user: `GET /api/state`, `GET /api/sync/join`, `GET /api/sync/rekey/<job>`,
  `GET /api/entries/{id}/fields/{field}/code` (a one-time code, which an open code view asks for once per period), and
  `GET /api/entries`, `GET /api/trash`, `GET /api/sync/slots` and `GET /api/sync/new-devices`, which it asks for again when the folder sync took something in.
  What counts includes
  `POST /api/ping`, which the frontend sends (at most once a minute, sooner after one that failed) while the
  user turns the wheel, types, touches or moves the mouse in the tab. (The frontend asks for the
  state when the tab comes back; that must not restart the idle time.) Idle
  time counts on the wall clock as well, so time asleep counts.
- **Lock on wake.** The server observes the wall clock once a second and at the
  start of every authenticated request; if it moved by more than 30 s (either
  way) since the last observation, the computer slept or the clock was set,
  and the vault locks before the request is handled. The frontend asks for
  `GET /api/state` when its tab becomes visible again (`visibilitychange`), is
  restored from the back/forward cache (`pageshow`) or its window gets the
  focus (`focus`), and shows the lock screen if the vault is locked.
- **One instance per vault directory.** Nothing of a running server is
  written into the vault directory (which may be synced). Its port and session
  token go into the per-user, local instance folder: `~/.local/state/hatchlock/instances/` on Linux,
  `~/Library/Application Support/Hatchlock/instances/` on macOS,
  `%LOCALAPPDATA%\Hatchlock\instances\` on Windows (folders created owner-only;
  a folder on the way that is a link or someone else's stops web mode). The
  file is `<id>.instance`, where `<id>` is the hex SHA-256 of the UTF-8 bytes of
  the vault directory's real path; permissions `600`, on Windows an owner-only
  ACL; deleted on quit. The server holds an operating-system lock on
  `<id>.lock` next to it (empty) for its whole life; that lock alone makes it
  the one instance for the directory. A start under another spelling of the
  directory that the real path does not unify (another mount of the same
  share) finds the running instance through its `folder=` line and does not
  start a second one. Content, one `key=value` per line:

  ```
  proto=2
  port=<port>
  token=<token>
  hosts=127.0.0.1,::1
  folder=<base64url of the UTF-8 bytes of the vault directory's real path>
  ```

  Readers ignore keys they do not know. `proto` names the hand-off protocol;
  `2` is challenge v2 (below) on every address of `hosts`, which is
  `127.0.0.1,::1`, or `127.0.0.1` on Linux without any IPv6 stack. A second
  start also hands off to older instances that wrote `proto=1` (`127.0.0.1`
  only, `HMAC-SHA-256(token, nonce)`): it opens their own page on
  `http://127.0.0.1:<port>` and says that an older version runs. A second
  start of the app (web mode) hands off only if
  1. it finds a live file: the local file if its `<id>.lock` is held (after a
     crash the OS has released it: whatever listens on the old port now gets
     nothing), or else a live local file whose `folder=` names the same
     directory,
  2. that file is a regular file (not a symbolic link) owned by the current
     user that nobody else can write: on Linux and macOS mode `600`; on Windows
     owner and ACL as in DESIGN.md 9.4 (fails closed). Otherwise the start ends
     with "cannot be reached safely",
  3. its `proto` is known (otherwise: "A newer Hatchlock is running", and
     nothing is sent to the port), and
  4. the server answers the challenge `POST /api/instance` (below) correctly on
     every address of `hosts`, all answers name the same vault, and `localhost`
     resolves to `127.0.0.1` and `::1` only. The second start never sends the
     token at all.

  The same answer names the open vault (printed only if it is a valid vault
  name). The second start then opens the browser at that instance instead of
  failing, so closing the tab never locks the user out.
  A stale file is ignored and replaced. Files that older versions left in a
  vault directory (`.instance`, `.instance.lock`, `.instance-p1.lock`,
  `<name>.db.lock`) are neither read nor deleted.

## Errors

Error responses have the body `{"error": "<human readable message>"}`. Every error the web app can cause
also carries a machine readable `"reason"` with the values its message names (see "Message codes" below):
the frontend shows its own text for the reason, in the user's language, and the English `error` only for a
reason it does not know.

| Status | Meaning |
|---|---|
| 400 | invalid input (message says what) |
| 401 | wrong master passphrase (`WRONG_MASTER`), wrong key file (`WRONG_KEY_FILE`), wrong recovery code (`WRONG_RECOVERY_CODE`) or wrong passphrase of an encrypted export (`WRONG_EXPORT_PASSPHRASE`) |
| 403 | missing/invalid token, Host or Origin |
| 404 | entry or previous password not found, unknown path |
| 405 | method not allowed for this path |
| 409 | vault already exists / does not exist yet (also for entry endpoints before the vault is created) / has a newer format (`VAULT_TOO_NEW`) / is read-only (`VAULT_READ_ONLY`); see the reasons below |
| 413 | body too large |
| 422 | an attachment is damaged (`ATTACHMENT_DAMAGED`): nothing of it was sent; the rest of the vault is usable |
| 415 | wrong `Content-Type` |
| 423 | vault is locked; or, with the reason `RECOVERING`, in the restricted recover flow, which refuses everything else |
| 429 | too many requests without a valid token, or too many with it waiting for a long operation (no body, nothing was done; see "Requests without a valid token") |
| 500 | vault data failed its integrity check, the database cannot be accessed, or an internal error (no details are returned) |
| 503 | server is shutting down (memory budget exhausted: the vault is locked and no operation starts); the user must restart the app |

Reasons: `KEY_FILE_REQUIRED` (400), `MASTER_REQUIRED` (400), `SAME_MASTER`
(400, see `POST /api/vault/master`), `WRONG_MASTER` (401), `WRONG_KEY_FILE` (401), `NO_SUCH_VAULT` (404), `VAULT_EXISTS`,
`VAULT_IN_USE`, `CURRENT_VAULT`, `NO_KEY_FILE`, `UNFINISHED_TRANSACTION`, `VAULT_TOO_NEW`, `VAULT_READ_ONLY`,
`SLOT_POLICY`, `NO_MASTER`, `MEMORY_LOW` (409: the heap check refused moving an attachment, see
"Attachments"), `ATTACHMENT_DAMAGED` (422).

Recovery code (see "Recovery code" below): `RECOVERY_CODE_TYPO` (400: not a well-formed code,
found before any key derivation; the body has `"problem"` and `"group": n` (1 to 11) when the typo can be
located), `RECOVERY_CODE_CONFIRMATION` (400: the two groups typed do not match the code
offered; `"groups"` names the group, or both, by number; it stays offered), `WRONG_RECOVERY_CODE` (401), `NO_RECOVERY_CODE` (409: the vault
has none yet), `RECOVERY_CODE_EXPIRED` (409: no code is offered any more, e.g. the vault was
locked meanwhile; nothing was written; the sheet written from it opens nothing),
`RE_ENTRY_REQUIRED` (400: a new code needs a re-entry with the master; or an entry with
`reprompt` is not open, see `POST /api/reprompt`), `RECOVERING` (423),
`RECOVERY_CODE_NOT_SAVED` (500: the commit failed; the code shown was never stored and opens
nothing; the previous code stays valid).

`VAULT_READ_ONLY`: the vault is open read-only (see `readOnly` in `GET /api/state`); every
operation that writes it answers this, with the reason in `error`. Nothing was written.
`SLOT_POLICY`: a change would leave a set of key slots the design does not allow.
`NO_MASTER`: the vault has no master slot (it is opened with a passkey, from a later version on).
Import of an encrypted export (`POST /api/import/encrypted`, alias `/api/import/age`):
`WRONG_EXPORT_PASSPHRASE` (401, also for a password-protected Bitwarden export), `NOT_AN_AGE_FILE`,
`AGE_UNSUPPORTED`, `AGE_WORK_FACTOR_TOO_HIGH`, `AGE_DAMAGED`, `AGE_TOO_LARGE` (400); see there.

`UNFINISHED_TRANSACTION`: a vault cannot be renamed or deleted because a
transaction on it was interrupted (a non-empty `-journal` file lies next to it); the
`error` message says what to do (open and unlock the vault once, then try
again). The frontend should show that message.

A JSON body must be an object: anything else, including the literal `null`,
is a `400 {"error": "Invalid request body"}`.

Responses that the JDK HTTP server generates by itself, before our code runs
(e.g. for a malformed request line), carry none of the headers above.

## Message codes

Every message the web app shows from the server comes with a stable code, so that the app can show its own
text in the user's language; the English text stays for the command line and for clients that do not know a
code. The code is the `reason`:

- of an error body, with the values the message names as further fields:
  `{"error": "This recovery code has a typo. Check group 3.", "reason": "RECOVERY_CODE_TYPO", "problem": "CHECKSUM", "group": 3}`;
- of a warning of an import (`warningDetails` of `POST /api/import/csv`, next to the English `warnings`) or of an
  export (the header `X-Export-Notices`, next to `X-Export-Warnings`): `{"reason", "data", "message"}`;
- of a line of `notImported` (`reason` and `data`, next to the English `what`);
- of `readOnly` in `GET /api/state` (`reason` and `data`, next to the English `message`);
- of the status of the browser connection (`unavailableDetail` of `GET /api/browsers`; `refusalDetail`,
  `changeDetails` and `noticeDetails` of `/api/browsers/hosts`, next to the English `unavailable`, `refusal`,
  `changes` and `notice`): `{"reason", "data", "message"}`.

Values are numbers, strings, lists or a nested code (`cause`: `{"reason", …data}`); never a secret, never a
value of an import file (a title or a column header may be named). A field given as `what`, `problem`, … with
values chooses one of several texts. A client shows the English text for a code it does not know. The codes
below are all the server sends (a test checks this list against the server and the web app); an error without
`reason` is one the web app cannot cause (e.g. a malformed entry record).

### Errors

| Code | Status | Data | Meaning |
|---|---|---|---|
| `AGE_DAMAGED` | 400 |  | malformed, truncated or modified age file |
| `AGE_TOO_LARGE` | 400 |  | more than 5 MiB of content |
| `AGE_UNSUPPORTED` | 400 |  | an age file this app does not open (see "encrypted export") |
| `AGE_WORK_FACTOR_TOO_HIGH` | 400 |  | scrypt work factor above 2^20 |
| `ATTACHMENTS_FULL` | 400 | `left` (bytes) | the attachments of the vault would pass their limit (also an import whose preview was made before the vault filled up: nothing is imported) |
| `ATTACHMENT_DAMAGED` | 422 | `name` | an attachment failed its checks; nothing of it was sent; the rest of the vault is usable |
| `ATTACHMENT_EXISTS` | 400 | `name` | the entry has an attachment of that name |
| `ATTACHMENT_NAME_INVALID` | 400 | `problem`: `dots` · `character` · `control` · `reserved` | a name that is not allowed |
| `ATTACHMENT_NAME_REQUIRED` | 400 |  | an attachment without a name |
| `ATTACHMENT_NAME_TOO_LONG` | 400 | `max` | the name is too long |
| `ATTACHMENT_TOO_LARGE` | 400 | `max`, `size` (bytes) | a file larger than an attachment may be |
| `BITWARDEN_ACCOUNT_RESTRICTED` | 400 |  | an account-restricted encrypted Bitwarden export |
| `BODY_TOO_LARGE` | 413 |  | the body is larger than the endpoint takes |
| `BREACH_FILE_INVALID` | 400 | `problem`: `notAFile` · `ntlm` · `format` · `incomplete` · `path` · `unreadable`; `file` | the Pwned Passwords file of `POST /api/health` cannot be used |
| `CHARACTER_CLASS_REQUIRED` | 400 |  | a policy without character classes |
| `COPY_CHANGED` | 409 | `file` | a conflict copy is not the file that was merged any more (a sync service replaced it); it was not moved: merge it again |
| `COPY_UNFINISHED` | 409 | `file` | a conflict copy has an interrupted change next to it (a `-journal` file); it was not moved |
| `CSV_EMPTY` | 400 |  | an empty CSV file |
| `CSV_INVALID` | 400 | `problem`: `utf8` · `afterQuote` · `openQuote` · `longField` · `longRow` · `manyFields` · `manyRows`; `line`; `max` for a limit | unreadable CSV |
| `CSV_UNKNOWN_FORMAT` | 400 |  | no header with a password and a name or URL column |
| `CURRENT_VAULT` | 409 |  | the open vault cannot be deleted |
| `DATE_INVALID` | 400 | `what`: `expiry` · `field` | an expiry or the value of a date field that is not a date (`YYYY-MM-DD`, `YYYY-MM`) |
| `ENTRY_CHANGED` | 409 | `title` | an edit with `was`: the entry, or the field that is changed, was changed elsewhere since; nothing was written |
| `ENTRY_CHANGED_TOO_OFTEN` | 400 |  | the revision counter of the entry is exhausted |
| `ENTRY_IN_TRASH` | 409 | `title` | an entry in the trash is not changed |
| `ENTRY_IN_TRASH_ALREADY` | 409 |  | the entry is in the trash already |
| `ENTRY_NOT_FOUND` | 404 |  | no such entry, field or attachment |
| `ENTRY_NOT_IN_TRASH` | 409 |  | restore of an entry that is not in the trash |
| `ENTRY_READ_ONLY` | 409 | `title` | an entry with properties of a newer version is not changed |
| `ENTRY_TOO_LARGE` | 400 | `bytes`, `max`; `part`: `notes` · `fields` · `urls` · `tags` · `title` · `username` · `attachments` · `ext` (the largest, if known), `partBytes` | the entry exceeds the byte limit of a record |
| `EXPORT_DAMAGED` | 400 |  | a password-protected Bitwarden export or an encrypted Proton Pass export that is malformed or modified (its MAC, MDC or AEAD tag does not match) |
| `EXPORT_NEEDS_PASSWORD` | 400 |  | an encrypted export sent to `POST /api/import/csv` |
| `EXPORT_NOT_PASSWORD_PROTECTED` | 400 |  | a plain Bitwarden export sent to `POST /api/import/encrypted` |
| `EXPORT_PASSPHRASE_TOO_SHORT` | 400 | `min` | a new export passphrase is too short |
| `FIELD_NEEDS_VALUE` | 400 | `kind` | a new hidden or one-time code field without a value |
| `FIELD_NOT_HIDDEN` | 400 | `label` | a reveal of a field that is not hidden |
| `FIELD_NOT_OTP` | 400 | `label` | a code of a field that is not a one-time code |
| `FIELD_ORDER_INVALID` | 400 |  | the order does not name every field once |
| `FIELD_READ_ONLY` | 409 | `label` | a field of a kind this version does not know is not changed |
| `FILE_EXISTS` | 400 | `file` | the backup file exists already |
| `GENERATED_PASSWORD` | 409 |  | a generated password is replaced by rotate, not by `PUT …/password` |
| `HIDDEN_VALUE_EMPTY` | 400 |  | an empty hidden value |
| `HIDDEN_VALUE_TOO_LONG` | 400 | `max` | a hidden value too long |
| `IMPORT_FILE_TOO_LARGE` | 400 | `max` (MiB) | an import file larger than it may be |
| `IMPORT_ITEM_FAILED` | 400 | `item`, `line` (CSV); `cause` (the code of the rule, with its data) | an item broke a rule of the vault in the import's transaction; nothing was imported |
| `IMPORT_TOO_MANY_ITEMS` | 400 | `max` | a JSON file with too many items |
| `INTERNAL_ERROR` | 500 |  | an unexpected error; no details are returned |
| `INVALID_TOKEN` | 400 | `problem`: `prefix` · `characters` · `length` · `checksum` · `version` · `parameters` | not a usable `spm1:` token |
| `JSON_INVALID` | 400 | `problem`: `notAnObject` · `dataAfterEnd` · `syntax` (`detail`: the position) · `tooManyValues` · `tooDeep` · `longKey` · `duplicateKey` (`key`) · `unreadable`; `max` for a limit | unreadable JSON |
| `KDF_MEMORY_LOW` | 409 | `needed`, `total`, `used` (MiB) | too little memory for a key derivation now |
| `KDF_PARAMETER` | 400 | `parameter`, `value`, `min`, `max` | a key derivation parameter of an encrypted export out of range |
| `KEYRING_FULL` | 409 | `max` | the vault holds the keys of as many foreign tokens as it can |
| `KEY_FILE_INVALID` | 400 | `problem`: `notKeyFile` · `characters` · `incomplete` · `checksum`; `file` for a file given at start | not a usable key file |
| `KEY_FILE_REQUIRED` | 400 |  | the vault needs its key file |
| `KEY_FILE_UNREADABLE` | 400 | `file` | the key file given at start cannot be read |
| `KIND_NOT_CHANGEABLE` | 400 | `from`, `to` | this kind cannot be changed to that one |
| `LOCK_FIRST` | 409 |  | `POST /api/recover/start` while unlocked |
| `LOGIN_NEEDS_PASSWORD` | 400 |  | a login is created with its password |
| `MALFORMED_REQUEST` | 400 |  | a body, frame or query the API does not define (the web app never sends one) |
| `MASTER_REQUIRED` | 400 |  | a token made outside this vault needs the master (`POST /api/entries/import`) |
| `MASTER_RE_ENTRY_ONLY` | 400 |  | a re-entry of a kind this version does not take |
| `MASTER_TOO_SHORT` | 400 | `min` | a new master passphrase is too short |
| `MEMORY_LOW` | 409 |  | the heap check refused moving a file (see "Attachments", import, the complete export with attachments) |
| `MERGE_REFUSED` | 409 | `problem`: `other-key` · `damaged` · `unfinished` (a `-journal` file of an interrupted change lies next to it; with `file`) · `too-large` (above 128 MiB) · `attachment-limit` · `keyring-conflict` · `keyring-full`, or another limit of docs/sync-1.md 5.4 | a conflict copy is not merged (`POST /api/vault/merge`); nothing was written |
| `METHOD_NOT_ALLOWED` | 405 |  | method not allowed for this path |
| `NEWER_SLOT` | 409 | `slot`: `master` · `recovery` | the slot was written by a newer version |
| `NOTE_TOO_LARGE` | 400 | `max` (bytes) | the secret body of a note too long |
| `NOT_AN_AGE_FILE` | 400 |  | the field is not an age file |
| `NOT_A_BITWARDEN_EXPORT` | 400 |  | a JSON file without `items` |
| `NOT_A_CONFLICT_COPY` | 409 | `title` | *Keep this version* or *Delete this version* of an entry that is no conflict copy |
| `NOT_A_COPY` | 400 | `file` | `POST /api/vault/backups/trash` with a file that is not a copy of this vault |
| `NOT_A_LOGIN` | 409 | `title`, `kind` | a login endpoint on an entry of another kind |
| `NOT_A_ONE_PASSWORD_EXPORT` | 400 |  | a ZIP archive with `export.data` that is no 1PUX export (not JSON, or no `accounts`) |
| `NOT_A_PROTON_PASS_EXPORT` | 400 |  | a ZIP archive without `Proton Pass/data.json` (or `data.pgp`), or an encrypted file that holds no Proton Pass export |
| `NOT_FOUND` | 404 |  | unknown path, or an endpoint this server does not offer |
| `NOT_RECOVERING` | 409 |  | `POST /api/recover/finish` without a recover flow |
| `NO_ENTRIES_SELECTED` | 400 |  | an export of selected entries names none |
| `NO_KEY_FILE` | 409 |  | the vault has no key file |
| `NO_KEY_FILE_GIVEN` | 400 |  | key file choice 2 without `--keyfile` at start |
| `NO_KEY_FOR_TOKEN` | 409 |  | the vault has no key for the token |
| `NO_MASTER` | 409 |  | the vault has no master slot |
| `NO_PASSWORD` | 409 |  | the entry has no password |
| `NO_RECOVERY_CODE` | 409 |  | the vault has no recovery code yet |
| `NO_ROTATION` | 409 |  | `GET /api/rotation`, a check-off or the forget step without an open rotation list (no re-key, or its list was closed) |
| `NO_SUCH_PREVIOUS_PASSWORD` | 404 |  | no such previous password |
| `NO_SUCH_VAULT` | 404 |  | the vault does not exist |
| `NO_TRASH` | 409 |  | a vault of format 6 has no trash |
| `NO_VAULT` | 409 |  | the vault does not exist yet |
| `ONLY_LOGIN_HAS_PASSWORD` | 400 | `kind` | only a login is created with a password |
| `OTP_ALGORITHM` | 400 |  | an algorithm other than SHA1, SHA256, SHA512 |
| `OTP_CONTROL_CHARACTER` | 400 | `part` | label or issuer with a control character |
| `OTP_DAMAGED` | 409 | `label` | a stored one-time code is damaged |
| `OTP_DIGITS` | 400 |  | digits other than 6, 7, 8 |
| `OTP_EMPTY` | 400 |  | a one-time code without a key or URI |
| `OTP_FRAGMENT` | 400 |  | a URI with `#` |
| `OTP_HOTP` | 400 |  | a counter-based `otpauth://hotp/` URI |
| `OTP_KEY_CHARACTERS` | 400 |  | a key with characters outside base32, or with trailing bits set |
| `OTP_KEY_LENGTH` | 400 | `min`, `max`, `length` | a base32 key of the wrong length |
| `OTP_NOT_COMPUTABLE` | 409 | `label`; `cause` (an `OTP_…` code with its data) if known | a stored one-time code cannot be computed |
| `OTP_NOT_TOTP_URI` | 400 |  | not an `otpauth://totp/` URI |
| `OTP_NOT_UTF8` | 400 | `part` | label or issuer not valid UTF-8 |
| `OTP_NO_PARAMETERS` | 400 |  | a URI without parameters |
| `OTP_NO_SECRET` | 400 |  | a URI without `secret` |
| `OTP_PARAMETER_SYNTAX` | 400 |  | a parameter that is not `name=value` |
| `OTP_PARAMETER_TWICE` | 400 | `name` | a parameter twice |
| `OTP_PERCENT` | 400 | `part` | a `%` not followed by two hex digits |
| `OTP_PERIOD` | 400 | `min`, `max` | a period out of range |
| `OTP_TOO_LONG` | 400 | `max` (bytes) | the URI is too long |
| `OTP_VENDOR` | 400 |  | a vendor-specific code (the `encoder` parameter, e.g. Steam) |
| `PASSPHRASE_BREACHED` | 400 | `count` | a new master or export passphrase is in the Pwned Passwords file the request names (`X-Breach-File`, see "Leak check of a new passphrase"); nothing changed |
| `PASSWORD_EMPTY` | 400 |  | an empty password |
| `PASSWORD_INVALID_CHARACTER` | 400 |  | a password with an invalid character |
| `PASSWORD_TOO_LONG` | 400 | `max` | a password longer than a saved one may be |
| `PGP_UNSUPPORTED` | 400 | `problem`: `noIntegrity` · `publicKey` · `signed` · `notPassphrase` · `algorithm` | an OpenPGP message this app refuses: without integrity protection, encrypted to a key, signed, not encrypted with a passphrase, or with an algorithm it does not read |
| `POLICY_LENGTH` | 400 | `min`, `max`, `length` | a policy length out of range |
| `POLICY_TOO_WEAK` | 400 | `bits` | a policy below the minimum strength |
| `RECOVERING` | 423 |  | the restricted recover flow refuses everything else |
| `RECOVERY_CODE_CONFIRMATION` | 400 | `groups`: the numbers of the groups that do not match (one or two) | the two groups typed do not match the code offered; it stays offered |
| `RECOVERY_CODE_EXHAUSTED` | 409 |  | the sequence number of the recovery code is exhausted |
| `RECOVERY_CODE_EXPIRED` | 409 |  | no code is offered any more (e.g. the vault was locked meanwhile); nothing was written |
| `RECOVERY_CODE_NOT_SAVED` | 500 |  | the commit failed; the code shown was never stored; the previous code stays valid |
| `RECOVERY_CODE_TYPO` | 400 | `problem`: `LENGTH` (`length`) · `CHARACTER` (`letterU`: true for a U) · `CHECKSUM`; `group` (1 to 11) when the typo can be located | not a well-formed code, found before any key derivation |
| `RECOVERY_CONFIRMATION_REQUIRED` | 400 |  | the two groups are missing |
| `REKEY_KEYRING_FULL` | 409 | `max` | a re-key would need one key more in the keyring than it holds: finish the rotation of the previous re-key ("forget") or delete entries with foreign tokens first |
| `REKEY_OFFER_MISMATCH` | 409 |  | `POST /api/vault/rekey` with another new master passphrase, key file or consent than `POST /api/vault/rekey/new` offered the code for; nothing changed |
| `REKEY_REMOVES_SLOTS` | 409 | `passkeys`, `devices` | the vault has passkey or device slots, which a re-key of this version removes; the request did not consent |
| `REKEY_FORMER_MASTER` | 409 |  | the vault syncs, and the new master passphrase was used for it before, as far as this computer knows: the others would refuse the re-key as a possible forgery |
| `REKEY_WHILE_SYNCING` | 409 | `problem`: `LOCAL_FILES`, `file` | the vault syncs through a folder, and this computer's own `file` about it cannot be read or written |
| `RE_ENTRY_REQUIRED` | 400 | `purpose`: `reprompt` (`title`) · `recoveryCode` · `browser` (`title`) | a re-entry is needed: an entry with `reprompt` is not open (see `POST /api/reprompt`), or a new recovery code |
| `ROTATION_OPEN` | 409 | `open` | the forget step while writable entries are still open on the rotation list |
| `SAME_MASTER` | 400 |  | see `PUT /api/vault/master`; a re-key always needs a new master passphrase |
| `SAME_NAME` | 400 |  | rename to the same name |
| `SETTING_NOT_CHANGED` | 500 |  | a setting kept on this computer could not be changed (`DELETE /api/health/breach-file`) |
| `SLOT_CHANGE_REFUSED` | 409 | `problem`: `GONE` · `NOT_POSSIBLE` · `REMOVED_FULL` · `REMOVED` · `LEAVING` | see "Unlock methods from other computers"; nothing changed |
| `SLOT_NOT_FOUND` | 409 |  | `POST /api/slots/remove` with an id the vault has no slot of (removed meanwhile); nothing changed |
| `SLOT_NOT_REMOVABLE` | 409 | `kind`: `master` · `recovery` · `passkey` · `newer` | `POST /api/slots/remove` for a slot that is not a device slot of this version: the master and the recovery code have their own flows, passkeys are not removed by this version, and a slot of a newer version is kept as it is; nothing changed |
| `SLOT_POLICY` | 409 | `problem`: `unknownSlot` · `tooMany` · `noRecovery` · `noMaster` | a change would leave a set of key slots the design does not allow |
| `SYNC_FOLDER_INVALID` | 400 | `problem`: `network` · `relative` · `path` | not the full path of a folder on this computer: one that names another host, a relative one, or none at all |
| `SYNC_DEVICE_REFUSED` | 409 | `problem`: `NOT_SYNCED` · `GONE` · `REMOVED` · `LEAVING` · `REMOVED_FULL` | `POST /api/sync/devices/remove`; nothing changed |
| `SYNC_JOINING` | 409 |  | `POST /api/sync/join` while another join runs |
| `SYNC_JOIN_CHOICE` | 409 | `choices`, `unopened`, `unread`, `tooMany` | see `POST /api/sync/join`; nothing was created |
| `SYNC_OFF` | 409 |  | `POST /api/sync/now`, `/api/sync/ignore`, `/api/sync/slots…` or `/api/sync/new-devices…` for a vault that this computer does not sync |
| `SYNC_REKEY_REFUSED` | 409 | `problem`: `FORMER_MASTER` · `FORMER_KEY_FILE_NEEDED` · `WAITING_MASTER` · `NOT_THIS_VAULT` · `TOO_FAR_BEHIND` · `CHANGED_MEANWHILE` · `ANOTHER_SNAPSHOT` · `GONE`; `file`, `partly` | `/api/sync/rekey…`; nothing changed |
| `SYNC_REKEY_RUNNING` | 409 |  | `/api/sync/rekey…` while another such request runs |
| `SYNC_SETUP_REFUSED` | 409 | `problem`: `LABEL` · `FOLDER` · `NO_ANSWER` · `BUSY` · `VAULT_IN_FOLDER` · `EXCHANGE` · `EXCHANGE_TAKEN` · `REGISTRY_FULL` · `NO_ROOM` · `DAMAGED_STATE` · `NO_SNAPSHOT` · `NOT_DOWNLOADED` · `DAMAGED_SNAPSHOT` · `NAME_A_FILE` · `NOT_ALL_TRIED` | see `POST /api/sync` and, for the last five, `POST /api/sync/join`; nothing was changed |
| `TAG_EMPTY` | 400 | `what`: `tag` · `newName` | `POST /api/tags/rename` with an empty tag |
| `TAG_INVALID_CHARACTER` | 400 |  | a tag with a comma, control or format character, or not in NFC |
| `TAG_TOO_LONG` | 400 | `max` | a tag is too long |
| `TAG_TWICE` | 400 | `tag` | the same tag twice on one entry |
| `TEXT_LENGTH` | 400 | `what`: `title` · `username` · `url` · `notes` · `label` · `textValue` · `hint` · `tag` · `value`; `min`, `max` | a value of an entry shorter or longer than it may be |
| `TEXT_NOT_UTF8` | 400 |  | a text field of a frame is not valid UTF-8 |
| `TEXT_TOO_LONG` | 400 | `what`: `site` · `url` · `username` · `notes`; `max` | a value of a login is too long |
| `TITLE_REQUIRED` | 400 |  | an entry needs a title |
| `TOKEN_OWN_SALT` | 400 |  | a token whose salt is a key of this vault |
| `TOO_EARLY` | 409 |  | a browser request was allowed less than a second after it was shown |
| `TOO_MANY` | 400 | `what`: `urls` · `history` · `fields` · `attachments` · `tags`; `max` | an entry with more of a kind than it may have |
| `TOO_MANY_ATTACHMENTS` | 400 | `max` | the entry has as many attachments as it may |
| `UNFINISHED_TRANSACTION` | 409 | `name` | the vault has an interrupted transaction (a `-journal` file); open and unlock it once, then try again |
| `UNKNOWN_FIELD_KIND` | 400 | `kind` | a field kind this version does not know |
| `UNKNOWN_KIND` | 400 | `kind` | an entry kind this version does not write |
| `UNSUPPORTED_MEDIA_TYPE` | 415 |  | wrong `Content-Type` |
| `URL_NOT_REMOVABLE` | 400 | `count` | the URL of an entry with several websites cannot be removed by `PUT /api/entries/{id}` |
| `USERNAME_ONLY_LOGIN` | 400 |  | only a login has a username |
| `VALUE_INVALID_CHARACTER` | 400 |  | a text with an unpaired surrogate |
| `VALUE_REQUIRED` | 400 | `what`: `master` · `newMaster` · `exportPassphrase` · `kind` · `fieldKind` · `keyFile` · `files` · `order` · `enabled` · `breachFile` · `characterClasses` · `policy` · `file` · `sha256` · `folder` · `exchange` | a required value is empty or missing |
| `VAULT_ALREADY_CREATED` | 409 |  | `POST /api/vault` on a vault that exists |
| `VAULT_CORRUPTED` | 500 |  | the vault data failed its integrity check |
| `VAULT_EXISTS` | 409 |  | a vault of that name exists |
| `VAULT_IN_USE` | 409 |  | another instance has the vault open |
| `VAULT_LOCKED` | 423 |  | the vault is locked (also when it was locked meanwhile) |
| `VAULT_NAME_INVALID` | 400 | `name` (if given) | not a vault name |
| `VAULT_NAME_OF_COPY` | 400 | `name` | the name looks like a saved copy, which opens read-only |
| `VAULT_READ_ONLY` | 409 | `readOnly`: `BACKUP_COPY` (`folder`, `file`) · `NOT_WRITABLE` (`what`: `file` · `folder`) · `NEWER_SLOT` | the vault is open read-only; nothing was written (also `readOnly.data` in `GET /api/state`) |
| `VAULT_STATE` | 409/423 | `state` | the vault is in a state that does not allow the operation; answered as `VAULT_LOCKED`, `NO_VAULT` … when it is not unlocked |
| `VAULT_STORAGE` | 500 |  | the vault database cannot be accessed |
| `VAULT_TOO_NEW` | 409 | `format`, `version` (the first release that reads it, if known) | the vault has a newer format; nothing was written |
| `WHITE_SPACE_AROUND` | 400 | `what`: `title` · `username` · `url` · `tag` | a value begins or ends with white space |
| `WORD_COUNT` | 400 | `min`, `max` | `words` of `POST /api/passphrase` out of range |
| `WORD_LIST_UNAVAILABLE` | 500 |  | the word list of `POST /api/passphrase` is missing or damaged |
| `WRONG_EXPORT_PASSPHRASE` | 401 |  | the passphrase does not open the file (also a password-protected Bitwarden export) |
| `WRONG_KEY_FILE` | 401 |  | wrong key file |
| `WRONG_MASTER` | 401 |  | wrong master passphrase |
| `WRONG_RECOVERY_CODE` | 401 |  | the code does not open the vault |
| `ZIP_INVALID` | 400 | `problem`: `damaged` · `zip64` · `split` · `encrypted` · `method` · `tooManyFiles` (`max`) · `twice` · `path` (a name that is absolute or has a `..` part) | a ZIP archive this app cannot read |

### Warnings of an import or export

| Code | Data | Meaning |
|---|---|---|
| `ATTACHMENTS_WITHOUT_ITEM` | `count` | attachments of a complete export whose `item` is no item of the file, left out |
| `EXPORT_FIELD_OF_NEWER_VERSION` | `title`, `count`, `labels` (quoted, comma separated, shortened) | an entry with fields of a kind of a newer Hatchlock version: neither their values nor their hidden values are exported (any export; one warning per entry) |
| `EXPORT_MORE_WARNINGS` | `count`, `total` | the last warning of an export response that has more than 20: the number of warnings not sent, and of all (`hatch export` prints them all) |
| `EXPORT_TITLE_TOO_LONG` | `title` | a title longer than Bitwarden imports |
| `EXPORT_TOO_LARGE_TO_IMPORT` | `size`, `max` (MiB) | the export (or its entries without the attachments) is larger than this app imports |
| `EXPORT_VALUE_TOO_LONG` | `title`, `what`: `password` · `previousPassword`, `max` (bytes) | a value longer than Bitwarden imports |
| `ITEM_ARCHIVED` | `item`, `title` | an archived 1Password item, imported with the tag `archived` |
| `ITEM_ATTACHMENTS` | `item`, `title`, `count`; `app`: `protonPass` | attachments left out |
| `ITEM_ATTACHMENT_LEFT_OUT` | `item`, `title`, `problem`: `missing` · `tooLarge` · `beyond` · `vaultFull` · `damaged` | an attachment of a 1PUX file or of this app's complete export left out: not in the archive, larger than 1 MiB, beyond 10 per entry, beyond the room of the vault, or (complete export) its content does not match its size or SHA-512, or it is not readable |
| `ITEM_BREAKS_RULE` | `item`, `title`; `cause` (the code of the rule) if known | item skipped: it breaks a rule of the vault |
| `ITEM_EXPIRY_INVALID` | `item`, `title`, `field` | an expiry that is not a date |
| `ITEM_FIELDS_BEYOND` | `item`, `title`, `count`, `max` | fields beyond the limit left out |
| `ITEM_FIELD_TWICE` | `item`, `title`, `field` | one of this app's fields twice |
| `ITEM_HIDDEN_SPLIT` | `item`, `title`, `label`, `max` | a long hidden value split into several fields |
| `ITEM_HISTORY_BEYOND` | `item`, `title`, `max` | older previous passwords left out |
| `ITEM_HISTORY_NOT_LOGIN` | `item`, `title`, `count` | previous passwords of a non-login left out |
| `ITEM_IN_TRASH` | `item`, `title`; `app`: `protonPass` (the Proton Pass trash) · `onePassword` (the 1Password trash) | item in the Bitwarden trash skipped |
| `ITEM_KIND_MISMATCH` | `item`, `title`, `field`, `kind` | the kind of `hatchlock-kind` does not fit |
| `ITEM_LABEL_SHORTENED` | `item`, `title`, `max` | a field label shortened |
| `ITEM_LAYOUT_MISMATCH` | `item`, `title`, `field` | the field layout does not fit |
| `ITEM_LOGIN_WITHOUT_PASSWORD` | `item`, `title` | a login without password becomes `other` |
| `ITEM_NOTES_AS_BODY` | `item`, `title`, `max` | long notes became the secret body of a note |
| `ITEM_NOTES_AS_FIELDS` | `item`, `title`, `max` | long notes became hidden fields |
| `ITEM_NOT_AN_OBJECT` | `item` | item skipped: not an object |
| `ITEM_OTP_INVALID` | `item`, `title`, `label`; `cause` (an `OTP_…` code) if known | one-time code left out |
| `ITEM_PASSKEY` | `item`, `title` | passkey left out |
| `ITEM_SHORTENED` | `item`, `title`, `what`: `title` · `username`, `max` | title or username shortened |
| `ITEM_TAGS_BEYOND` | `item`, `title`, `max` | tags beyond the limit left out |
| `ITEM_TAG_CHANGED` | `item`, `title` | a tag changed to fit the rules |
| `ITEM_TAG_SHORTENED` | `item`, `title`, `max` | a tag shortened |
| `ITEM_TEXT_AS_HIDDEN` | `item`, `title`, `label`, `max` | a long text value imported as hidden |
| `ITEM_TOKEN_IGNORED` | `item`, `title`, `field` | a token on an entry without password |
| `ITEM_TOKEN_INVALID` | `item`, `title`, `field` | a token that is not valid |
| `ITEM_UNKNOWN_CATEGORY` | `item`, `title`, `type` | a 1Password category this version does not know, imported as `other` |
| `ITEM_UNKNOWN_FIELD_TYPE` | `item`, `title` | a custom field of an unknown type left out |
| `ITEM_UNKNOWN_TYPE` | `item`, `title`, `type` | item of an unknown type skipped |
| `ITEM_URLS_BEYOND` | `item`, `title`, `max` | websites beyond the limit left out |
| `ITEM_URL_TOO_LONG` | `item`, `title`, `max` | a website too long left out |
| `ROW_ARCHIVED` | `line` | row skipped: archived |
| `ROW_BAD_TOKEN` | `line` | the token is not readable; the password is saved |
| `ROW_EXTRA_FIELDS` | `line`, `fields`, `header` | row skipped: more fields than the header |
| `ROW_FEW_FIELDS` | `line`, `fields`, `header` | fewer fields than the header, the missing ones empty |
| `ROW_NOT_LOGIN` | `line` | row skipped: not a login |
| `ROW_NO_PASSWORD` | `line` | row skipped: no password |
| `ROW_OTP_INVALID` | `line`; `cause` (an `OTP_…` code) if known | one-time code left out |
| `ROW_OTP_TOO_LARGE` | `line` | one-time code left out, the entry would be too large |
| `ROW_SHORTENED` | `line`, `what`: `site` · `url` · `username` · `notes` | a value shortened to fit the byte limit |
| `ROW_TAGS_BEYOND` | `line`, `max` | tags beyond the limit left out |
| `ROW_TAGS_TOO_LARGE` | `line` | tags left out, the entry would be too large |
| `ROW_TAG_SHORTENED` | `line`, `max` | a tag shortened |
| `ROW_TRUNCATED` | `line`, `what`: `site` · `url` · `username` · `notes`, `max` | a value cut to its limit |
| `ROW_URLS_TO_NOTES` | `line`, `count` | further URLs moved to the notes |

A warning of a JSON import names the item by its number (`item`, from 1) and its title (`title`, if any).

### What an import does not take over (`notImported`)

| Code | Data | Meaning |
|---|---|---|
| `LOST_ALIASES` |  | Proton Pass alias settings (the address is kept) |
| `LOST_ANDROID_APPS` |  | Android apps linked to a Proton Pass login |
| `LOST_ARCHIVED` |  | archived items |
| `LOST_ATTACHMENTS` | `app`: `protonPass` | attachments |
| `LOST_ATTACHMENT_FILES` | `problem`: `missing` · `tooLarge` · `beyond` · `vaultFull` · `damaged` | attachments of a 1PUX file or of a complete export left out, by reason |
| `LOST_BAD_EXPIRY` | `field` | expiry dates that are not dates |
| `LOST_BAD_TOKEN` |  | tokens that are not readable |
| `LOST_BREAKS_RULE` |  | items that break a rule of the vault |
| `LOST_COLUMN` | `column` (its header) | a column the import does not read |
| `LOST_COLUMN_NO_HEADER` | `column` (its number) | a column without header |
| `LOST_CUSTOM_FIELDS` | `column` (if the format names it) | custom fields of a CSV row |
| `LOST_DATES` |  | creation and change dates |
| `LOST_EXTRA_FIELDS` |  | rows with more fields than the header |
| `LOST_HISTORY_NOT_LOGIN` |  | previous passwords of non-logins |
| `LOST_INVALID_OTP` |  | one-time codes that are not valid |
| `LOST_IN_TRASH` | `app`: `protonPass` (the Proton Pass trash) · `onePassword` (the 1Password trash) | items in the Bitwarden trash |
| `LOST_ITEM_TYPE` | `type`: `note` · `card` · `identity` · `alias` · `sshKey` · `wifi` · `other` | CSV rows that are not logins, by their type |
| `LOST_KNOWN_COLUMNS` | `kind`: `autofill` · `times` · `realms` · `formAddresses` · `usageTimes` · `other`; `columns` (their headers) | columns of a known format the import does not read |
| `LOST_LONG_URL` | `max` | websites too long |
| `LOST_MANY_FIELDS` | `max` | fields beyond the limit |
| `LOST_MANY_URLS` | `max` | websites beyond the limit |
| `LOST_MATCH_RULES` |  | website match rules |
| `LOST_NOT_AN_OBJECT` |  | items that are not a JSON object |
| `LOST_NO_PASSWORD` |  | rows without a password |
| `LOST_OLD_HISTORY` | `max` | previous passwords beyond the newest |
| `LOST_OTP_TOO_LARGE` |  | one-time codes that did not fit |
| `LOST_PASSKEYS` |  | passkeys |
| `LOST_SHORTENED_ITEM` |  | text of a JSON item shortened |
| `LOST_SHORTENED_ROW` |  | text of a CSV row shortened |
| `LOST_TAGS_BEYOND` | `max` | tags beyond the limit |
| `LOST_TAGS_TOO_LARGE` |  | tags that did not fit |
| `LOST_UNKNOWN_FIELD_TYPE` |  | custom fields of an unknown type |
| `LOST_UNKNOWN_TYPE` |  | items of an unknown type |

### The browser connection (`/api/browsers`, `/api/browsers/hosts`)

Paths, browser names and exception names are values of the data; the command line (`hatch browser …`) prints
the English texts.

| Code | Data | Meaning |
|---|---|---|
| `BRIDGE_NOT_STARTED` |  | `unavailableDetail`: the browser connection has not started |
| `BRIDGE_PAIRINGS_FOLDER` |  | `unavailableDetail`: the folder for browser pairings cannot be used |
| `BRIDGE_INSTANCE_FOLDER` |  | `unavailableDetail`: the connection is off, the instance folder cannot be used |
| `BRIDGE_START_INSTANCE_FOLDER` |  | `unavailableDetail`: the connection could not start, the instance folder cannot be used |
| `BRIDGE_FOLDER_NOT_PRIVATE` | `folder` | `unavailableDetail`: the runtime folder for the socket, or its folder `hatchlock`, is not private |
| `BRIDGE_INSTANCE_FOLDER_NOT_PRIVATE` | `folder` | `unavailableDetail`: the instance folder or one above it is not private (a link, another user's, or others may change it); the hatch commands work |
| `BRIDGE_NO_RUNTIME_FOLDER` |  | `unavailableDetail`: the instance folder's path is too long for a socket, and there is no private runtime folder |
| `BRIDGE_PATH_TOO_LONG` |  | `unavailableDetail`: no folder with a short enough path for the socket |
| `BRIDGE_FILE_NOT_WRITTEN` |  | `unavailableDetail`: the file of the connection could not be written |
| `BRIDGE_START_FAILED` | `exception` (its class name) | `unavailableDetail`: the connection could not start |
| `BRIDGE_SOCKET_LOST` |  | `unavailableDetail`: the socket could not be bound again |
| `BRIDGE_STOPPED` |  | `unavailableDetail`: the connection has stopped |
| `HOSTS_NOT_PUBLISHED` |  | `refusalDetail`: the extension ids are placeholders, setup registers nothing |
| `HOSTS_NOT_PUBLISHED_DEVELOPMENT` |  | `refusalDetail`: the same, while a browser is set up for the development build |
| `HOSTS_NOT_INSTALLED` |  | `refusalDetail`: the app was not started from an installed package |
| `HOSTS_INSTALLATION_REFUSED` | `os`: `mac` · `windows` · `linux` (which advice), `cause` (an `INSTALLATION_PATH`) | `refusalDetail`: others could change the installation |
| `INSTALLATION_PATH` | `path`, `problem`: `notAbsolute` · `notInApplications` · `relayMissing` · `cannotCheck` (`exception` if known) · `notRealFolder` · `notRealFile` · `missing` · `link` · `tooManyFiles` · `specialFile` · `linkLeaves` · `owner` (`owner`) · `everyoneWrites` · `groupWrites` (`groupName`) · `acl` · `othersRename` · `noSecurityInfo` · `otherAccount` · `othersChange` · `othersReplace` · `othersRemove` · `noAccessList` · `unknownAccessEntry` | only as `cause`: a path of the installation or of a manifest, and what is wrong with it |
| `HOST_SET_UP` | `browser`, `manifest` | `changeDetails`: registered |
| `HOST_SET_UP_DEVELOPMENT` | `browser`, `manifest` | `changeDetails`: registered for the development build (`hatch browser setup --dev`) |
| `HOST_NOT_SET_UP` | `browser`, `cause` (an `INSTALLATION_PATH`) | `changeDetails`: the written manifest failed its check and was taken back |
| `HOST_SETUP_FAILED` | `browser`, `detail` | `changeDetails`: could not be set up |
| `HOSTS_NO_BROWSER` |  | `changeDetails`: no supported browser was found |
| `HOST_REMOVED` | `browser` | `changeDetails`: registration removed |
| `HOST_REMOVE_FAILED` | `browser`, `detail` | `changeDetails`: could not be removed |
| `HOSTS_NOTHING_REGISTERED` |  | `changeDetails`: nothing was registered |
| `HOST_REMOVED_AT_START` | `browser`, `problem`: `unreadable` · `notRelay` (`relay`) · `foreignManifest` · `placeholderIds` · `refused` (`cause`, an `INSTALLATION_PATH`) · `checkFailed` (`detail`) | `noticeDetails`, one per browser: the check at the app's start removed its registration |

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
  "kind": "GENERATED",                   // or "STORED" (an imported or manually entered password)
  "token": "spm1:AQAQ…",                 // null for STORED
  "policy": { "length": 32, "classes": "luds" },   // null for STORED
  "entropyBits": 207.7,                  // null for STORED
  "historyCount": 1,                     // number of previous passwords (0..5), stored or generated
  "created": "2026-11-30T21:00:00Z",
  "updated": "2026-11-30T21:00:00Z",
  "entryKind": "login",                  // login, note, card, identity, other, or a kind of a later version
  "details": {                           // null for a vault without kinds (its entries are logins)
    "kind": "card", "urls": ["…"], "fields": [Field, …], "tags": [], "favorite": false,
    "expires": null, "reprompt": false, "hasPassword": false, "readOnly": false, "trashed": null, "rev": 3,
    "conflict": null                     // a conflict copy: see "Conflict copies"
  }
}
```

`details` is what the list needs to search and filter without a request per entry: the parts of
`EntryDetails` (see "Entry kinds and fields") that the entry does not carry already (title = `site`,
`username`, the main website = `url`, `notes`, the dates). Fields as in `EntryDetails`, without `secretId`: text and date
values and the card number hint only, never a hidden or TOTP value or a secret id. Before the list is
built the heap check of "Attachments" runs on 4 KiB per entry (`409 MEMORY_LOW`).

Field limits: `site` 1–200 characters (required); `url` ≤ 2000; `username` ≤ 200;
`notes` ≤ 4000. `length` 8–128.

## Secret frames

Requests that carry secrets use `Content-Type: application/octet-stream` and
length-prefixed binary frames instead of JSON, so the server never turns a
secret into a string. A **field** is `4 bytes length n (unsigned, big endian)`
followed by `n bytes`. Text fields are UTF-8; a length of 0 means "empty or
absent". A frame must contain exactly the fields the endpoint lists, with
nothing after the last one; otherwise the answer is `400 {"error": "Malformed request"}`.
Invalid UTF-8 in a text field is a `400` as well. The unlock body (below) keeps
its older 2-byte prefix for the key file.

### Re-entry

Sensitive operations (exports, a change of the master or of the key file, the removal of a
device slot, the import of a token that needs the master) carry a **re-entry**: proof, in the request itself, that whoever
asks holds a slot secret of the vault. There is no "re-authenticated for a while" state, with
one exception that grants nothing but showing values: every successful re-entry opens the
entries with `reprompt` for two minutes (`POST /api/reprompt`). A
re-entry is a group of frame fields: first its kind, exactly one byte, then the kind's fields.

| Kind | Fields after the kind byte |
|---|---|
| `0x01` master | (2) key file text, empty if the vault has none or the app was started with `--keyfile` (then that one is used); (3) the master passphrase |

The server derives the master slot's key (one Argon2id run, about 1.5 s), opens the slot and
compares its data key with the one it holds, in constant time: `401 WRONG_MASTER`,
`401 WRONG_KEY_FILE`, `400 KEY_FILE_REQUIRED`. Another kind byte is a `400` (passkeys, kind
`0x02`, follow in a later version with their own fields, so the number of fields of a frame
depends on the kind). The recovery code is never a re-entry: there is no kind for it, and a
recovery code typed where the master is expected is just a wrong master.

### Leak check of a new passphrase

The requests that set a new master passphrase (`POST /api/vault`, `POST /api/recover/finish`,
`PUT /api/vault/master`, `POST /api/vault/rekey/new`, `POST /api/vault/rekey`) or an export passphrase
(`POST /api/export/age`, `/json-age`, `/selected`) take an optional request header:

- `X-Breach-File` – the path of a downloaded Pwned Passwords file on this computer (SHA-1, ordered by hash,
  as for `POST /api/health`), percent-encoded UTF-8 (`encodeURIComponent`). The web app sends the file that
  *Check passwords* remembers.

The server looks the new passphrase up in that file (`health/BreachList`: its UTF-8, as the key derivation
receives it, never a string; no online service is asked), after the length rule and before anything else is
done. Found: `400 PASSPHRASE_BREACHED` with `count`, the times it was seen; nothing changed. The answer to an
accepted request says what happened:

- `X-Breach-Check: checked` – the file was searched and the passphrase is not in it;
- `X-Breach-Check: skipped` with `X-Breach-Check-Problem` (a `problem` of `BREACH_FILE_INVALID`: `notAFile`,
  `ntlm`, `format`, `incomplete`, `path`, `unreadable`) – the file could not be used; this never blocks the request.

Without the header nothing is checked and neither header is answered; nor when the new master is the current one
(`PUT /api/vault/master` changing only the key file; a re-key answers `400 SAME_MASTER` first). A network path
(`\\host\share\…`, `//host/…`) is never opened: it counts as `path`, as in `POST /api/health`;
a mounted network drive is not recognised as one (DESIGN.md 6.2). The header lets
a holder of the session token have the server open a local path and say whether it is a Pwned Passwords file:
the same as `POST /api/health` already does (which also remembers the path), nothing more.

## Endpoints

### `GET /api/proof` – page proof (no session token)
Used by the frontend before it sends its token or a secret (see "Session
token" above), so that a program that took the app's address after the app
stopped receives neither. Header `X-Hatchlock-Proof-Nonce: <nonce>`, 43
base64url characters (32 random bytes from `crypto.getRandomValues`); no
body, no `Authorization`. `Host` and `Origin` as for every request
(`localhost:<port>`, and no `Origin` or exactly `http://localhost:<port>`).
→ `200 {"proof": "<proof>"}`, where `<proof>` =
`base64url(HMAC-SHA-256(key = token, message = "hatchlock page proof" || 0x00
|| nonce || 0x00 || origin))` without padding, all as ASCII, and `origin` is
`http://localhost:<port>`. The frontend checks it with WebCrypto and the token
it holds. The label starts every message with a character no nonce contains
(a space), so no answer of this endpoint is an answer of `POST /api/instance`
or the other way round. Known answer (`PageProofTest`,
`web/src/lib/instanceProof.test.ts`): token `L`×43, nonce `n`×43, origin
`http://localhost:50123` → `Uu-71ki6BrMFy4F17iZg-LqcPWuFhHqMS8ilVgUEIYI`.
· `400` missing or malformed nonce · `405` other methods (both `429` beyond
the budget of rejected requests) · `429` beyond its own budget · `503` while the app
shuts down. Does not count as activity for the auto-lock.

### `POST /api/instance` – instance challenge (no session token)
Used by a second start of the app, not by the frontend. Sent to each address
the instance file lists, `http://127.0.0.1:<port>` and `http://[::1]:<port>`.
Header `X-Spm-Nonce: <nonce>` (the header name is a protocol identifier from the
original name and never changes), where `<nonce>` is 43 base64url characters
(32 random bytes); no body. `Host` must be exactly the IP literal of the
listener that receives the request, `127.0.0.1:<port>` on the IPv4 listener,
`[::1]:<port>` on the IPv6 listener (what `java.net.http` sends for those
addresses; `localhost:<port>` and the other listener's literal get `403`), and
the request must carry **no** `Origin`, so no web page can call it.
→ `200 {"proof": "<proof>", "vault": "<name>", "version": "<version>"}`, where
`<proof>` = `base64url(HMAC-SHA-256(key = token, message = nonce || 0x00 || A))`
without padding (**challenge v2**; token, nonce and `A` taken as ASCII), and `A`
is the fixed text of the listener that answers: `127.0.0.1:<port>` or
`[::1]:<port>`, the port in decimal without leading zeros. `A` comes from the
listener that accepted the connection, never from `Host`. Known-answer vectors:
`src/test/resources/app/hatchlock/web/challenge-v2-vectors.txt` (frozen).
`vault` is the vault that is currently open, as `vault.name` of
`GET /api/state`; `version` is information only, shown after the proof
verified. Any local user can call it and learn both.
· `400` missing or malformed nonce · `405` other methods. Does not count as
activity for the auto-lock.

Older versions (instance file `proto=1`) listen on `127.0.0.1` only, accept
`Host: 127.0.0.1:<port>` and answer `{"proof", "vault"}` with
`<proof>` = `base64url(HMAC-SHA-256(key = token, message = nonce))`.

### `GET /api/state`
```json
{ "state": "UNINITIALIZED" | "LOCKED" | "UNLOCKED" | "TOO_NEW" | "RECOVERING",
  "kdf": { "memoryMiB": 1024, "iterations": 2, "parallelism": 4 },
  "idleLockSeconds": 300,
  "minMasterLength": 12,
  "keyFile": { "required": false, "preloaded": false },
  "vault": { "name": "vault" },
  "version": "2.0.0",
  "tooNew": null,
  "format": 7,
  "readOnly": null,
  "slots": { "master": true, "keyFile": false, "passkeys": 0, "recovery": true, "devices": 0, "unknown": 0 },
  "recoveryCode": { "exists": true, "sequence": 1, "created": "2026-12-06T10:00:00Z" },
  "rotation": null,
  "bridge": { "available": true, "unavailable": null, "sessions": 0, "pairing": null,
              "notices": [], "confirmations": [], "browserAccess": true },
  "breachFile": null,
  "sync": null,
  "merges": 1,
  "slotNews": 2,
  "waitingMaster": null,
  "masterAtUnlock": null }
```
- `sync`: while the vault is unlocked and syncs through a folder on this computer, `null` otherwise:
  `{ "state": "SYNCING" | "SYNCED" | "PAUSED", "problem": null, "complete": "<ISO-8601>", "waiting": false }`.
  `problem` says why it is paused: `NO_FOLDER`, `REMOVED`, `LEAVING`, `SPLIT`, `OWN_FILE_UNREAD`, `NO_MEMORY`,
  `VAULT_REFUSED`, `REGISTRY`, `TOO_LARGE`, `CANNOT_PUBLISH`, `LOCAL_FILES`, `OTHER_KEY` (see `pausing` in `GET /api/sync`), `READ_ONLY` or `UNEXPECTED`
  (`SyncCycle.Problem`). `complete`: when everything was last taken in and published, `null` if not yet in this
  unlock. `waiting`: an edit has not reached the folder yet, or may not have.
- `merges`: a number that only means something compared with an earlier one: another number says that the sync merged a change of
  another computer into the vault in the background (or that another vault is open), so the frontend loads its lists again. While `sync` is not
  `null`, a visible tab of an unlocked vault asks for the state every 10 seconds.
- `slotNews`: a number like `merges`: another one says that `GET /api/sync/slots` or `GET /api/sync/new-devices` may answer something else, so a page asks both
  after an unlock (if `sync` is not `null`) and whenever the number changes.
- `waitingMaster`: while locked, `{ "keyFile": false }` if another computer set a new master passphrase, which may open the vault here too
  (`keyFile`: it needs its key file); else `null`. Only a hint, from a file that is not sealed: say it, and try what the user types as always.
- `masterAtUnlock`: after an unlock with such a passphrase: `TAKEN_OVER` (it is now the one of this vault) or `WAITS` (the vault is open, but
  until the change is taken over, every re-entry asks for the master passphrase that this vault still has); else `null`.
- `breachFile`: the absolute path of the Pwned Passwords file of the last successful check (`POST /api/health`),
  remembered on this computer, or `null`. In every state, also before an unlock: creating and recovering a vault
  check the new passphrase against it (`X-Breach-File`).
- `bridge`: the browser bridge (see "Browsers" and "Browser bridge" below). `pairing`, `notices`,
  `confirmations` and `browserAccess` only while unlocked (empty or `null` otherwise).
- `RECOVERING`: the recovery code opened the restricted recover flow (`POST /api/recover/start`).
  Every endpoint answers `423 RECOVERING` except `GET /api/state`, `GET /api/sync/rekey/<job>`, `POST /api/recover/finish`,
  `POST /api/lock` (cancels: nothing was written), `POST /api/quit`, `POST /api/ping` and `POST
  /api/passphrase`. The idle lock and the lock on wake cancel it as well (as they lock every
  state that holds keys or an offered code); the frontend sends the keep-alive ping on user
  activity while a code is shown. After a reload the frontend no longer has
  the new code, so it offers to start again (lock, then the code again).
- `rotation`: while unlocked and a re-key's rotation list is open, `{"since": "<ISO-8601>", "open": 12}`
  (see "Re-key and rotation"); `null` otherwise. `open` counts the entries still open, without building
  the list.
- `recoveryCode`: while unlocked, `null` otherwise: whether the vault has a recovery code (every
  vault gets one when it is created), its number (1 for the first, one more for each new one) and
  when it was created. Never the code.
- Does not count as activity for the auto-lock (see "Auto-lock").
- `version`: the version of the running app (`hatch --version`), or `null` for
  a build without one (e.g. compiled by an IDE without Maven resource
  filtering); the frontend then shows "development build". Only sent with the
  session token, like every response of this endpoint; `POST /api/instance`
  and rejected requests never contain it. The app never checks for updates
  itself: the frontend only links to
  `https://github.com/src-dbgr/hatchlock/releases/tag/v<version>` (release
  notes) and `https://github.com/src-dbgr/hatchlock/releases/latest`; the
  browser opens them in a new tab when the user clicks.
- `vault.name`: the vault that is currently open (see "Vaults" below). `state`
  and `keyFile` always refer to this vault.
- `keyFile.required`: the vault is protected with a key file. Always `false`
  for an uninitialized vault.
- `keyFile.preloaded`: the app was started with `--keyfile <file>`. The server
  then uses that file whenever a request does not bring its own, so the
  frontend does not need to ask for it.
- `kdf`: the Argon2id parameters an unlock with the master costs (those of the master slot).
- `format`: the vault's format (`PRAGMA user_version`: 7), `0` before the vault exists
  and in the state `TOO_NEW`. A file of an earlier format is not opened
  at all: the app does not start with it, and switching to it answers `500`.
- `readOnly`: `null`, or why the vault is open read-only:
  `{ "reason": "BACKUP_COPY" | "NOT_WRITABLE" | "NEWER_SLOT", "message": "…", "data": {…} }` (`data`: the values
  of the message, see `VAULT_READ_ONLY` under "Message codes"). Set in `LOCKED`
  already, as every reason depends only on the file: a copy under `backups/` or `.trash/`
  (`BACKUP_COPY`), a file or folder that cannot be written (`NOT_WRITABLE`), a slot that only a
  newer version understands (`NEWER_SLOT`). The frontend shows its text for the reason and disables every action that writes the vault from the start: new
  entry, edit, new password, set or replace a stored password, import, delete entry, master and
  key file changes, rename of the open vault. Reading, showing, copying and the export work.
  If a save is refused anyway (`409 VAULT_READ_ONLY`), the form keeps its content and offers
  Copy for every field.
- `slots`: which ways in the vault has (before the unlock as read from the file, not yet
  verified): a master slot, whether it needs a key file, the numbers of passkey and device
  slots, a recovery slot, and slots of a kind only a newer version knows. This version
  unlocks with the master only; the recovery slot opens the recover flow ("Forgot your master
  passphrase?", shown only when `recovery` is true and the vault is not read-only); each slot with its label: `GET /api/slots`.
- `TOO_NEW`: the open vault was created or updated by a newer Hatchlock (its
  format is higher than this version reads; DESIGN.md 9.11). Nothing was
  written to it, and nothing can be: creating, unlocking and every entry or key
  operation answer `409 VAULT_TOO_NEW` with the message below. The vault
  endpoints (switch, new, rename, delete, backup) work as usual, so the user can
  switch to another vault. `tooNew` is set only in this state, otherwise `null`:
  ```json
  { "format": 8, "requiredVersion": null,
    "message": "This vault was created or updated by a newer Hatchlock (vault format 8); …" }
  ```
  `requiredVersion` is the first version that reads the format, `null` if
  this version does not know it.

### Unlock body (used by `POST /api/unlock`)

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
Creates the vault with a master passphrase and its recovery code (`{M, R}`) in one step. The
recovery code comes first: `POST /api/slots/recovery/new` without a body offers it; the
frontend shows it and asks for the two groups it names. Body: secret frame
(1) key file text (empty: none, or the one given at start with `--keyfile`), (2) master
passphrase, (3) and (4) the two groups of the offered code as typed (case, spaces, hyphens and
the aliases O → 0, I/L → 1 do not matter). The frontend asks for the passphrase twice and
compares the two locally, and refuses a passphrase that its strength estimate rates *Too weak*,
fewer than about 10^8 guesses (DESIGN.md §6.2) – a rule of the frontend, not of the server. With
`X-Breach-File` the server refuses a passphrase found in that Pwned Passwords file ("Leak check of
a new passphrase"). If
the user chose a key file, the frontend gets it from `POST /api/keyfile/new` first and lets the
user save it.
→ `204` (vault created and unlocked) · `400` too short / invalid key file ·
`400 RECOVERY_CODE_CONFIRMATION` (the groups do not match; the code stays offered) ·
`409 RECOVERY_CODE_EXPIRED` (no code offered, or the vault was locked since) · `409` exists ·
`400 PASSPHRASE_BREACHED` (with `X-Breach-File`, see "Leak check of a new passphrase").
Two Argon2id runs (master and recovery code), about 3 s.

### Recovery code

The recovery code (DESIGN.md 9.12) is the only way back when the master passphrase is
forgotten. It never unlocks the vault for daily use and is never a re-entry. A new code is
always *offered* first (the answer below), held by the server until it is committed, replaced
by the next offer, or discarded when the vault is locked; the previous code stays valid until
the commit. The frontend shows it with what it is for and how to keep it, then hides it and
asks for the two groups the offer names (so they are typed from what the user wrote down).

**An offered code** (answer of `POST /api/slots/recovery/new` and `POST /api/recover/start`):
`200`, `text/plain; charset=utf-8`, body = the code as raw UTF-8 like a revealed password
(`spmr1:` and 11 groups of 5 characters joined by `-`); headers `X-Recovery-Groups: 3,9` (the
two groups to type back, ascending, 1 to 11) and `X-Recovery-Sequence: 1` (its number, printed
on the sheet). The frontend drops every reference to it once the code is committed.

#### `POST /api/slots/recovery/new` – a new code to show
- **Without a body**: before the vault exists (for `POST /api/vault`); on an unlocked vault
  `400 RE_ENTRY_REQUIRED`.
- **With a re-entry** (secret frame of three fields, "Re-entry"): to replace the current code
  (*Security → Create a new recovery code*); someone at an unattended session must not.
→ an offered code · `400 RE_ENTRY_REQUIRED` a re-entry is needed · `401 WRONG_MASTER` / `WRONG_KEY_FILE` ·
`409 VAULT_READ_ONLY` · `423` locked or `RECOVERING`.

#### `POST /api/slots/recovery` – save the offered code
Secret frame: (1) and (2) the two groups as typed. One transaction writes the new recovery slot
(Argon2id, about 1.5 s) and removes the old one; from then on only the new code opens the file
(copies made before still open with the old one: `GET /api/vault/backups`).
→ `204` · `400 RECOVERY_CODE_CONFIRMATION` · `409 RECOVERY_CODE_EXPIRED` ·
`500 RECOVERY_CODE_NOT_SAVED` (the code shown opens nothing; the old code stays).

#### `POST /api/recover/start` – "Forgot your master passphrase?"
Only on a `LOCKED` vault. Secret frame: (1) the recovery code as typed (prefix optional, any
case, spaces and hyphens ignored, aliases O → 0, I/L → 1). Its checksum is checked before any
key derivation; then the recovery slot is opened (Argon2id, about 1.5 s) and the vault verified
as on an unlock. The vault enters `RECOVERING` (above); nothing is written.
→ an offered code, the one that will replace this one ·
`400 RECOVERY_CODE_TYPO` (with `"group"` if it can be located) · `401 WRONG_RECOVERY_CODE` ·
`409 NO_RECOVERY_CODE` · `409 VAULT_READ_ONLY` (the flow ends with a write) · `409` not locked.

#### `POST /api/recover/finish` – new master and new code, together
Only in `RECOVERING`. Secret frame: the master slot spec of `PUT /api/vault/master` – (1) key
file choice (one byte: 0 none, 1 the key file of field 2, 2 the one given at start), (2) key file
text, (3) the new master passphrase – then (4) and (5) the two groups of the new code. One
transaction removes the old master and recovery slots and writes the new ones; then the vault is
`UNLOCKED`. No password changes. On a key-file vault the frontend keeps the key file (the user
chooses it) unless the user explicitly removes it.
→ `204` · `400` too short / `PASSPHRASE_BREACHED` ("Leak check of a new passphrase") /
`RECOVERY_CODE_CONFIRMATION` (nothing written, still `RECOVERING`) ·
`409 RECOVERY_CODE_EXPIRED`. Cancelling is `POST /api/lock`: nothing changed, the old code and
master still work.

### Key slots

The ways to unlock the vault (docs/vault-format-7.md, section 4): the master passphrase, the recovery code,
passkeys, and device slots of the native apps (Touch ID or Face ID, docs/concepts/device-slot.md). This version
lists them all and removes device slots; it never creates or opens one.

#### `GET /api/slots` → `200 [Slot, …]`
Vault must be unlocked (`423` when locked); no re-entry, it shows no secret. Sorted: master, passkeys, recovery,
devices, slots of kinds only a newer version knows; within a kind the oldest first.

```json
{ "id": "0101010101010101…", "shortId": "01010101", "kind": "device", "kindCode": 4, "newer": false,
  "label": "Work Mac", "created": "2026-12-01T09:00:00Z", "platform": "macOS",
  "protection": "passcode", "protectionUnknown": false, "model": "Mac", "modelUnknown": false,
  "construction": "se-hybrid-1", "constructionUnknown": false, "removable": true }
```

- `id`: 32 hex digits; `shortId`: its first 8, as the native apps show them.
- `kind`: `master`, `passkey`, `recovery`, `device`, or `unknown` (a kind only a newer version knows; `kindCode` is
  the number). `newer`: written by a newer version (an unknown kind, or parameters this version does not understand);
  such a slot makes the vault read-only and is never removed.
- `label` (`""` if none) and `created` (null if absent) come from the slot's meta record. The label is text another
  app wrote: a client shows it as plain text, without control or formatting characters, and cuts a long one.
- Device slots only (null, and the flags false, for every other kind): `platform` (`macOS` or `iOS`);
  `protection` (`biometry` or `passcode`, otherwise null with `protectionUnknown` true: missing, not a string or a
  value this version does not know, never shown as biometric); `model` (the device family the app wrote, at most 64
  UTF-16 code units shown; null if absent or not a string, `modelUnknown` true for the latter); `construction`
  (`se-hybrid-1`, otherwise null; `constructionUnknown` true when present with another value or type). The native
  app wrote these values under the vault's record key: they are informational, as true as that app was genuine.
- `removable`: a device slot this version can remove (`POST /api/slots/remove`).

#### `POST /api/slots/remove` – remove a device slot
For a lost, stolen or unused device. Vault must be unlocked and writable. Body: secret frame with four fields:

1. – 3. a re-entry (see "Re-entry");
4. the slot id, 32 hex digits (`400 MALFORMED_REQUEST` otherwise).

Checked in this order: the slot exists (`409 SLOT_NOT_FOUND`), it is a device slot of this version (`409
SLOT_NOT_REMOVABLE` with `kind`: never the master, the recovery code, a passkey or a slot of a newer version), the
vault is writable (`409 VAULT_READ_ONLY`), then the re-entry (`401 WRONG_MASTER`, `401 WRONG_KEY_FILE`, `400
KEY_FILE_REQUIRED`; one Argon2id run). One transaction removes the slot; every other slot stays as it is. → `200
Slot`, the slot removed.

From then on the device no longer unlocks the vault file, nor any copy made later. **Copies made before still open
with that device**, and a lost iPhone usually holds one: if the device may be in someone else's hands, re-key the
vault too (`POST /api/vault/rekey/new`). The web app says so before the removal and offers the re-key after it.

### `POST /api/unlock`
Body: unlock body. A vault that is read-only (`readOnly` in `GET /api/state`) is unlocked
read-only; nothing is written.
→ `204`
· `400 {"error": "This vault needs its key file", "reason": "KEY_FILE_REQUIRED"}`
· `401 {"error": "Wrong key file", "reason": "WRONG_KEY_FILE"}`
· `401 {"error": "Wrong master passphrase", "reason": "WRONG_MASTER"}`
· `409` no vault yet.
Takes about 1.5 s.

### `POST /api/keyfile/new` – generate a key file
No body. → `200`, `text/plain`, body = a new random key file text
(`spmk1:` + 48 characters, followed by a line break). This does **not** change
the vault. The frontend offers it as a download named `<vault name>.key`
(`Blob` + `<a download>`), shows the text for a paper backup, and drops it from
memory afterwards.

### `POST /api/passphrase` – suggest a master passphrase
No body. Optional query `?words=<n>`, `n` from 5 to 10 without a leading zero
(default 6); any other query, including a repeated `words`, is a `400`. Works in every vault state (`UNINITIALIZED`, `LOCKED`,
`UNLOCKED`) and changes nothing.
→ `200`, `Content-Type: text/plain; charset=utf-8`, body = the passphrase,
nothing else: `n` words drawn uniformly at random from the EFF Large Wordlist
(7776 words), joined with `-`, e.g. `cradle-unpaved-sulfur-thimble-reborn-glider`.
Headers:
- `X-Passphrase-Words: 6` – the number of words,
- `X-Passphrase-Bits: 77.5` – its exact strength, `n · log2(7776)`, rounded to
  one decimal (half of it against Grover search).

· `400` invalid query · `500 {"error": "The word list eff_large_wordlist.txt is …"}`
if the word list of the installation is missing or damaged.

POST (not GET), like revealing a password, so that nothing caches or
prefetches it. The frontend requests it only on an explicit click ("Suggest a
passphrase"), puts it into both passphrase fields, shows it in plain text with
a note to write it down (hidden again with the field's eye button, never in a
live region), and drops every other reference. There is no
endpoint that rates a passphrase: the strength estimate of a typed passphrase
runs in the browser (DESIGN.md §6.2); the server enforces
`minMasterLength` and, with `X-Breach-File`, refuses a passphrase found in that Pwned Passwords
file ("Leak check of a new passphrase"); it does not rate strength.

### `PUT /api/vault/master` – a new master slot: master passphrase and key file
Vault must be unlocked and writable. Replaces `POST /api/vault/master`, `PUT /api/vault/keyfile`
and `DELETE /api/vault/keyfile` of version 1.x (they answer `404`): every change of the master
passphrase or of the key file writes a new master slot, and the vault keeps nothing derived
from the master, so the master is always typed. Body: secret frame with six fields:

1. – 3. a re-entry (see "Re-entry"): `0x01`, the current key file text (or empty), the current
   master passphrase;
4. key file choice of the new slot, exactly one byte: `0x00` no key file, `0x01` the key file of
   field 5, `0x02` the key file given at start with `--keyfile`;
5. the key file text, only with choice `0x01` (otherwise empty);
6. the new master passphrase (the same one to change only the key file).

The choice is explicit, so that a vault's key file is never dropped because a field was left
empty: on a key-file vault the frontend sends the key file (choice 1 or 2), or choice 0 only
when the user ticked "Remove the key file from this vault".

| What | Re-entry | Choice | New master |
|---|---|---|---|
| change the master, keep the key file | current master (+ key file) | 1 with the same key file, or 2 | new |
| turn the key file on, or replace it | current master (+ current key file) | 1 with the new key file | the same |
| turn the key file off | current master + key file | 0 | the same |

The new passphrase must be at least `minMasterLength` characters (`400`). If it is the same
passphrase as the re-entry's after Unicode NFC normalisation (the encoding the key derivation
uses) and the key file stays the same, nothing would change: `400 SAME_MASTER` ("The new master
passphrase is the same as the current one."), before any Argon2id run, whether or not the
re-entry is right. Then the re-entry is checked (`401 WRONG_MASTER`, `401 WRONG_KEY_FILE`,
`400 KEY_FILE_REQUIRED`). Choice 1 without a key file, a key file with choice 0 or 2, choice 2
without `--keyfile`, or another choice byte: `400`. A new master is checked against the file of
`X-Breach-File` before the re-entry ("Leak check of a new passphrase"). **No password changes**: the data key stays
the same, only the master slot is new (one transaction). → `204` · `409 VAULT_READ_ONLY` ·
`423` locked. Takes about 3 s (two Argon2id runs; one when only the key file changes). The
command line (`hatch master`, `hatch keyfile on|off`) does the same.

### Re-key and rotation
A re-key (concept [unlock-and-recovery](concepts/unlock-and-recovery.md), section 9; DESIGN.md 9.20) gives
the vault a new random data key, a new token salt, a new master slot and a new recovery slot, and seals every
record anew, in **one** transaction. Every password stays readable and identical: the former data key goes into
the keyring under the former token salt. Passkey and device slots are removed (this version cannot re-wrap
them; the request must consent). The state gets a rotation list: every entry of the vault at the re-key.

#### `POST /api/vault/rekey/new` – check everything and offer the new recovery code
Vault must be unlocked and writable. Body: secret frame with seven fields:

1. – 3. a re-entry (see "Re-entry");
4. – 6. the master slot spec as for `PUT /api/vault/master`: key file choice (`0x00` none, `0x01` field 5,
   `0x02` the key file given at start), key file text, the **new** master passphrase;
7. consent, one byte: `0x01` the vault's passkey and device slots may be removed, `0x00` not.

Checked in this order, nothing written: `minMasterLength` (`400`), the key file choice (`400`), a new master
that is the re-entry's after NFC (`400 SAME_MASTER`, before any Argon2id run), the leak check with
`X-Breach-File` (`400 PASSPHRASE_BREACHED`, "Leak check of a new passphrase"), passkey or device slots without
consent (`409 REKEY_REMOVES_SLOTS`), room in the keyring for the former data key (`409 REKEY_KEYRING_FULL`),
for a vault that syncs also `409 REKEY_WHILE_SYNCING`, then the re-entry (`401 WRONG_MASTER`, `401 WRONG_KEY_FILE`, `400 KEY_FILE_REQUIRED`),
and for a vault that syncs `409 REKEY_FORMER_MASTER` (up to 9 more Argon2id runs, as many as fit into about 8 seconds). → `200` with a new
recovery code exactly as `POST /api/slots/recovery/new` (the code as `text/plain`, `X-Recovery-Groups`,
`X-Recovery-Sequence`); it replaces any code offered before. · `409 VAULT_READ_ONLY` · `423`.

#### `POST /api/vault/rekey` – re-key
Body: the seven fields of `POST /api/vault/rekey/new`, then (8) and (9) the two groups of the offered code as
typed. The new master, the key file and the consent must be those the code was offered for (`409
REKEY_OFFER_MISMATCH`, nothing changed). Everything is checked again (the re-entry too: one Argon2id run), the groups before any key derivation
(`400 RECOVERY_CODE_CONFIRMATION`; `409 RECOVERY_CODE_EXPIRED` without an offer), the heap before anything is
read (`409 MEMORY_LOW`). Then the re-key runs as one SQLite transaction; any failure leaves the file as it was
(`500 RECOVERY_CODE_NOT_SAVED`, also when a chunk does not open: the code shown opens nothing, the old master and
code stay valid). Pause sync clients of the vault folder during a re-key (DESIGN.md 9.20). → `200`:

```json
{ "since": "2026-12-12T10:00:00.123456Z", "open": 214, "removedPasskeys": 0, "removedDevices": 0,
  "recoverySequence": 3 }
```

→ `202 { "result": "RUNNING", "job": "<32 hex digits>" }` after about 4 seconds: it goes on, so ask `GET /api/vault/rekey/<job>`. Without an answer (to
either) **nobody knows whether the vault was re-keyed**: do not tell the user to destroy a sheet.

The vault stays unlocked under the new key. The browser bridge ends every session opened before (a new unlock
number, as a lock does); pairings stay (concept browser-extension 4.1). Takes a few seconds: three Argon2id
runs (re-entry, new master, recovery code) and every record sealed anew.

#### `GET /api/vault/rekey/<job>` – what became of it
→ `200 { "result": "RUNNING", "job": "…" }`, or what `POST /api/vault/rekey` would have answered, also as an error, until the next one starts, also after a lock. `404`: not the last
one. Does not wait for the vault, and does not count as activity for the auto-lock.

#### `GET /api/rotation` – the rotation list
Vault must be unlocked. → `200`, the open entries sorted by title, never a secret:

```json
{ "since": "2026-12-12T10:00:00.123456Z",
  "items": [ { "id": "…", "kind": "login", "title": "GitHub", "username": "octo", "url": "https://github.com/login",
               "password": true, "generated": true, "rotated": false, "trashed": false, "readOnly": false } ] }
```

An entry is open if it existed at the re-key (`created` not after `since`) and has not been checked off since
(docs/vault-format-7.md, 12.2 and 16). `rotated`: its current password was set after the re-key (rotated in
the vault, still to change at the site). `readOnly`: written by a newer Hatchlock; it cannot be rotated or
checked off here. · `409 NO_ROTATION` · `423`.

#### `POST /api/rotation/{id}/done` → `204` – "Changed at the site"
Checks the entry off: its `ext` gets `rotationDone` with the time, `rev` + 1. Nothing happens for an entry
that is not open. · `404 ENTRY_NOT_FOUND` · `409 ENTRY_READ_ONLY` · `409 NO_ROTATION` · `409 VAULT_READ_ONLY`.
Rotating (`POST /api/entries/{id}/rotate`), copying and deleting use the ordinary endpoints.

#### `POST /api/rotation/forget` – forget the passwords from before the re-key
Body: secret frame with a re-entry (three fields; it removes passwords for good, like an export).
Only when no writable entry is open (`409 ROTATION_OPEN` with `open`); then the re-entry (`401 WRONG_MASTER`,
`401 WRONG_KEY_FILE`, `400 KEY_FILE_REQUIRED`). Removes the previous passwords of every
entry from before the re-key (their secret records deleted), the check marks, and the rotation list from the
state, in one transaction; the keyring keeps only the keys a current password still needs. Irreversible: the
frontend asks first. → `200 {"previousRemoved": 9, "stillOld": 1, "keysKept": 0}`: `stillOld` entries still use
a password set before the re-key; `keysKept` keys stay in the keyring because a current password needs them
(the former data key, or a key of a token made outside the vault).

### `GET /api/vault/backups` – copies that open with an earlier master passphrase
Vault must be unlocked. → `200 {"files": ["/…/backups/vault-20261201T101500Z.db"]}`: the
backups of the open vault in `backups/` that exist. Each opens with the master passphrase
(and key file) the vault had when it was made, and gives everything in it. The frontend lists
them in *Security* and right after a change of the master or the key file, and says that
moving them away does not close a leak (other copies may exist; only a new data key does).
· `423` locked.

### `POST /api/vault/backups/trash` – move such copies to the trash folder
Vault must be unlocked. JSON `{"files": ["…", …]}`, each one a path from
`GET /api/vault/backups` (anything else, or an empty list, is a `400` and nothing is moved).
Each file is moved into `<vault folder>/.trash/` (a counter if the name exists there); nothing
is deleted. Also on a read-only vault: it does not write the vault. → `200 {"trashed": ["…"]}`
· `400` · `423`.

### Vaults

Each vault is one file `<name>.db` in the vault directory (default
`~/.hatchlock/`), with its own master passphrase and optional key file.
The app has exactly one vault open at a time. Names are 1–40 characters from
`a-z`, `0-9`, `-` and `_`, and start with a letter or digit. The first vault
is called `vault`.

#### `GET /api/vaults`
```json
{ "current": "vault",
  "vaults": [ { "name": "vault" }, { "name": "work" } ],
  "directory": "/Users/alice/.hatchlock",
  "conflictCopies": [ { "file": "vault (conflicted copy 2026-12-24).db", "vault": "vault" } ] }
```
`vaults` lists every existing vault in the directory, sorted by name. The
current vault is included even if it has not been created yet.
`conflictCopies` lists the other `.db` files of the directory (file names,
sorted; not hidden files, not subfolders): their names are no vault names, so
they are typically copies a sync service made (DESIGN.md 9.4). `vault` is the
vault whose name the file name starts with, or `null`. Listing opens nothing;
no endpoint changes their content. `POST /api/vault/merge` merges one into the open
vault; `hatch vaults restore <file> <name>` takes one in as a new vault.

#### `POST /api/vault/merge` – merge a conflict copy into the open vault
Body `{ "file": "vault (conflicted copy 2026-12-24).db" }`: a file name of
`conflictCopies`, nothing else (no path). The vault must be unlocked and writable.
The file is copied into a private temporary file and verified with the vault's
key (DESIGN.md 9.21); it is never changed. Every version of every entry is kept
(see "Conflict copies"); unlock methods are never taken from the copy. One
transaction: a refusal writes nothing.
→ `200 { "changed": true, "added": 1, "updated": 2, "removed": 0, "copies": ["<id>"], "heldSlots": 0, "settings": [], "sha256": "<64 hex digits>" }`
(`changed` false: the vault held everything already and nothing was written;
`added`, `updated`, `removed`: entries; `copies`: the conflict copies made;
`heldSlots`: unlock methods that differ and were not taken over; `settings`:
`cardNumberHint` or `browserAccess` where the copy's value was taken; `sha256`: the
hash of the file that was merged, for `POST /api/vault/merge/trash`)
· `400 VALUE_REQUIRED` (`what: "file"`) not a listed copy
· `400` not a vault file of this format · `409 MERGE_REFUSED` (`problem`)
· `409 MEMORY_LOW` (too little free memory for this copy right now)
· `409 VAULT_READ_ONLY` · `423`.

#### `POST /api/vault/merge/trash` – move a merged conflict copy into the trash folder
Body `{ "file": "vault (conflicted copy 2026-12-24).db", "sha256": "<64 hex digits>" }`: a file name of
`conflictCopies`, as for the merge, and the `sha256` its merge answered. The file is moved to `.trash/` of the
vault folder; nothing is deleted. A file that a sync service replaced since the merge holds changes that were
not merged: it stays where it is.
→ `200 { "trashedTo": "/…/.trash/vault (conflicted copy 2026-12-24).db" }`
· `400 VALUE_REQUIRED` (`what`: `file` or `sha256`) · `409 VAULT_IN_USE` an instance has the file open
· `409 COPY_CHANGED` it is not the file that was merged · `409 COPY_UNFINISHED` a `-journal` file of an
interrupted change lies next to it · `409 UNFINISHED_TRANSACTION` the file is a vault of the folder under
another name, and that vault has one · `423`.

### Folder sync

How far the sync is: `sync` in `GET /api/state`. The endpoints below need an unlocked vault (`423` otherwise). The folder may
be a dead network share, so no request waits longer than about 6 seconds for it, and none keeps a lock waiting.

#### `GET /api/sync` – how this computer syncs the open vault
→ `200 { "folder": "/home/me/Dropbox", "exchange": "family", "label": "MacBook",
"devices": [{ "id": "3f9c01ab", "label": "MacBook", "added": "<ISO-8601>", "self": true, "heard": null, "file": null }], "vaultCopiedBy": null,
"otherKey": false, "pausing": [], "brought": [{ "at": "<ISO-8601>", "from": [{ "id": "a07e55d2", "label": "iMac" }], "added": 2, "updated": 1, "removed": 0, "copies": 0, "settings": [] }] }`
- `folder` (the sync folder), `exchange` (the vault's folder in it) and `label` (this computer's name) are `null` and
  `devices` is empty if this computer does not sync the vault.
- `devices`: the computers that sync the vault, without removed ones; `self` is this one. A label comes from the other computer.
  - `heard`: when it made the latest state that this vault holds of it, by its clock, but never later than it was merged here; `null` if that is not on
    record (never merged, a restored vault, a re-key) and for `self`. A computer in use makes one every day.
  - `file`: what the last sync of this unlock found under its name in the folder; `null` if none got so far, and for `self`. `TAKEN_IN` (its latest state, and the vault
    holds it), `WAITING` (not downloaded, being written, or not looked at yet), `MISSING` (not found), `OLDER`, `UNREADABLE` (damaged, no file of this app, or it
    cannot be read), `NOT_ITS_OWN` (the state of another computer), `OTHER_KEY` (seems to be made with a key that this vault never had, or that the user gave up), `FORMER_KEY` (with one that it had
    before: that computer seems not to have taken over the re-key yet), `NEWER_VERSION`, `IMPLAUSIBLE` (taken
    in, but its number cannot be right) or `REFUSED` (the vault cannot take it in). Anyone who can write the folder can put a file there: say "the file under its name".
- `otherKey`: files under other names seem to be made with a key that this vault never had, or that the user gave up, by their headers, which anyone can write.
- `pausing`: `[{ "id": "<32 hex digits>", "file": "a07e55d2.hlsync", "device": "a07e55d2" }]`, at most 16 files with a key that this vault never had: another
  computer may have re-keyed the vault, or someone who can write the folder made them. While there is one (`problem` `OTHER_KEY`), nothing of the other
  computers is merged; changes made here still go into the folder. Only the user ends it, for each file, also if the file is gone by now. `device`: the
  computer whose name the file has, `null` for any other name; it says nothing about who made it.
- `brought`: the last 20 syncs since the unlock that took something in, the latest first, kept in memory only; one that was interrupted or ended with an unexpected error
  may be missing. `from`: the computers whose files were merged, not
  necessarily those that changed something; `label` is `null` if it is not known any more, and the list may be empty.
- `vaultCopiedBy`: `ICLOUD`, `DROPBOX`, `ONEDRIVE`, `SYNCTHING`, `CLOUD_STORAGE` or `NETWORK` if the folder of the vault file
  **itself** seems to be copied to other computers, else `null`. A reason to warn, also without sync: only the sync folder may be.

Each call costs memory that is not freed: ask when a dialog opens, after a change, or once after a sync that the user asked for, never regularly. It counts as
activity, so a page that asked by itself would put the automatic lock off.
· `500 VAULT_STORAGE` this computer's sync files cannot be read.

#### `POST /api/sync` – sync the open vault through a folder
Body `{ "folder": "/home/me/Dropbox", "exchange": "family", "label": "MacBook" }`: the full path of a folder that a sync service
or a mounted share takes to the other computers, the name of the vault's folder in it (as a vault name; made if it is
missing) and a name for this computer (1 to 48 bytes). For a vault that syncs already, it moves the sync
to this folder; sent again for the same folder and name it changes nothing, the label included, unless the sync there is
paused with `REMOVED`, `LEAVING` or `SPLIT`. Every other set-up takes one of the 32 places for computers that a vault ever has.
→ `204`; the first sync follows in the background.
· `400 VALUE_REQUIRED` (`what`: `folder` or `exchange`) · `400 VAULT_NAME_INVALID` the exchange name
· `400 SYNC_FOLDER_INVALID` not a full path, or a network address (`\\host\share`, `//host/…`), which is never opened
· `409 SYNC_SETUP_REFUSED` with `problem`: `LABEL` (empty or too long), `FOLDER` (missing or unreadable), `NO_ANSWER` (within
6 seconds), `BUSY` (three folders are still being waited for), `VAULT_IN_FOLDER` (the vault or this computer's sync files lie in it, or it
among those), `EXCHANGE` (the vault's folder cannot be made or used), `EXCHANGE_TAKEN` (it holds another synced vault),
`REGISTRY_FULL`, `NO_ROOM`, `DAMAGED_STATE`
· `409 VAULT_READ_ONLY` · `423`, or `409 VAULT_STATE` if it is unlocked again: the vault was locked, switched or set up
elsewhere meanwhile, and nothing was set up.

#### `POST /api/sync/now` – sync now
No body. Starts a sync in the background, also if an earlier failure would make the next one wait; `GET /api/state` says how it goes.
At most 6 times within an hour, since each may cost memory that is not freed; further requests are answered the same and change nothing.
While an earlier sync still waits for a folder that does not answer, also one that was left since, nothing else syncs until the
folder answers or the app is started again.
→ `204` · `409 SYNC_OFF` this computer does not sync the vault.

#### `POST /api/sync/ignore` – let the sync go on without a file that pauses it
Body `{ "id": "<id from pausing>" }`. The file is ignored as long as its content stays the same; any other content with an unknown key pauses the
sync again. Ask first: after a re-key elsewhere, whoever has the former key could slip changes into this vault.
→ `200 { "result": "DONE" | "GONE" | "RUNNING" }`; then load `GET /api/sync` again.
- `DONE`: this file does not pause the sync any more; another one may, also one of the same name.
- `GONE`: the last sync did not find it under this `id`: nothing changed.
- `RUNNING`: no result within 3 seconds. The next sync that gets to look into the folder does it, unless the vault is locked before. Also while the folder cannot be opened.

· `409 SYNC_OFF` · `423`.

#### `POST /api/sync/rekey/preview` – look at another computer's re-key
For a vault that `pausing` holds up because another computer re-keyed it. Changes nothing. Secret frame with 4 fields:
1. the name of the file to try, or empty. Name it after `NAME_A_FILE` or `NOT_ALL_TRIED`, and for a re-key that the user decided against here,
2. the key file text of the **other** master passphrase, or empty (then the one given at the start with `--keyfile`, if any),
3. the key file text of **this** vault's master passphrase, or empty (the same),
4. the master passphrase that was chosen at the re-key.

→ `200 { "result": "FOUND", "job": "<32 hex digits>", "found": { … }, "taken": null }`. Names and times in it are what the file says; nobody vouches for them:
- `id`: for `take` and `keep`, until one of them succeeded, the next preview, a lock, or another vault. After a wrong passphrase it can be used again.
- `file`, `device` (`null` if unnamed; the computer that made the file, which need not be the one that re-keyed), `publishedAt`, `rekeyedAt`, `needsKeyFile`, `recoveryCode`, `slots`: as in
  `SYNC_JOIN_CHOICE`.
- `concurrent`: this computer re-keyed the vault as well, so one of the two has to be given up: offer both `take` and `keep`.
- `givenUp`: the user decided against this very one before, or this computer left it for another one.
- `formerUnknown`: this computer cannot rule out that the passphrase is a former one. Whoever knows the former secrets can make such a file. So **ask** whether it is
  really the one chosen at the re-key.
- `fromRemoved`: another file says that the computer that made it was removed from the sync. `thisComputerRemoved`: this computer was: it can take the vault over, but does not sync.
- `added`, `copies`, `deletedHere`: how many entries only this computer has (they are added); differ, or were deleted there (this computer's version is
  added as a copy); were deleted here and come back.
- `unopened`, `unread`, `tooMany`: as in `SYNC_JOIN_CHOICE`: one of those may be a later re-key.
- `earlier`: files of this computer with changes that this vault does not hold, as after a restored backup: they are left out.

→ `202 { "result": "RUNNING", "job": "…", … }` after about 4 seconds: ask `GET /api/sync/rekey/<job>`. A lock ends it, unless a `take` or `keep` is already writing (see there). If the folder never answers, no other one can start until the
app is started again.
· `409 SYNC_REKEY_REFUSED` with `problem`: `FORMER_MASTER` (the passphrase is one from before the re-key: a mistake, or a forged file), `FORMER_KEY_FILE_NEEDED`
(field 3 is missing or wrong), `WAITING_MASTER` (`GET /api/sync/slots` holds a master passphrase that has to be decided about first), `NOT_THIS_VAULT`,
`TOO_FAR_BEHIND` (join again), `CHANGED_MEANWHILE`. `file`: which one, or `null`; `partly`: other files were not tried
· `409 SYNC_SETUP_REFUSED` with `EXCHANGE`, `BUSY`, `REMOVED`, `NO_SNAPSHOT`, `NOT_DOWNLOADED`, `DAMAGED_SNAPSHOT`, `NAME_A_FILE` or `NOT_ALL_TRIED`, as for a join
· `401 WRONG_MASTER` / `WRONG_KEY_FILE` · `400 KEY_FILE_REQUIRED`, all three with `of`: `rekey` · `400 VALUE_REQUIRED` · `409 SYNC_OFF` / `SYNC_REKEY_RUNNING` / `KDF_MEMORY_LOW` / `MEMORY_LOW` / `VAULT_READ_ONLY`
· `423`, or `409 VAULT_STATE`: it was locked meanwhile · `500 VAULT_STORAGE`

#### `POST /api/sync/rekey/take` – take it over
Secret frame with 6 fields: a re-entry (three fields) with the master passphrase that this vault has, since the vault gets another key as by a re-key; the `id` of the preview; then
fields 2 and 4 of the preview. The vault becomes that of the other computer: its keys, master passphrase, recovery code,
unlock methods and settings. What only this computer has is added for review. It stays unlocked, a backup is not made, and the sync goes on.
→ `200 { "result": "TAKEN", "job": "…", "found": null, "taken": { "added": ["<id>"], "copies": ["<id>"], "deletedHere": ["<id>"], "notAdded": ["<id>"], "droppedSlots": [ … ],
"rotationList": true, "earlier": [] } }`: the ids of the entries (`notAdded`: the other vault had such a copy already); `droppedSlots`: what opens this vault no more;
`rotationList` `false`: the added entries are on no rotation list, so say that their passwords have to be changed. `202`: as above.
· `taken` is `null` if it was taken over, but this computer could not go on with it, or the app was locked right after: the vault is locked, and **opens only with the new master
passphrase**.
· the errors of the preview (`WRONG_MASTER` and the like without `of` are about the re-entry), `SYNC_REKEY_REFUSED` with `ANOTHER_SNAPSHOT` (the folder holds something else
by now, or there is a doubt that the preview did not tell: look again) or `GONE` (the `id` is not that of the last preview, or the app was locked since)
· `409 MERGE_REFUSED` (with `title` if an entry is in the way) · `500 VAULT_STORAGE`. No error has changed anything.

The same decision with the same `id` once more, while it runs or after it was carried out, gets the answer of the first one: a browser repeats a request by itself if its
connection was cut.

#### `POST /api/sync/rekey/keep` – keep this computer's own one
The frame of `take`, with the re-entry, since somebody at an open app could otherwise end the pause that a real re-key causes; after a preview with `concurrent` or `givenUp`. The vault does not change; the other re-key pauses the sync no more. **The other computer has to take
this one over**, or the two do not sync. → `200 { "result": "KEPT", … }`; the errors of `take`.

#### `GET /api/sync/rekey/<job>` – what became of one of the three
→ `RUNNING`, or what the request would have answered, also as an error, until the next one starts. After a lock, or in another vault, a preview answers `409 VAULT_STATE` at once. A
`take` or `keep` stays `RUNNING` until it has ended, which does not mean that it will still happen: one that was already writing ends as `TAKEN` with `taken` `null`, or as `KEPT`, any other
as `409 VAULT_STATE`. If the folder never answers, that lasts until the app is started again. `404`: not the last one. Does not count as activity for the auto-lock.

#### `POST /api/sync/leave` – stop syncing on this computer
Body `{ "tellOthers": true }`: brings the last changes to the others, marks this computer as removed for them, then forgets the folder. `false`
stops at once and publishes nothing more, for a folder that is gone or does not answer: the others may miss the last changes,
and keep this computer in their lists. The vault and the files in the folder stay. There is no default (`400`). Changes of
unlock methods from other computers that wait for a confirmation are dropped.
→ `200 { "result": "LEFT" | "FAILED" | "RUNNING" }`
- `LEFT`: this computer does not sync the vault (also if it did not before).
- `FAILED`: it still does; `sync.problem` in `GET /api/state` says why. Repeat it, or use `false`; after 6 failures within an hour it is not tried again
  until a sync went well; `false` always works.
- `RUNNING`: no result within 3 seconds. It goes on: `sync` becomes `null`, or gets a `problem`.

· `423`, or `409 VAULT_STATE` if it is unlocked again: the vault was locked meanwhile · `500 VAULT_STORAGE` nothing has changed.

#### `POST /api/sync/devices/remove` – remove another computer from the sync
Secret frame with 5 fields: a re-entry (three fields), the `id` from `GET /api/sync`, and empty or `anyway`. For good: that computer stops syncing once it
hears of it, its vault stays on it, and its files are ignored by all others; it can only be set up again as a new one. Changes made there
that are not taken in yet are only there, and lost if that computer is gone: say so. **It still opens every copy it has and could write under another id**: if someone else may use it,
the vault has to be re-keyed. Its file stays in the folder.
→ `204`; the others hear of it with the next sync, which follows by itself.
· `409 SYNC_DEVICE_REFUSED` with `problem`: `NOT_SYNCED` (the last sync did not find the file of that computer, or could not take it in, so its last changes
may be missing here: try again after a sync, or repeat with `anyway`), `GONE` (no other computer has this id, or not any more), `REMOVED` / `LEAVING` (about this computer itself), `REMOVED_FULL`
(the vault has no room to record one more removed unlock method, which has to be done first)
· `401 WRONG_MASTER` / `WRONG_KEY_FILE` · `400 KEY_FILE_REQUIRED` / `MALFORMED_REQUEST` · `409 SYNC_OFF` / `VAULT_READ_ONLY` / `MERGE_REFUSED` · `423` · `500 VAULT_STORAGE`

#### `POST /api/sync/join` – add a synced vault to this computer
Makes a new vault from the files that other computers put into a sync folder, syncs it through that folder, and opens it: it is then the
current vault, unlocked, and the former one is locked. Needs no open vault. Secret frame with 7 fields:
1. the name of the new vault (that of the current one if that is not created yet),
2. the full path of the vault's folder **inside** the sync folder (e.g. `/home/me/Dropbox/family`),
3. the name of one file in it, or empty,
4. the `epoch` that the user chose, or empty,
5. a name for this computer (1 to 48 bytes),
6. the key file text, or empty (then the one given at the start with `--keyfile`, if any),
7. the master passphrase of the synced vault.

→ `200 { "result": "JOINED", "device": "MacBook", "publishedAt": "<ISO-8601>", "removed": false }`: the vault started from the state that this
computer (`null` if unnamed) had put into the folder then; newer changes follow in the background. `removed`: another file says
that this computer was removed from the sync.
→ `202 { "result": "RUNNING", … }` after about 4 seconds. The join goes on, and **may open the new vault later**, so a page must not let the
user type into the present one meanwhile; ask `GET /api/sync/join`. A lock, quitting, or opening, creating, unlocking or recovering another vault
ends it. If the folder never answers, no other join can start until the app is started again.
· `409 SYNC_JOIN_CHOICE`: nothing was created, and the user has to choose, since the folder holds more than one state or files that could not
be looked at. Repeat the request with the `epoch` **and** the `file` of the choice. Everything in it is what the files say; nobody vouches for it.
  - `choices`: `{ "epoch", "file", "device", "publishedAt", "needsKeyFile", "recoveryCode", "slots", "removed", "others" }`: a state that
    the passphrase opens, with its unlock methods (`slots` as in `GET /api/slots`, `recoveryCode` as in `GET /api/state` or `null`). `others`: by
    epoch, what each other choice is to this one, e.g. `FORMER`: this one replaced it (a re-key); `OTHER_VAULT`.
  - `unopened`: `{ "epoch", "files", "former" }`: states that the passphrase does not open; `former`: a choice says it replaced this one.
  - `unread`: files that are not downloaded, being written or damaged. `tooMany`: there are more files than were looked at.

· `409 SYNC_SETUP_REFUSED` with a `problem` of `POST /api/sync` (`EXCHANGE`: the vault's folder is missing or cannot be read) or `NO_SNAPSHOT` (no synced vault in the folder), `NOT_DOWNLOADED`,
`DAMAGED_SNAPSHOT`, `NAME_A_FILE` (no file was tried: name one), `NOT_ALL_TRIED` (none opened, but not all were tried: wrong passphrase, missing key
file, a file not downloaded yet, or name one)
· `401 WRONG_MASTER` / `WRONG_KEY_FILE` · `400 KEY_FILE_REQUIRED` · `400 VALUE_REQUIRED` · `400 VAULT_NAME_INVALID` (the new name, or the folder's) / `VAULT_NAME_OF_COPY`
· `400 SYNC_FOLDER_INVALID` · `409 VAULT_EXISTS` / `VAULT_IN_USE` · `409 KDF_MEMORY_LOW` · `409 SYNC_JOINING` another join runs
· `409 VAULT_STATE` the app was locked or another vault opened meanwhile; mostly nothing was created, but a lock at the very end finds the new vault there, locked · `409 VAULT_TOO_NEW` / `MEMORY_LOW` / `VAULT_READ_ONLY`
the vault cannot be opened by this version or right now · `500 VAULT_STORAGE` a file on this computer cannot be written, or an
earlier vault of this name left a `-journal` file: another name helps · `400 KEY_FILE_INVALID` / `KEY_FILE_UNREADABLE`.

#### `GET /api/sync/join` – what became of the last join
→ `200 { "result": "NONE" | "RUNNING" | "JOINED", … }`, or the error that `POST /api/sync/join` would have answered. An outcome can be asked for
until the next join starts; `JOINED` and `SYNC_JOIN_CHOICE` only until the app is locked. Does not count as activity for the auto-lock, which ends a join that waits for its folder.
`423 RECOVERING` in that state. `NONE` after `RUNNING` means that the app was locked, also if the join still waits for its folder: it opens
nothing any more, so ask `GET /api/state`. Until the folder answers, another join cannot start (`SYNC_JOINING`), and its vault's name stays taken.

#### `GET /api/sync/new-devices` – computers that the user has not seen yet
→ `200 [{ "id": "a07e55d2", "label": "iMac", "added": "<ISO-8601>", "removed": null }]`: the other computers in the vault's list that
nobody confirmed on this computer yet; after a join all of them. `removed`: when it was removed from the sync, with `label` and `added` `null`: what it
changed before was taken in. Those removed before the sync was set up here, or set up here again, are not listed. All of it is what the other computers wrote. Ask when `slotNews` changes.
A help to notice a stranger, not a proof that there is none: whoever has the vault's key can also write in the name of a known computer.
· `409 SYNC_OFF` · `500 VAULT_STORAGE` this computer's sync files cannot be read.

#### `POST /api/sync/new-devices/seen` – the user knows them
Body `{ "ids": ["a07e55d2"] }`: those that the user was shown and confirmed. Only this computer remembers it; the vault does not change, and
nothing is allowed by it. Ids that the vault does not name are ignored.
→ `204` · `409 SYNC_OFF` · `500 VAULT_STORAGE` it could not be recorded: they are still announced.

#### Unlock methods from other computers
A master passphrase, recovery code, passkey or device that another computer added or removed is never applied here by itself: it waits
until the user of this computer says so. *No* is no request: the change goes on waiting. What is shown comes from the other computer's file, and whoever
has the vault's key can write that, so ask "Was this you?" and never decide by it.

#### `GET /api/sync/slots` – what waits
→ `200 [{ "token": "<64 hex digits>", "slot": { … }, "added": true, "from": [{ "device": "3f9c01ab", "label": "MacBook",
"at": "<ISO-8601>" }], "needsKeyFile": false, "dropsKeyFile": false, "conflict": false, "possible": true }]`
- `token`: names this very change, and the master passphrase or recovery code of this vault that it would replace: if either is another one
  by the time of the request, that is refused (`GONE`); `slot` as in `GET /api/slots`; `added`: added there, else removed there and still in this vault.
- `from`: the computers that brought it, `label` and `at` (when they published it) `null` if unknown; empty if nobody knows any more.
- `needsKeyFile`: a new master passphrase that needs its key file. `dropsKeyFile`: one that needs none, while this vault's does: **say so**.
- `conflict`: a new master passphrase or recovery code, while this vault has its own that no computer replaced: the user may also keep the own one.
- `possible`: whether it can be taken over; not e.g. the mere removal of the master passphrase, or a method that this version does not know.

Ask when `slotNews` changes. · `409 SYNC_OFF` · `500 VAULT_STORAGE` this computer's sync files cannot be read.

#### `POST /api/sync/slots/master` – take a new master passphrase over
Secret frame with 3 fields: (1) the `token`, (2) the key file text, or empty (then the one given at the start with `--keyfile`, if any), (3) the
**new** master passphrase, as set on the other computer. From then on it opens the vault here, and the former one does not, so
no re-entry of the former one is asked for: it may be forgotten.
→ `204` · `401 WRONG_MASTER` / `WRONG_KEY_FILE` · `400 KEY_FILE_REQUIRED`

#### `POST /api/sync/slots/confirm` – take any other change over
Secret frame with 4 fields: a re-entry (three fields), with the master passphrase that this vault has, then the `token`. → `204`

#### `POST /api/sync/slots/keep` – keep the own one in a `conflict`
The same frame. The other one is recorded as removed, about which its computer then asks its user. → `204`

All three: `400 MALFORMED_REQUEST` for a `token` of the wrong kind (a new master passphrase goes to `/master`, and nothing else does) · `409 SYNC_OFF` · `409 SLOT_CHANGE_REFUSED`
with `problem`: `GONE` (it does not wait any more, or another one took its place: load the list again), `NOT_POSSIBLE` (`possible` is
false, or for `/keep` `conflict` is), `REMOVED_FULL` (no room to record one more removed method), `REMOVED` / `LEAVING` (this computer was
removed from the sync, or is leaving it: then nothing in the list can be decided, whatever `possible` says) · `409 VAULT_READ_ONLY` / `MEMORY_LOW` /
`MERGE_REFUSED` (the vault could not be brought up to date) · `423`, or `409 VAULT_STATE`: it was locked meanwhile · `500 VAULT_STORAGE`. No refusal changes an unlock method; after
`VAULT_STORAGE` load the list again.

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

#### `POST /api/vaults/rename`
Body `{ "from": "work", "to": "job" }`. → `204`
· `400` invalid name · `404 NO_SUCH_VAULT` · `409 VAULT_EXISTS` / `VAULT_IN_USE`
/ `UNFINISHED_TRANSACTION`.
Renaming the current vault locks it first; it stays the current vault under
the new name.

#### `POST /api/vaults/delete`
Body `{ "name": "old" }`. Not allowed for the current vault (`409 CURRENT_VAULT`).
Moves the file into the `.trash` folder of the vault directory instead of
erasing it. → `200 { "trashedTo": "/…/.trash/old-20261201T101500Z.db" }`
· `404 NO_SUCH_VAULT` · `409 VAULT_IN_USE` / `UNFINISHED_TRANSACTION`.

#### `POST /api/vaults/backup`
Body `{ "name": "work" }` (any vault, including the current one, in any state).
Writes a consistent copy into `<vault directory>/backups/` (folder `700`, file `600`).
A second backup within the same second gets a counter (`work-20261201T101500Z-2.db`);
nothing is overwritten.
→ `200 { "file": "/…/backups/work-20261201T101500Z.db" }` · `400` invalid name ·
`404 NO_SUCH_VAULT`. A backup is written with SQLite's `VACUUM INTO` (a
consistent snapshot in one read transaction) and works while another
instance has the vault open, so there is no `409`.

### `POST /api/lock` → `204`
### `POST /api/ping` → `204` (keep-alive; counts as activity, no body)
### `POST /api/quit` → `204`, then the server stops. The frontend shows a "closed" screen for a few seconds, then leaves for `about:blank`.

### `GET /api/entries` → `200 [Entry, …]` sorted by site, then username

### `POST /api/entries` – new entry with a generated password
Body: `{ "site", "url", "username", "notes", "policy": Policy }` → `201 Entry`

### `POST /api/entries/stored` – new entry with an existing password
Body: secret frame with two fields: (1) JSON `{ "site", "url", "username", "notes" }`,
(2) the password (UTF-8, 1–4096 characters). → `201 Entry` (kind `STORED`).

### `PUT /api/entries/{id}/password` – change a stored password
Only for `STORED` entries. Body: the new password as raw UTF-8 bytes
(`application/octet-stream`). The previous one moves into the history.
→ `200 Entry` · `400` empty, longer than 4096 characters or not valid UTF-8 ·
`404` · `409` the entry is `GENERATED` (use rotate).

### Import

#### `POST /api/import/csv?mode=preview` and `?mode=import`
Body: the file as raw bytes (`application/octet-stream`, at most 5 MiB, or 16 MiB for a ZIP archive, or for this
app's own complete export, recognised by its field `hatchlock-kind`, 16 MiB of entries plus 48 MiB of attachments): a CSV export, a JSON export
(Bitwarden's unencrypted JSON, or this app's complete export, `POST /api/export/json`), a Proton Pass ZIP archive
or a 1Password 1PUX file, recognised by the content (a JSON file starts with `{`, a ZIP archive with `PK`; a 1PUX
file has `export.data`). JSON: see "JSON import" below; the rest of this section describes
CSV, and the query, the duplicate rule, the responses and the one transaction are the same for both.
Optional query `duplicates=skip` (default) or `duplicates=add`. A login is a
duplicate (`"duplicate": true` in the preview) if the vault already has an
entry
- with the same site and username (trimmed, case-insensitive), or
- with the same username, whose site or URL host equals the host of the
  login's URL (case-insensitive, without a leading `www.`), e.g. an entry
  "GitHub" with URL `https://github.com` for an imported login with URL
  `https://www.github.com/login`.

Two equal rows of the same file are not duplicates of each other. The import
applies the same rule again in its transaction. A row with more fields than
the header (e.g. an unquoted separator inside a value) is skipped with a
warning; a row with fewer fields is imported with the missing fields empty,
also with a warning. A semicolon-separated file is always reported as
`"Generic CSV"`. `mode` is required; any other query parameter is a `400`.
`count` is the number of importable logins, duplicates included; `skipped`
counts rows that are not logins or have no password; `imported` =
`count − duplicatesSkipped`.
- `preview` → `200 { "format": "Bitwarden", "count": 42, "duplicates": 3,
  "skipped": 1, "warnings": ["Line 7: …"], "warningDetails": [ { "reason": "ROW_NO_PASSWORD", "data": { "line": 7 },
  "message": "Line 7: …" } ], "notImported": [ { "what": "Custom fields (column fields)", "count": 5, "unit": "row",
  "reason": "LOST_CUSTOM_FIELDS", "data": { "column": "fields" } } ], "items": [ { "site", "username", "url",
  "duplicate": false, "kind": "login" } ] }` (`kind`: always `login` for CSV; the entry kind for JSON).
  Contains no passwords. Nothing is stored. `warnings` are the English texts, `warningDetails` the same
  warnings with their codes (see "Message codes").
- `notImported`: what the file holds that the import does not take over, per kind of data, with the
  number of rows (`unit` `row`, CSV) or items (`item`, JSON) that hold it; only rows or items with a
  non-empty value count; empty if nothing is lost. `what` never contains a value of the file: for a CSV
  column it names the column by its header, e.g. `Column "Folder"` or `Creation and change times
  (columns createTime, modifyTime)`. In this order: skipped rows or items by reason (`Secure notes (not a
  login)`, `Cards (not a login)`, `Archived items`, `Rows without a password`, `Items in the Bitwarden
  trash`, …), then columns the import does not read, then values left out or shortened (`One-time codes
  that are not valid`, `Attachments (not part of an export file)`, `Passkeys`, `Creation and change
  dates`, `Text shortened to fit the vault (…)`, …). `reason` and `data` give the same with a `LOST_…` code.
- `import` → `200 { "imported": 39, "duplicatesSkipped": 3, "skipped": 1, "warnings": [...], "warningDetails": [...],
  "generated": 0 }`.
  All in one transaction. `generated`: of the imported entries, those restored
  as generated entries (below).

What a CSV export brings besides name, website, username, password, notes and one-time code: Bitwarden's
`folder` becomes a tag, `favorite` the favourite flag and `reprompt` 1 the re-prompt flag; 1Password's
`Tags` (separated by commas, semicolons or line breaks) become tags and `Favorite` the favourite flag;
Proton Pass's `vault` becomes a tag. Tags follow the rules of a tag (no comma, at most 50 characters, at
most 20 per entry). Not read, and named in `notImported` when a row has a value there: Bitwarden's custom
fields (`fields`, except the token below), Proton Pass's `autofillUrls`, `createTime` and `modifyTime`,
Firefox's `httpRealm`, `formActionOrigin` and times (its `guid` is ignored), and every column of a
generic CSV, or any extra column of a known format, that the import does not use.

A Bitwarden row whose `fields` column has the line
`hatchlock-token: spm1:…` (written by the export, below) becomes a `GENERATED`
entry with that token if the vault has the token's key (its own token, or the
salt and parameters of an earlier import) and the token derives exactly the
row's password; otherwise the row's password is saved (`STORED`) as for any
other row. An unreadable token is a warning, never an error. In practice this
restores generated entries when an export goes back into the same vault.
→ `400` unreadable CSV or unknown format (message with line number, never
with secrets) · `409 MEMORY_LOW` the heap check before parsing refused · `413` too large · `423` locked.

#### JSON import
A Bitwarden JSON export (`format` `"Bitwarden JSON"`) or this app's complete export (`"Hatchlock (complete
export)"`). Every item becomes an entry of a kind of format 7 with new ids, never with `ext` or `crit`:
- type 1 login → `login` (username, every `login.uris[].uri`, password, `passwordHistory` as previous
  passwords, the newest five; `login.totp`, an `otpauth://totp/` URI or a bare base32 key, as a one-time
  code field). A login without a password becomes `other` (format 7 has no login without one).
- type 2 secure note → `note`; type 3 card → `card` (holder, number, expiry `YYYY-MM` from `expMonth` and
  `expYear`, security code, brand, with their roles); type 4 identity → `identity` (name, e-mail, phone,
  address, company, passport number with roles; social security and licence number hidden; username as
  text); type 5 SSH key → `other` (private key hidden, public key and fingerprint as text); type 6 bank
  account → `other` (account and routing number, IBAN and PIN hidden, the rest as text); type 7 driver's
  licence and type 8 passport → `identity` (name, date of birth and document number with their roles, other
  numbers hidden, dates as dates where they are dates).
- custom fields: text and hidden as such, boolean and linked as text. Values longer than a field may hold
  are split into several hidden fields, notes longer than 4 000 characters go into hidden fields (or the
  secret body of a note): nothing is cut.
- the folder and the collections → tags; `favorite`; `reprompt` 1 → re-prompt.
- this app's custom fields `hatchlock-token` (the rule above), `hatchlock-tags`, `hatchlock-expires`,
  `hatchlock-kind`, `hatchlock-urls` and `hatchlock-fields` (order, kinds, labels and roles of the fields)
  give back the entry exactly as exported.

Skipped, with a warning in the preview (never a value): items in the Bitwarden trash, item types this
version does not know, invalid one-time codes (the field), attachments and passkeys (named), and an item
that would break a rule of the vault (e.g. the byte limit of an entry), so that the import never fails after
the preview. An account-restricted encrypted Bitwarden export (`"encrypted": true` without
`"passwordProtected"`) → `400` with a message to export again password-protected or unencrypted; a
password-protected one sent here → `400` (use `/api/import/encrypted`). Malformed JSON, nesting deeper than
8 levels, a key twice in one object → `400`.

#### Proton Pass export
A Proton Pass export (`format` `"Proton Pass (JSON)"`): the ZIP archive Proton Pass writes (`Proton
Pass/data.json`, stored or deflated; attachments under `Proton Pass/files/` are not read), or that JSON on its
own. The encrypted export (the archive with `Proton Pass/data.pgp`, or an older single `.pgp` file) goes to
`/api/import/encrypted`. Mapping: `login` → `login` (`itemUsername`, else `itemEmail`; the e-mail as a text field
when there are both; `autofillUrls`, else `urls`; `totpUri` as a one-time code; without a password `other`);
`note` → `note`; `alias` → `note` with the alias address as a text field; `creditCard` → `card` (holder, number,
expiry, security code, PIN, brand, with their roles); `identity` → `identity` (name, e-mail, phone, birth date,
address, company, passport number with roles; every other value a field, social security and licence numbers
hidden); `sshKey`, `wifi`, `custom` → `other`. Custom fields (`extraFields`, section fields as "section:
field"): text, hidden, totp, timestamp (a date). The vault name and the folder become tags, `pinned` the
favourite flag. Skipped or not taken over, and named in `notImported`: items in the Proton Pass trash
(`state` 2), unknown item types, passkeys, attachments, autofill modes, creation and change times, alias
settings. Limits: the archive at most 16 MiB and 10 000 entries, the JSON at most 16 MiB (its declared size is
checked before it is inflated, and inflating stops at it), ZIP64, split and encrypted ZIP archives refused,
nesting at most 14 levels.

#### 1Password export (1PUX)
A 1Password export in the 1PUX format (`format` `"1Password (1PUX)"`): a ZIP archive with `export.attributes`,
`export.data` (the JSON: `accounts` → `vaults` → `items`) and the attachments under `files/`, each named by its
`documentId`, underscores and the file name. 1Password documents the format only in outline; the reader follows its
support page and the open-source importers of Bitwarden and KeePassXC. Mapping by `categoryUuid`:
- `001` Login and `005` Password → `login` (the `loginFields` designated username and password, or
  `details.password`; other form fields as text, hidden for a password field); without a password → `other`.
- `002` Credit Card → `card` (holder, number, expiry from `monthYear`, CVV, PIN, type as the brand, with roles);
  `003` Secure Note → `note` (the text as the secret body); `004` Identity → `identity` (first name, initial and
  last name together as the name, e-mail, default phone, birth date, address, company with roles); `103` Driver
  License, `106` Passport → `identity` (name, birth date, address, the number hidden with the role
  `id.document`); `108` Social Security Number → `identity` (name, the number hidden).
- every other category (`006` Document, `100` Software License, `101` Bank Account, `102` Database, `104`
  Outdoor License, `105` Membership, `107` Reward Program, `109` Wireless Router, `110` Server, `111` Email
  Account, `112` API Credential, `113` Medical Record, `114` SSH Key, `115` Crypto Wallet) → `other`; an unknown
  category → `other` with the warning `ITEM_UNKNOWN_CATEGORY`.
- section fields by the type of their value: `string`, `url`, `phone`, `menu`, `gender`, `reference`, `email`
  (the address; a provider as a second field), `address` (one text) → text; `concealed`, `creditCardNumber` →
  hidden, and also account and routing number, IBAN, licence key, membership number and document and licence
  numbers, which 1Password keeps as plain text; `totp` → one-time code; `date` (Unix time, the day in UTC) and `monthYear` (`YYYY-MM`) → date;
  `sshKey` → the private key hidden, public key, fingerprint and key type as text; `file` → an attachment; a
  string of an unknown type → hidden. A field of a section the user added is labelled "section: field".
- `passwordHistory` → previous passwords of a login, the newest five by `time`.
- attachments (`file` fields, and the file of a Document) → attachments of the entry, in the import's one
  transaction, as far as the limits allow: 1 MiB per file, 10 per entry, and the room left in the vault's 32 MiB
  (`VaultService.attachmentRoom` at the preview; the files of a duplicate the import skips are not read and use
  none of it; if the vault has filled up by the import, `400 ATTACHMENTS_FULL` and nothing is imported). Names are made valid for an attachment (reserved characters become
  `_`) and distinct (`a (2).txt`).
- the vault name and `overview.tags` → tags, an archived item (`state` `archived`) also the tag `archived`
  (`ITEM_ARCHIVED`); `favIndex` above 0 → favourite; `overview.url` and `overview.urls` → websites.

Skipped or not taken over, and named in `notImported`: items in the trash (`trashed` true, or `state`
`trashed` or `deleted`), passkeys, previous passwords beyond five or of an entry that is no login, attachments
beyond the limits or missing from the archive (`LOST_ATTACHMENT_FILES`), values of an unknown field type that are
no string, creation and change times. Not kept, as they hold nothing of the user's: the labels of websites,
1Password's password strength, icons, avatars and Watchtower settings. Limits: the archive at most 16 MiB and
10 000 entries, `export.data` at most 16 MiB (its declared size checked before it is inflated, inflating stops at
it), an attachment read only if its declared size is at most 1 MiB; every name in the archive is checked first,
and a name that is absolute or has a `..` part refuses the archive (`ZIP_INVALID` `path`); attachments are read
only from `files/` (one level), nothing is written to disk; nesting at most 16 levels.

#### `POST /api/import/encrypted?mode=preview` and `?mode=import` – encrypted export
(`POST /api/import/age` is the same.) Imports a file written by `POST /api/export/json-age`,
`POST /api/export/age` or `hatch export`, any CSV or JSON file encrypted with a passphrase by the `age` tool
(`age -p`), or a password-protected Bitwarden export. Body: secret frame with two fields:
1. the export passphrase or password (UTF-8, taken exactly as typed: not normalised,
   not trimmed, as age and Bitwarden do),
2. the file (at most 5 MiB of content; a Proton Pass export, the ZIP archive or a single `.pgp` file, at most
   16 MiB; this app's complete export 16 MiB of entries and 48 MiB of attachments, 64 MiB in all).

Query, preview, response and the import itself are those of
`POST /api/import/csv`: the server decrypts the file (scrypt, about 1.4 s; or Bitwarden's KDF),
then treats the content as a CSV or JSON file.

An **encrypted Proton Pass export** is an OpenPGP message encrypted with the passphrase (RFC 9580; Proton Pass
writes it with OpenPGP.js: SKESK version 4, iterated and salted S2K with SHA-256, AES-256, SEIPD version 1 with
MDC), read with Bouncy Castle's primitives. Accepted: armored (CRC-24 checked) or binary, SKESK version 4 (S2K
salted, iterated or Argon2) with SEIPD version 1 (MDC), or SKESK version 6 with SEIPD version 2 (AEAD: OCB, EAX,
GCM), never mixed (RFC 9580), AES only, one literal data packet, optionally compressed (ZIP, ZLIB; inflating stops
at 16 MiB, data after the compressed stream is refused). The cost a file can ask for is bounded: at most four
passphrase packets, at most one of them with Argon2, and Argon2 at most 256 MiB, 4 passes and parallelism 4
(`400 KDF_PARAMETER` otherwise; OpenPGP.js writes 64 MiB, 3, 4); iterated S2K is bounded by its encoding (65 MB of
hashing). Refused with `400`: data without integrity protection (SED), a message encrypted to a key, a signed
message, S2K without salt. A wrong passphrase is `401 WRONG_EXPORT_PASSPHRASE`; a message whose MDC or AEAD tag
does not match is `400` (damaged or altered), and nothing of it is read. Decrypted data is held in buffers of their
final size or wiped when they grow, and wiped after the import.

A **password-protected Bitwarden export** (`"encrypted": true, "passwordProtected": true`) is opened as
Bitwarden's clients write it: PBKDF2-HMAC-SHA-256 of the password with the UTF-8 of the `salt` string
(`kdfType` 0), or Argon2id with the SHA-256 of it (`kdfType` 1, `kdfMemory` in MiB); HKDF-Expand to an
encryption and a MAC key; `data` and `encKeyValidation_DO_NOT_EDIT` as EncStrings of type 2 (AES-256-CBC,
HMAC-SHA-256 over IV and ciphertext). Before the KDF runs, the server checks the structure and bounds every
parameter: PBKDF2 5 000 to 2 000 000 iterations; Argon2id 16 to 1 024 MiB (from the KDF memory pool shared
with the vault's Argon2id and scrypt), 2 to 10 iterations, parallelism 1 to 16 (`400` naming the parameter
otherwise). The MACs are compared in constant time before anything is decrypted: a wrong password is
`401 WRONG_EXPORT_PASSPHRASE`, a modified file `400`. Nothing decrypted is kept; preview and
import each decrypt again. Errors (`error` says what to do, never with
content):
- `401 WRONG_EXPORT_PASSPHRASE` – the passphrase does not open the file,
- `400 NOT_AN_AGE_FILE` – the field is not an age file,
- `400 AGE_UNSUPPORTED` – an age file this app does not open: ASCII armored,
  encrypted to a key (X25519, SSH, post-quantum) instead of a passphrase,
  another format version, or a work factor below 2^10,
- `400 AGE_WORK_FACTOR_TOO_HIGH` – scrypt work factor above 2^20 (1 GiB),
  which the app's fixed heap cannot run; the age tool accepts up to 2^22,
  so such a file can be decrypted with `age -d` and imported as CSV,
- `400 AGE_DAMAGED` – malformed, truncated or modified (header, header MAC,
  or a payload chunk failed its check),
- `400 AGE_TOO_LARGE` – more than 5 MiB of content,
- `400` an empty passphrase, a malformed frame or an unreadable CSV inside,
  `413` body too large, `423` locked.

The frontend recognises the file by its first bytes (`age-encryption.org/`, or a JSON object with
`"passwordProtected": true` in its first 4 KiB, compared on the bytes), asks for the passphrase and sends the same file and passphrase again for the
import; it drops both when the dialog closes.

### Export

Two contents, each encrypted (age) or plain:
- **complete** (recommended): every entry of every kind as Bitwarden's unencrypted JSON export
  (`{"encrypted": false, "folders": [...], "items": [...]}`), which Bitwarden and `POST /api/import/csv` read
  back without loss: kinds (login 1, note 2, card 3, identity 4, other as a secure note 2), all fields (text
  and dates as text fields, hidden values and further one-time codes as hidden fields, the first one-time
  code of a login in `login.totp`, card and identity values in Bitwarden's own fields where they fit
  exactly), every website, notes, favourite, `reprompt`, previous passwords (`passwordHistory`), the first
  tag as the folder, and the custom fields `hatchlock-token` (as in the CSV), `hatchlock-tags` (all tags,
  comma separated), `hatchlock-expires`, `hatchlock-kind`, `hatchlock-urls` (websites of an entry that is
  not a login) and `hatchlock-fields` (a JSON array: kind, label, role and source of every field in order).
  An entry of a kind of a newer Hatchlock version is a login (type 1) if it has a password or a username, else a
  secure note.
  `POST /api/export/json-age`, `POST /api/export/json`. The encrypted forms (`json-age`, `selected`) also hold
  the attachments, see "Attachments in the complete export" below; the plain one does not.
- **CSV**: logins and notes for other managers, `POST /api/export/age`, `POST /api/export/csv`, below.

Neither holds entries in the trash; only the encrypted complete export holds attachments. The CSV exports write every
entry with its current password (generated ones
derived) as a CSV file in Bitwarden's format (`folder,favorite,type,name,notes,
fields,reprompt,login_uri,login_username,login_password,login_totp`; every
field quoted, CRLF, UTF-8 without BOM). `type` is `note` for an entry of the kind note,
else `login`; an entry without a password has an empty `login_password`. `fields` holds, one
per line, `hatchlock-token: <token>` for a `GENERATED` entry and every field of the entry as
`<label>: <value>`, hidden values included; a field that cannot be written on one
line (a line break, or `": "` in the value) goes into `notes` instead. A field of a kind of a newer Hatchlock version
(shown as "a field of a newer Hatchlock") is in no export, neither its value nor its hidden values: this version does
not know what they hold. It is named in `X-Export-Warnings`. Previous passwords are not exported. The vault
must be unlocked (also a read-only one), and the request carries a re-entry with the master
passphrase, checked first (one Argon2id run): someone at an unlocked, unattended vault must
not get every password.

Response: `200` with the file as the body and the headers
- `Content-Disposition: attachment; filename="hatchlock-<vault>-<YYYY-MM-DD>.csv.age"`
  (or `.csv`, `.json.age`, `.json`; the frontend names its download the same way with the local date),
- `X-Export-Entries: <n>` – the number of entries,
- `X-Export-Warnings` – always present: a JSON array (encoded like `X-Export-Skipped`) of the fields of a newer
  Hatchlock version that are left out (every export, `EXPORT_FIELD_OF_NEWER_VERSION`), and, for the complete export,
  of what Bitwarden's server would refuse (`"<title>: the password is longer than Bitwarden imports …"`:
  longer field values and notes are split into several custom fields instead, which this app's import joins
  again) and a note if the file is larger than this app's import reads (16 MiB of entries, 48 MiB of
  attachments); usually `[]`. At most 20 warnings, then one `EXPORT_MORE_WARNINGS` with the number of the others,
- `X-Export-Notices` – always present: the same warnings with their codes, a JSON array of
  `{ "reason", "data", "message" }` encoded the same way (see "Message codes"),
- `X-Export-Skipped` – only if values were left out: a password, hidden or TOTP value whose secret
  record cannot be opened (missing, damaged, not text) or an attachment that does not open never fails the
  whole export; it is left out (an empty `login_password`, the field missing) and named here as a JSON array of
  `"<title>: <label>"` (`"<title>: password"`, `"<title>: attachment <name>"`), percent-encoded UTF-8: read it with
  `JSON.parse(decodeURIComponent(value))` and show it to the user,
- `Cache-Control: no-store` like every response.

The frontend makes the download itself (`Blob` + `<a download>`) and zeroes
the response bytes afterwards.

#### `POST /api/export/age` – encrypted (recommended)
Body: secret frame with four fields: (1)–(3) a re-entry, (4) the export
passphrase (UTF-8, at least 12 characters, not normalised). → `200`,
`application/octet-stream`: an age v1 file (https://age-encryption.org/v1)
with one scrypt stanza, work factor 2^20 (`age -d` opens it).
· `400` export passphrase empty or shorter than 12 characters (checked before
the master) · `400 PASSPHRASE_BREACHED` (with `X-Breach-File`, "Leak check of a new
passphrase", also before the master) · `401 WRONG_MASTER` · `423` locked. Takes about 3 s (Argon2id,
then scrypt). The frontend asks for the export passphrase twice and applies the
strength rule of a new master passphrase (DESIGN.md §6.2), and recommends a
passphrase other than the master; the server enforces the length and, with a file, the leak check.

#### `POST /api/export/json-age` – complete, encrypted (recommended)
As `POST /api/export/age` (same frame, checks and errors), with the complete JSON and the attachments inside the
age file. The response is streamed with its exact `Content-Length`: neither the JSON nor the age file is ever
whole in the app's memory. With attachments the export first checks that the heap has room for twice their size
(`409 MEMORY_LOW` otherwise, nothing read). An attachment that turns out damaged while the body is being sent cannot
be left out of the declared length: the response is cut off and the download fails (download the attachment on its
own to see which; `hatch export` leaves it out and names it).

#### Attachments in the complete export
The encrypted complete export (`json-age`, `selected`, `hatch export`) adds, after `items`, a top-level member of
its own that Bitwarden ignores (it reads `folders` and `items` only), so the Bitwarden part stays as it was:

```json
"hatchlock-attachments": [
  {"item": "<the id of its item>", "name": "scan.pdf", "size": 183402,
   "sha512": "<128 lower-case hex digits of the content>", "data": "<the content in base64 with padding>"}
]
```

One object per attachment, in the order of the entries and of their attachments; `data` is standard base64
(RFC 4648, section 4) without line breaks; the import also accepts `\/` for a slash, as JSON writers may write
it, and no other escape. Without attachments the member is absent and the file is
the one of earlier versions byte for byte. The plain export (`POST /api/export/json`) never has it. Size: the 32
MiB of attachments a vault may hold are about 43 MiB of base64, so such a file has up to about 59 MiB with 16 MiB
of entries (the import reads 16 MiB of entries and 48 MiB of attachments).

The import reads the member after the items and by streaming (the base64 is never part of the JSON tree): each
attachment goes to the item whose `id` it names, after the checks of format 7 (at most 10 per entry, 1 MiB
each, the room left in the vault; the attachments of a duplicate that is skipped are not read) and of its
content: the base64 is decoded strictly to exactly `size` bytes and its SHA-512 compared with `sha512`. The
`data` of an attachment must come after its `item`, `name`, `size` and `sha512` (as this app writes it). A preview
checks every attachment and keeps none; the import keeps those it takes. What
fails is left out and named (`ITEM_ATTACHMENT_LEFT_OUT`, `LOST_ATTACHMENT_FILES`; an attachment of an item that is
not in the file: `ATTACHMENTS_WITHOUT_ITEM`), its entry is imported without it. The rest are written in the
import's one transaction. Files of earlier versions, without the member, import as before.

#### `POST /api/export/selected` – selected entries, complete, encrypted
The complete export of chosen entries only, to give some logins to another person: the same JSON as
`POST /api/export/json-age`, holding just these entries (with their fields, one-time codes, tags, previous
passwords and attachments), always in an age file. `POST /api/import/encrypted` in another vault brings back exactly these
entries. There is no plain variant: a file meant to be handed over should not carry secrets in plain text.
Body: secret frame with five fields: (1)–(3) a re-entry, (4) the export passphrase (as for
`POST /api/export/age`), (5) the ids of the entries (UTF-8, separated by commas; an id given twice counts once).
The selection and the export passphrase are checked before the master. → `200` as `POST /api/export/json-age`
(`X-Export-Entries` the number of selected entries, `X-Export-Warnings`, `X-Export-Notices`, `X-Export-Skipped`),
`Content-Disposition` with `-selection.json.age`.
· `400 NO_ENTRIES_SELECTED` field (5) empty · `400` an id that is not a UUID · `404 ENTRY_NOT_FOUND` an id that is
not an entry of the list (deleted or moved to the trash meanwhile; nothing is exported) · otherwise the errors of
`POST /api/export/age`. The re-entry also opens entries with the re-prompt flag, as for every export.

#### `POST /api/export/json` – complete, plain text
As `POST /api/export/csv`, with the complete JSON: `application/json; charset=utf-8`.

#### `POST /api/export/csv` – plain text
Body: secret frame with three fields, a re-entry. → `200`,
`text/csv; charset=utf-8`. · `401 WRONG_MASTER` · `423` locked. The frontend
warns that anyone with the file sees every password and asks the user to type
the vault name before it sends the request.

### `POST /api/entries/import` – entry for an existing `spm1:` token
Body: `{ "site", "url", "username", "notes", "token": "spm1:…" }` → `201 Entry` · `400` invalid token

If the token was made outside this vault (other salt), the server needs the
master passphrase once to derive and store its key. It then answers
`400 {"reason": "MASTER_REQUIRED"}`, and the frontend repeats the request
with the master. The repeat goes as a secret frame to
`POST /api/entries/import-with-master` with four fields: (1) the JSON body as
above, (2)–(4) a re-entry with the master (and the key file, if the vault has one).
`401 WRONG_MASTER` if it is wrong.

### `PUT /api/entries/{id}` – edit fields
Body: `{ "site", "url", "username", "notes", "was" }` → `200 Entry`. `was` (optional): the four values the edit
began with. If the entry has others by now (another tab, the browser extension, a merge), nothing is written:
`409 ENTRY_CHANGED`. An entry that has the requested values already is no conflict (a repeated request). The
frontend always sends it.

### `POST /api/entries/{id}/rotate` – new password
Body: `{ "policy": Policy }` → `200 Entry`. The previous password (token or
stored password) moves into the history. A `STORED` entry becomes `GENERATED`.

### `DELETE /api/entries/{id}` → `204`
Deletes the entry for good, also from the trash (*delete for good*): its passwords, secrets and
attachments are gone. The frontend asks first; its *Delete* moves an entry to the trash instead.

### Trash (vault format 7)
A deleted entry stays in the trash for 30 days (docs/concepts/entry-model-2.md 5): it is not listed
or searched, keeps its secrets and attachments, and the first interactive unlock after 30 days purges
it.
- `POST /api/entries/{id}/trash` → `200 Entry` (`details.trashed` set) · `409` in the trash already,
  read-only, or a vault without a trash.
- `POST /api/entries/{id}/restore` → `200 Entry` · `409` not in the trash.
- `GET /api/trash` → `200 [Entry, …]`, the entries in the trash, ordered like `GET /api/entries`.

### Conflict copies
`"conflict": { "of": "<id>", "why": "edit" | "purge" | "rekey", "main": "entry" | "trash" | "gone", "mainAttachments": true }`

A merge of a conflict copy (`POST /api/vault/merge`) keeps every version of every entry: where the
vault and the copy changed an entry differently, the later edit stays the entry and the other is kept
as a **conflict copy**, an entry of its own whose `conflict` names the entry it was split from (`of`)
and why (`edit`: changed in both; `purge`: changed in one, deleted in the other; `rekey`: changed
before a re-key). `main` says where that entry is now: in the vault, in the trash, or deleted for good;
`mainAttachments` whether it has attachments (one that both versions had is kept with it only). A copy
is listed, searched and opened like any entry (docs/concepts/folder-sync.md 9.2).
- `POST /api/entries/{id}/keep-version` → `200 EntryDetails` of the entry that now holds this version:
  the entry it was split from becomes its content (`rev` + 1; its secrets sealed anew for that entry,
  its attachments moved there, the entry's own attachments kept, `reprompt` set if either version has
  it) and the copy is deleted for good. If
  that entry is gone, the copy just loses its mark. · `409 NOT_A_CONFLICT_COPY` · `409 ENTRY_READ_ONLY`
  · `400 TOO_MANY_ATTACHMENTS` (more than 10 attachments together).
- `POST /api/entries/{id}/delete-version` → `204`: the copy is deleted for good (a tombstone keeps it
  deleted in later merges). · `409 NOT_A_CONFLICT_COPY` · `409 ENTRY_READ_ONLY`.

### `POST /api/entries/{id}/password` – reveal a password
Optional query `?history=<n>` (0 = most recent previous password).
→ `200`, `Content-Type: text/plain; charset=utf-8`, body = the password, nothing else ·
`400 RE_ENTRY_REQUIRED` the entry has `reprompt` and is not open (see "Re-prompt" below).
POST (not GET) so that nothing caches or prefetches it. The frontend should
request it only on an explicit click ("Copy" / "Show"), copy it with
`navigator.clipboard.writeText`, and drop every reference right away.
Hide a shown password again after 10 s. Clear the clipboard after 20 s, but only
if it still holds that password.

### Entry kinds and fields (vault format 7)

Besides logins, an entry is a `note`, `card`, `identity` or `other` (docs/vault-format-7.md, 9.6),
and every entry has fields of the kinds `text`, `hidden`, `totp` (one-time code) and `date`. Hidden
and TOTP values are secret records: they are never part of a JSON response, they arrive in a secret
frame and leave only on an explicit `POST` as raw UTF-8 (like passwords). Entries written by a newer
Hatchlock (`"readOnly": true`) and fields of a later kind (`"known": false`) are shown but refused
with `409`; an entry in the trash is refused with `409` until it is restored.

```jsonc
// EntryDetails (never contains a password, hidden value or TOTP key)
{
  "id": "…", "kind": "card", "title": "Visa", "username": "",   // username: logins only
  "urls": ["https://bank.example"],                            // the first is the main website
  "notes": "", "tags": ["bank"], "favorite": false,
  "expires": "2029-03",                                        // YYYY-MM-DD, YYYY-MM or null
  "reprompt": false, "hasPassword": false, "readOnly": false,
  "trashed": null, "rev": 3, "created": "…", "updated": "…",
  "conflict": null,                                            // see "Conflict copies"
  "fields": [
    { "id": "…", "kind": "text",   "label": "Holder", "role": "card.holder", "value": "Jane", "hint": null, "secretId": null, "known": true },
    { "id": "…", "kind": "hidden", "label": "Number", "role": "card.number", "value": null, "hint": "4242", "secretId": "…", "known": true },
    { "id": "…", "kind": "totp",   "label": "2FA",    "role": "",            "value": null, "hint": null, "secretId": "…", "known": true }
  ]
}
// Field in a request: "value" for text (≤ 1000 characters) and date fields only
{ "kind": "hidden", "label": "PIN", "role": "card.pin", "value": null }
```

Roles (`card.number`, `id.email`, …) are those of docs/vault-format-7.md 9.6: a known role only
with its field kind and once per entry. `hint`: the last four digits of a hidden `card.number`
while the setting `cardNumberHint` is on (the default), else `""`. `secretId`: the id of the secret
record with the hidden or TOTP value, `null` for a field without one. A changed value always gets a new
id (random, or in a conflict copy derived with a key from the copy's id and the old id, never from the
value), so it tells that a value changed, never anything about the value. The list leaves it out. A TOTP value is an
`otpauth://totp/` URI or a bare base32 key; it is normalised (11.1) and refused with `400` and a
message for `otpauth://hotp/`, vendor schemes (`steam://`, `encoder=`), `#`, duplicate or
malformed parameters, and keys that break 11.2. Every change raises `rev` by one; a changed hidden
or TOTP value is a new secret record, and the old one is deleted in the same transaction.

`known: false` (a field of a later kind): shown with its label, `value` and `hint` `null`; it cannot
be changed or opened (`400` for `/value` and `/code`), but it can be removed (`DELETE`, with every
secret it names), unless the entry is read-only.

**Re-prompt** (`"reprompt": true`, docs/concepts/entry-model-2.md 4.2): the entry asks for the master
passphrase again before its current or a previous password is shown or copied
(`POST /api/entries/{id}/password`), a hidden or TOTP value is shown or copied (`POST …/value`), a one-time code is
computed (`GET …/code`), an attachment is downloaded (`POST …/attachments/{attachment}/content`), its password
and hidden values are exported, the flag is cleared, a hidden or TOTP field
becomes a text or date field, or the kind changes. Without an open re-prompt window these answer
`400 RE_ENTRY_REQUIRED` and change nothing; the frontend asks for the master, sends
`POST /api/reprompt` and repeats the request. Setting the flag needs no re-entry. It guards against
someone at an unattended session; it is not encryption.

#### `POST /api/reprompt` – open the entries with re-prompt for two minutes
Body: secret frame of three fields, a re-entry (see "Re-entry"): one Argon2id run, about 1.5 s. →
`200 { "openUntil": "2026-12-07T10:02:00Z" }`: until then (wall clock) the operations above are
allowed on every entry with `reprompt`, so that a card number and its CVV cost one re-entry. Every
lock ends the window. Every other successful re-entry (an export, for example) opens it as well. ·
`401 WRONG_MASTER` / `WRONG_KEY_FILE` · `400 KEY_FILE_REQUIRED` · `423` locked.

#### `GET /api/entries/{id}` → `200 EntryDetails` · `404`

#### `POST /api/entries/kinds` – new note, card, identity or other entry
Body: secret frame: (1) JSON `{ "kind", "title", "urls", "notes", "tags", "favorite", "expires",
"reprompt", "fields": [Field, …] }` (`reprompt` optional, default `false`), then one field per `hidden` or `totp` field, in the order of `fields`,
with its value as UTF-8 (nothing for text and date fields). → `201 EntryDetails` · `400` a rule
of the format (the message says which), a missing or surplus frame field, or a login (use
`POST /api/entries/login`).

#### `POST /api/entries/login` – new login with everything at once
Body: secret frame: (1) JSON `{ "title", "username", "urls", "notes", "tags", "favorite", "expires",
"reprompt", "policy": Policy | null, "fields": [Field, …] }`, (2) the password as UTF-8: empty for a
generated password (`policy` given), the saved password (1–4096 characters) when `policy` is `null`,
then one field per `hidden` or `totp` field, in the order of `fields`, with its value as UTF-8 (nothing
for text and date fields). `title` is the site and required; `urls` may hold several websites (the
first is the main one); `favorite` and `reprompt` default to `false`. Everything is written in one
transaction (nothing on any refusal), and the password counts as set now (as for
`POST /api/entries`). → `201 Entry` (`GENERATED` or `STORED`, with its `details`; never a password or
a hidden value) · `400 Malformed request` a missing or surplus frame field, or a password together with
a policy · `400` an empty, too long or invalid saved password, or a rule of the format (the message
says which) · `409 VAULT_READ_ONLY`. `POST /api/entries` and `POST /api/entries/stored` stay for
clients that send only site, URL, username and notes.

#### `PUT /api/entries/{id}/content` – edit kind, title, websites, notes, tags, flags
Body: `{ "kind", "title", "username", "urls", "notes", "tags", "favorite", "expires", "reprompt", "was" }` →
`200 EntryDetails`. `was` (optional): the same nine values as `EntryDetails` answered them when the edit began;
if the entry has others by now, and not the requested ones already, nothing is written: `409 ENTRY_CHANGED`. Fields and passwords stay. The kind changes only among note, card, identity and
other; a login stays a login and is the only kind with a username. `reprompt`: absent or `null` keeps
the flag, `true` sets it, `false` clears it. `400 RE_ENTRY_REQUIRED`: clearing the flag or changing the
kind of an entry with `reprompt` while it is not open.

#### `POST /api/entries/{id}/fields` – add a field
Body: secret frame: (1) JSON Field, (2) the hidden or TOTP value as UTF-8 (empty for text and
date). → `201 EntryDetails`.

#### `PUT /api/entries/{id}/fields/{field}` – change a field
Body as for adding, plus the optional `was` in (1); the field keeps its id. An empty field (2) keeps the
current hidden or TOTP value (only if the kind stays the same). `was`: `{ "kind", "label", "role", "value",
"secretId" }` as `EntryDetails` answered them when the edit began. If the field has others by now, and not the
requested ones already, or is gone, nothing is written: `409 ENTRY_CHANGED`. Another `secretId` counts only if
the request replaces or drops the hidden value. A repeated request with a new hidden value gets `409` too, also
if its first answer was only lost: whether a typed value is the stored one is never answered. The frontend
always sends `was`. → `200 EntryDetails` · `404` no such field (without `was`) or entry ·
`400 RE_ENTRY_REQUIRED` a hidden or TOTP field of an entry with `reprompt` becomes text or a date
while it is not open.

#### `PUT /api/entries/{id}/fields` – reorder
Body: `{ "order": ["<field id>", …], "was": ["<field id>", …] }`, `order` with every field once. → `200
EntryDetails`. `was` (optional, the frontend always sends it): all field ids in the order the change began with.
If the entry has others by now or another order, and not the requested one already, nothing is written:
`409 ENTRY_CHANGED`.

#### `DELETE /api/entries/{id}/fields/{field}` → `200 EntryDetails`
Its secret records are deleted in the same transaction, also those of a field of a later kind. Optional
JSON body `{ "was": … }` (the frontend always sends it): the field as for a change, when the user was asked. If it
has other values or another `secretId` by now, nothing is written: `409 ENTRY_CHANGED`. With `was`, a field that is
gone already answers `200` (a repeated request), without it `404`. The value of a field of a later kind is not
part of `was`, so a change of it is not noticed.

#### `POST /api/entries/{id}/fields/{field}/value` – reveal a hidden value
→ `200`, `Content-Type: text/plain; charset=utf-8`, body = the value. For a TOTP field the stored,
normalised `otpauth://totp/` URI ("show secret"). As for passwords: only on an explicit click,
never cached. Also for entries in the trash and entries of a newer version (they are shown and
copied, not changed). `400` for text and date fields and fields of a later kind ·
`400 RE_ENTRY_REQUIRED` the entry has `reprompt` and is not open · `409` a stored TOTP value that
breaks the rules of sections 10 and 11.1 (not text, or of an invalid length).

#### `GET /api/entries/{id}/fields/{field}/code` – the current one-time code
→ `200 { "code": "123456", "remaining": 17 }` (nothing else), computed in the backend (RFC 6238);
the key never leaves it. **Does not count as activity** (like `GET /api/state`): the frontend asks
at most once per period while the code is visible, and an open code view must not keep the vault
unlocked. `400` the field is no TOTP field · `400 RE_ENTRY_REQUIRED` the entry has `reprompt` and is
not open · `409` the stored value breaks the reader rules of 11.1 or the length of section 10 (an
error for this field only; the rest of the vault stays usable).

### Attachments (vault format 7)

Small files on an entry (docs/vault-format-7.md, section 14): at most 1 MiB each, 10 per entry and
32 MiB per vault, entries in the trash included. The content is opaque: it is never interpreted,
never part of a JSON response, and leaves only on an explicit `POST`. An attachment is immutable: a
changed file is a new upload. Changing the attachments of an entry raises its `rev` by one; an entry
written by a newer Hatchlock or in the trash is refused with `409`, as for fields.

```jsonc
// Attachment (never the content or its digest)
{ "id": "…", "name": "passport.pdf", "size": 183402, "created": "2026-12-06T10:00:00Z" }
```

**Heap check.** Before an upload (on its declared length, before the body is read) and before a
download the server estimates the cost as four times the bytes and answers `409 MEMORY_LOW` if
the used heap plus that cost would pass 80 % of the maximum heap (below the 85 % at which the
server stops, `503`). Nothing is read or written; the user restarts the app.

#### `GET /api/entries/{id}/attachments` → `200 [Attachment, …]`
In the order of the entry. `404` no such entry.

#### `POST /api/entries/{id}/attachments` – upload
Body (`application/octet-stream`, at most 1 MiB + 4 KiB): secret frame with two fields: (1) the
file name as UTF-8, (2) the content. → `201 Attachment`. `400`: the name breaks a rule (empty after
trimming, more than 255 characters, `.` or `..`, a control or format character such as a
bidirectional override, or one of `/ \ : " * ? < > |`), the entry has an attachment of that name
already, or a limit is reached (the message says which: 1 MiB per file, 10 per entry, 32 MiB per
vault); `404` no such entry; `409` the entry is in the trash or read-only, or `MEMORY_LOW`; `413` body
too large. The general limit of 64 KiB stays for every other endpoint. Everything that needs no
content is checked before the body is read, on the declared `Content-Length` (less 4 KiB for the
name and the framing): a missing, trashed or read-only entry, 10 attachments already, no room left in
the 32 MiB; the server then answers without reading the body (`Connection: close`). The name rules and
a duplicate name are checked after it.

#### `POST /api/entries/{id}/attachments/{attachment}/content` – download
No body. → `200` with the content as the body, sent only after every chunk opened with its
associated data, the lengths added up to the size and the SHA-512 matched the digest (14.4), and
the headers
- `Content-Type: application/octet-stream`,
- `Content-Disposition: attachment; filename="<ASCII fallback>"; filename*=UTF-8''<name>` (RFC 6266
  and 8187; in the name every control and format character is replaced by `_`, and the fallback
  has `_` for everything but printable ASCII, `"` and `\`),
- `X-Content-Type-Options: nosniff` and `Cache-Control: no-store` like every response.

`400 RE_ENTRY_REQUIRED` the entry has `reprompt` and is not open (as for a hidden value) ·
`404` no such attachment of this entry · `409 MEMORY_LOW` · `422 ATTACHMENT_DAMAGED`. `GET` is
`405`. The frontend fetches the bytes with the session token, always builds
`new Blob([bytes], {type: "application/octet-stream"})` and saves it through an `<a download>` with
the name; it never navigates to a `blob:` URL and never shows the content in the page.

#### `DELETE /api/entries/{id}/attachments/{attachment}` → `204`
The header and every chunk are deleted in the same transaction as the reference.

#### `GET /api/settings` → `200 { "cardNumberHint": true, "browserAccess": true }`

#### `PUT /api/settings/browser-access` – the vault setting "No browser access"
Body: `{ "enabled": false }` → `200 { "browserAccess": false }`. Stored in the vault's state record
(`browserAccess`, docs/vault-format-7.md section 16). Off, the browser bridge answers every request
for this vault with `NO_ACCESS`, for every pairing. `409 VAULT_READ_ONLY` on a read-only vault.

#### `PUT /api/settings/card-number-hint` – turn the card number hint on or off
Body: `{ "enabled": false }` → `200 { "cardNumberHint": false, "changed": 2, "skipped": ["Old card"] }`.
Rewrites the hint of every card number in the same transaction; entries for which the change is
refused (byte limit, largest revision, a damaged secret, read-only) are skipped and named by title.

#### `GET /api/health` – the password report
→ `200 { "checked": 42, "issues": [ { "id": "…", "title": "Shop", "username": "ann", "generated": false,
"bits": 31, "weak": true, "reuseGroup": 0, "reuseCount": 1, "breached": 0, "setAt": "2024-03-01T09:30:00Z",
"old": true, "breachedEarlier": false } ], "skipped": [], "breachChecked": false }`. The login
passwords outside the trash that are weak (below 60 bits: exact for a generated password, estimated
otherwise) or shared by several entries (`reuseGroup` > 0, the same number for every entry that shares
one), weakest first. Never a password or a hash of one; nothing is written (DESIGN.md 9.16).
`skipped`: titles of entries whose password could not be opened. `breached` is 0 and `breachChecked`
false here. `setAt`: when the password was set, `null` if not known (vault-format-7.md 12.1); `old`:
set more than a year ago, and such an entry is listed even if its password is fine otherwise.
`breachedEarlier`: the user's last check against a Pwned Passwords file since the unlock found this
password and it was not changed since (also listed then), so that the report says what the browser
extension shows (`breached` in "Browser bridge"). The report opens every password once: without room
in the heap for it (section 10 of DESIGN.md), `409 MEMORY_LOW`, as for `POST`.
`duplicates`: logins outside the trash that are possibly for the same account, e.g. after importing
from several password managers: `[ { "entries": [ { "id": "…", "title": "GitHub", "username": "ann",
"url": "https://github.com", "kind": "STORED", "updated": "2025-01-10T08:00:00Z" }, … ],
"samePassword": true } ]`. Two logins belong together if they have the same site and username
(trimmed, ignoring case), or the same username and the host of one's URL equals the other's site or
URL host (without `www.`) – the rule of the import; groups are formed transitively, have two or more
entries, and are ordered by site; within a group the most recently changed entry comes first. Logins
without a username and entries of other kinds take no part. `kind` is `GENERATED` or `STORED`;
`samePassword` is true if every entry of the group has a password and they are all the same (compared
in memory, neither password nor hash in the answer). To remove one, move it to the trash
(`POST /api/entries/{id}/trash`).

#### `POST /api/health` – the password report with leaked passwords
Body: `{ "breachFile": "/path/to/pwnedpasswords.txt" }` → `200`, as `GET /api/health`, with
`"breachChecked": true` and, per issue, `"breached"`: how often the password appears in that
downloaded copy of Pwned Passwords (SHA-1, ordered by hash), 0 if not. An entry with a leaked password
is listed even if it is strong and not shared; leaked ones come first, the most often seen first. The
server searches the file in place (binary search, constant memory) and closes it before answering;
no online service is asked. `400` if the path is empty, not a file, cannot be read or is not in that
format (the NTLM version is named as such).

After a check the server remembers the file's absolute path in its private folder on this computer (DESIGN.md
9.4). `breachFile` is the path remembered now (as in `GET /api/state`); `breachFileRemembered` says what became of
the file just used: `saved`, `untilStop` (it could not be written, and is known until the app stops) or `no` (a
path that cannot be kept; an earlier one stays). Both are `null` in `GET /api/health`.

#### `DELETE /api/health/breach-file` – forget the Pwned Passwords file
Removes the remembered path; the file itself stays. → `204`, also if there was none · `423` ·
`500 SETTING_NOT_CHANGED` the path could not be removed and stays remembered.

#### `POST /api/tags/rename` – rename a tag on every entry
Body: `{ "from": "work", "to": "Job" }` → `200 { "tag": "Job", "changed": 3, "skipped": ["Old entry"] }`.
`from` is matched ignoring case; `to` is trimmed and in NFC and must be one tag (1 to 50 characters,
no comma, no control character). Every entry with the tag, in the trash too, is rewritten in one
transaction; an entry that has the new name already keeps it once. Entries for which the change is
refused (read-only, byte limit, largest revision) are skipped and named by title. `400` a name breaks
the rules · `409` the vault is read-only.

### `POST /api/policy` – strength of a policy (for live display)
Body: `Policy` → `200 { "entropyBits": 207.7, "groverBits": 103.9, "recommended": true }` · `400` invalid policy
(`recommended` = at least 128 bits).

## Browsers

What the web UI shows of the browser bridge (DESIGN.md 9.18; the protocol is in "Browser bridge"
below). Every endpoint needs the session token and an unlocked vault (`423` otherwise).

`GET /api/state` → `bridge`:

```json
{ "available": true, "unavailable": null, "sessions": 1,
  "pairing": { "browser": "Chrome", "label": "Work profile",
               "caller": "chromium:abcdefghijklmnopabcdefghijklmnop", "code": "482913",
               "expires": "2026-12-10T10:02:00Z" },
  "notices": [ { "id": "3f9c0a1b2c3d4e5f", "time": "2026-12-10T10:00:05Z", "browser": "Chrome",
                 "label": "Work profile", "entry": "GitHub", "host": "github.com", "what": "password" } ],
  "confirmations": [ { "id": "0a1b2c3d4e5f6071", "kind": "secret", "browser": "Chrome", "label": "Work profile",
                       "entry": "Bank", "host": "bank.example", "what": "password", "daily": false } ],
  "browserAccess": true,
  "pick": { "id": "5e6f708192a3b4c5", "browser": "Chrome", "label": "Work profile",
            "origin": "https://intranet.example:8443", "host": "intranet.example", "secure": true,
            "lookalike": null, "expires": "2026-12-10T10:02:00Z" },
  "healthFocus": { "id": "6f708192a3b4c5d6", "entry": "0b9e7c1a-4f2d-4a8e-9c3b-5d6e7f8a9b0c",
                   "expires": "2026-12-10T10:01:00Z" } }
```

* `available`: the bridge socket runs; else `unavailable` says why (a folder that is not private,
  a socket path that fits nowhere).
* `sessions`: open browser sessions in this unlock. While it is above 0, or a request waits, the
  tab asks for the state every 5 seconds; while `pairing` is set, every 2 seconds; and whenever it
  becomes visible or gets the focus. Asking for the state is no activity. A pairing that no tab
  showed within 3 seconds makes the app open its own address in the browser.
* `pairing`: the one pending pairing with its code, which the user types into the extension; it
  is for all vaults on this computer. `label` is cleaned by the server (at most 40 characters, no
  control, format or bidirectional characters) and always shown as text.
* `notices`: every secret released to a browser and every value the app copied for one (`what`:
  `password`, `totp`, `copiedPassword`, `copiedCode`, `copiedUsername`) and every
  login a browser saved or generated (`saved`, `updated`, `unchanged`, `generated`, `regenerated`), kept
  until marked as seen, across locks, until the app quits; shown only while unlocked.
* `confirmations`: requests that wait for the user. `kind`: `secret` (beyond 20 secrets per unlock,
  or beyond 60 per pairing and day: `daily`), `lookups` (beyond 200 lookups per unlock), `reprompt`
  (an entry with the re-prompt flag), `write` (`what`: `save` or `generate`; `action`: `create`, or
  `update` naming the login in `entry` whose password would be replaced; `reason`: `unlock` beyond
  10 writes per unlock, `daily` beyond 30 per pairing and day or a generated password beyond the
  secret budgets (also `daily: true`), `entryDaily` the login's replacement of the day is used,
  `historyFull` the oldest previous password would be dropped; *Allow once* allows that one write
  only: that pairing, origin, login, save or generate, create or update), `writeScope` (the first write of a pairing that may not save logins yet; it is
  asked once per unlock, and *Refuse* keeps it from asking again until the next unlock) and `identityScope` (the
  first identity fill of a pairing that may not fill identities yet, asked in the same way; *Allow* turns on
  "may fill identities"). A `secret` with `what` `card` and `reason` `card` is the confirmation every card fill
  needs ("Cards and identities"). Ended by every lock.
* `pick`: the one open picker of "Search in Hatchlock" ("Choosing a login in the app" below), or
  `null`: a browser's page (`origin`: scheme, host and port, the port only if it is not the scheme's
  default; `host` ASCII) has no login and the user asked there to choose one in the app. `secure`:
  `https`; `lookalike`: a saved site the page may be a sister of (a weak lookalike), else `null`. It
  closes without a choice at `expires` (2 minutes), with its session, with every lock and when the vault's
  browser access is turned off. While it is set, the tab asks for the state every 2 seconds.
* `healthFocus`: a browser's *Open in Hatchlock* beside a login's findings (`health.show` in "Browser
  bridge"), or `null`: the tab opens *Check passwords* with the rows of that entry marked as the current ones
  and tells the app with `…/health/{id}/shown`, so other tabs do not open it again; a tab that shows another
  dialog shows a notice instead. Dropped after `expires` (1 minute), with the session that asked, when the
  vault's browser access is turned off, and by every lock or vault switch. Only the entry's id: the browser
  learns nothing of what the check shows.

| Request | Answer |
|---|---|
| `GET /api/browsers` | `200 { "available", "unavailable", "unavailableDetail", "pairings": [ { "id", "label", "browser", "caller", "created": "2026-12-10", "lastUsed": "2026-12-10", "write": false, "identities": false } ], "browserAccess": true, "activity": [ { "time", "browser", "label", "entry", "host", "what" } ] }`: every pairing of this computer (oldest first, last use to the day), the open vault's setting, the last 100 releases (memory only, newest first). `unavailable`: why the connection does not run, in English, `null` while it runs; `unavailableDetail`: the same with its code (`{"reason", "data", "message"}`, "Message codes") |
| `DELETE /api/browsers/pairings/{id}` | `204`; `404` if there is none. Deletes the pairing's file; its sessions in every instance end at their next request (`UNPAIRED`) |
| `PUT /api/browsers/pairings/{id}/write` | body `{ "enabled": true }` → `200 { "write": true }`; `404` if there is none. "May save logins" for this pairing (all vaults on this computer). Off: the proposals of its sessions are dropped at once |
| `PUT /api/browsers/pairings/{id}/identities` | body `{ "enabled": true }` → `200 { "identities": true }`; `404` if there is none. "May fill identities" for this pairing (all vaults on this computer; off by default, also granted by *Allow* on the request a first identity fill raises) |
| `POST /api/browsers/pairings/remove-all` | `200 { "removed": 2 }` |
| `POST /api/browsers/pairing/cancel` | `204`: the pending pairing ends |
| `POST /api/browsers/notices/seen` | body `{ "ids": ["…"] }`, or `{ "ids": null }` for all → `204` |
| `POST /api/browsers/confirmations/{id}/allow` | `204`: "Allow once" (one secret of that entry for that pairing and origin, within 2 minutes; for `write`, that one write: pairing, origin, login, save or generate, create or update), "Allow 200 more lookups", or for `writeScope` "Allow saving logins" and for `identityScope` "Allow filling identities" (the pairing's scope is turned on). `409 TOO_EARLY` within the first second after the request was first shown in a state answer; `404` for a re-prompt request |
| `POST /api/browsers/confirmations/{id}/refuse` | `204` |
| `POST /api/browsers/confirmations/{id}/remove-pairing` | `204`: removes the pairing that made the request |
| `POST /api/browsers/picks/{id}/sites` | body `{ "entry": "<id of a login>" }` → `200 { "sites": ["shop.example"], "related": false }`: the sites (registrable domains, Public Suffix List) of the login's saved websites, shown beside the page, and whether the page's site is one of them. `404` as for `choose` |
| `POST /api/browsers/picks/{id}/choose` | body `{ "entry": "<id of a login>", "addWebsite": false, "otherSite": false }` → `204`: the session that asked may fill this one login on that page ("Choosing a login in the app"); with `addWebsite`, the page's origin is added to the login's websites first, unless one of them has that origin already (a write: a read-only vault or login refuses it with its usual error, and then nothing is granted). A page whose site is none of the login's sites needs `otherSite: true` as well (the user's second, explicit yes), else `400 VALUE_REQUIRED` with `what: "otherSite"` and nothing is added or granted. `409 TOO_EARLY` within the first second after the picker was first shown in a state answer; `404` if the picker is gone (chosen, cancelled, expired, its session ended, browser access off) or the entry is not a login out of the trash; `400 VALUE_REQUIRED` without `entry` |
| `POST /api/browsers/picks/{id}/cancel` | `204`: the picker closes; the browser gets nothing. `404` if it is gone |
| `POST /api/browsers/health/{id}/shown` | `204`: the tab shows the password check a browser asked for (`healthFocus`); `404` if it is gone |
| `POST /api/browsers/confirmations/{id}/reprompt` | secret frame with a re-entry ("Re-entry") → `204`: a grant for this entry, pairing and origin, valid 2 minutes for one fill (the password, and the code within the same minute), ended by any lock. Like every re-entry it also opens the app's own re-prompt window, which the bridge ignores. `401 WRONG_MASTER` |

The UI enables *Allow once* only after the request has been shown for a second while the tab has
the focus; the server's `TOO_EARLY` holds without the UI.

**Set up browsers** (the registration of the native messaging host, docs/concepts/browser-extension.md
10.2; the same as `hatch browser status|setup|remove`, docs/cli.md):

| Request | Answer |
|---|---|
| `GET /api/browsers/hosts` | `200` the report below |
| `POST /api/browsers/hosts/setup` | `200` the report: registers the relay of this installation for every browser found, or refuses as a whole (`refusal`) outside an installation or when others could change it |
| `POST /api/browsers/hosts/remove` | `200` the report: removes every registration of `app.hatchlock.bridge`, development registrations included |

```json
{ "installation": "/Applications/Hatchlock.app",
  "refusal": null,
  "placeholderIds": true,
  "browsers": [ { "browser": "Chrome", "found": true, "state": "SET_UP",
                  "manifest": "/Users/me/Library/Application Support/Google/Chrome/NativeMessagingHosts/app.hatchlock.bridge.json",
                  "relay": "/Applications/Hatchlock.app/Contents/MacOS/hatchlock-bridge" } ],
  "changes": [ "Chrome: set up (/Users/me/Library/…/app.hatchlock.bridge.json)" ],
  "changeDetails": [ { "reason": "HOST_SET_UP",
                       "data": { "browser": "Chrome", "manifest": "/Users/me/Library/…/app.hatchlock.bridge.json" },
                       "message": "Chrome: set up (/Users/me/Library/…/app.hatchlock.bridge.json)" } ],
  "refusalDetail": null,
  "notice": null,
  "noticeDetails": [] }
```

* `installation`: the top folder of the installation the app runs from; `null` if it was not started
  from a package (then `refusal` says that setup needs one).
* `refusal`: why setup is not possible: the path that others could change and what to do.
* `placeholderIds`: the extension ids are still placeholders; then setup registers nothing and
  `refusal` says that the extension is not published yet.
* `browsers`: Chrome, Edge, Brave, Chromium, Firefox. `found`: the browser's profile folder exists.
  `state`: `NOT_FOUND`, `NOT_SET_UP`, `SET_UP` (registered for this installation), `DEVELOPMENT`
  (registered for this installation with the ids of the extension's development build, by
  `hatch browser setup --dev`; the API cannot set this up) or `OTHER` (a registration of the host name
  for another copy, older ids or a manifest Hatchlock did not write; `relay` names it).
* `changes`: one line per browser for setup and remove.
* `notice`: what the check at the app's start removed, and why.
* `refusal`, `changes` and `notice` are English (the texts of `hatch browser`); `refusalDetail` (or `null`),
  `changeDetails` and `noticeDetails` (one per browser the check removed) are the same with their codes,
  `{"reason", "data", "message"}` ("Message codes", "The browser connection"). The app shows its own text for a
  code and the English `message` for a code it does not know.

## Browser bridge

The protocol between the browser extension and the app (docs/concepts/browser-extension.md, sections
3 to 5; DESIGN.md 9.18). It shares nothing with the HTTP API: no session token, no endpoint, and
the HTTP API accepts no bridge credential.

### Transport

* **Socket:** a Unix domain socket `b<first 16 hex characters of the instance id>.s` in the
  private `instances` folder (DESIGN.md 9.4), or in a private folder `hatchlock` of the user's
  runtime folder (`XDG_RUNTIME_DIR` on Linux, the per-user temporary folder on macOS,
  `%LOCALAPPDATA%\Temp` on Windows) when that path does not fit `sun_path`. The socket file is
  `600`; connections whose peer is another user are dropped where the JDK reports the peer
  (Linux, macOS). At most 4 connections at a time.
* **`<id>.bridge`** beside `<id>.instance` (owner-only, written atomically, deleted at stop):
  ```
  proto=1
  socket=<base64url of the UTF-8 bytes of the socket path>
  ```
  The relay reads this file and never the instance file. The instance handle `I` is the first 16
  characters of `<id>`.
* **Frames:** every message in both directions is a 4-byte big-endian length and that many bytes,
  at most 65 536. A longer frame is answered with `TOO_LARGE` and the connection is closed. A
  connection without a session or a pending pairing that sends nothing for 30 seconds is closed.
* **First frame** of a connection, from the relay:
  `{"type":"connect","proto":1,"caller":"<O>"}`, where `O` is the canonical caller,
  `chromium:<32 letters a-p>` or `gecko:<add-on id>` (an e-mail-like id or a GUID in braces),
  which the relay derives from what the browser passed to it. Anything else closes the
  connection. Then the relay forwards the extension's messages for this instance unchanged and the
  app's answers back (see "The relay"): it never sees a password or a code in clear (only `K_p`,
  once, in the `paired` answer). Each attached instance has a connection of its own.

### The relay

The browser starts the relay `hatchlock-bridge` with `connectNative` (native messaging: each message
a 32-bit length in the machine's byte order and that much UTF-8 JSON). It derives `O` from its
arguments (Chrome, Edge, Brave, Chromium: `chrome-extension://<id>/`, on Windows followed by
`--parent-window=<n>`; Firefox: the manifest's path and the add-on id) and exits at once for any
other form. **One relay serves one browser profile:** the extension keeps one native port open and
multiplexes every instance over it, so one relay process runs per browser profile however many
instances are attached. This is protocol 2 between the extension and the relay; protocol 1 (one
port and one relay per instance, attached to it, nothing versioned) is gone. The connect frame's
`proto` and the bridge file's `proto=1` are the instance socket's protocol, which did not change.

**The relay's own requests** carry `"proto":2`, and so does every answer the relay writes itself;
they are answered one by one, in order, on a thread of their own. A slow one delays only the later
requests of the relay's own, never an instance message, which the relay forwards as it reads it. At
most 16 wait; each further one is answered `BUSY` in its turn (more than 256 of those end the relay):

| Request | Answer |
|---|---|
| `{"type":"status","proto":2}` | `{"type":"status","proto":2,"state":"NOT_RUNNING"}`, or `{"type":"status","proto":2,"state":"RUNNING","instances":[{"instance":"<I>","state":"LOCKED" \| "UNLOCKED" \| "UNAVAILABLE"}]}`: every live instance (a `<id>.bridge` whose `<id>.lock` is held), all asked at once for their `status`, each on a connection of its own; an instance that has not answered within 4 seconds is `UNAVAILABLE`, so the answer comes within about 4 seconds |
| `{"type":"attach","proto":2,"instance":"<I>"}` | `{"type":"attached","proto":2,"instance":"<I>"}` after the connect frame was sent on a new connection to that instance; `NOT_RUNNING` if it is not live or fails the checks below, `ATTACHED` if this port has it attached already, `TOO_MANY` with 8 attached |
| `{"type":"detach","proto":2,"instance":"<I>"}` | `{"type":"ok","proto":2}` once the connection to that instance is closed (also when none was attached); nothing of that connection reaches the extension after this answer |
| `{"type":"open","proto":2}` | starts the installed app, detached, when no instance is live: `{"type":"ok","proto":2}`; `RUNNING` if one is, `RATE_LIMITED` within 10 s of the last start that happened by any relay of the user, `NOT_INSTALLED` for a relay that does not run from an installation, `START_FAILED` if no way to start it worked |

Errors of these are `{"type":"error","error":"<CODE>","proto":2}`. A request without `"proto":2`
(an extension of protocol 1 sends none) gets `PROTO_MISMATCH`, one that is not a flat JSON object or
has another `type` `BAD_REQUEST`. The extension, in turn, ends the port with its own
`PROTO_MISMATCH` on any message of the relay's own that does not carry `"proto":2` (a relay of
protocol 1 sends none), and tells the user to update both.

**Instance messages** are `{"instance":"<I>","message":<m>}` in both directions, exactly in this
form: no space, `instance` first, `m` a JSON object and nothing after it but the envelope's final
`}` (the extension's `JSON.stringify` of an object literal writes it so). The relay checks the prefix
and the 16 hex characters of `I`, and that `m` is exactly one well-formed JSON object ending right
before the final `}` (a syntax check in place, no value decoded); then it writes `m` unchanged as
one frame to the connection of `I`. Every frame of that connection comes back as `{"instance":"<I>","message":<frame>}`,
where `I` is the instance of the connection it came from, never one the frame names. Of a frame the
relay checks only that it is one well-formed JSON object in UTF-8 (a frame that is not would make the
browser end the port, and with it every other instance's session), without decoding or keeping a
value. Each instance message gets exactly one answer, in order, on its instance; answers of
different instances may interleave. An instance message for an instance this port has not attached
(or whose attach just ended) is answered with
`{"instance":"<I>","message":{"type":"error","error":"NOT_ATTACHED"}}`, one in that form but with a
malformed `m` with `BAD_REQUEST` instead, and a message that begins with `{"instance":"` but has no
valid address with `{"instance":null,"message":{"type":"error","error":"BAD_REQUEST"}}`. None of
these is the answer to a request of the relay's own: the extension drops instance messages for an
instance it has no channel for (one it detached may still have answers in flight).

**Detach.** The relay closes the connection of one instance alone, and says
`{"type":"detached","proto":2,"instance":"<I>"}`, when the app closes it (it quits, or the
connection was idle for 30 seconds without a session), when a frame of the app is over 64 KiB or not well-formed JSON, when an instance message to it
is over 64 KiB or not in the form above, or when more than 1 MiB of messages wait for it (an
instance that does not read holds up no other). The extension then ends that session alone. A
`detach` of the extension (its session ended, a lock seen in `status`, *Open Hatchlock* on an
instance it had no channel for) is answered with `ok` and no `detached`.

**Limits.** At most 8 instances attached per port; a message over 64 KiB that is not addressed to an
attached instance gets `TOO_LARGE` (in the envelope of the instance it was addressed to, if the first
bytes name one) and is dropped; a length over 1 MiB or below 0 ends the relay. Before it sends
anything to a socket, the relay checks the bridge file (owner-only, `proto=1`, the socket named
`b<I>.s` in the instances folder or in a folder `hatchlock`), the socket's folder (owned by the user,
owner-only), the socket file (owned by the user) and, where the system reports it, that the
listening process runs as the user. The known-answer vectors hold a whole exchange with two instances
over one port (`relay`) and the relay's refusals (`relayRefusals`).

### Messages in clear (JSON)

| Request | Answer |
|---|---|
| `{"type":"status"}` | `{"type":"status","instance":"<I>","state":"LOCKED" \| "UNLOCKED"}`, nothing else (no vault name, no count). `status` and `hello` together: at most 10 a second, else `RATE_LIMITED` |
| `{"type":"open"}` | `{"type":"ok"}`; the app opens its address in the default browser. One per 10 s, else `RATE_LIMITED` |
| `{"type":"pair.begin","browser":"Chrome","label":"…"}` | `{"type":"pair.pending","expires":"<ISO-8601>","attempts":3}`. Needs an unlocked vault. `browser` is one of Chrome, Edge, Brave, Chromium, Opera, Vivaldi, Firefox; the label is cleaned. One pending pairing at a time (`PAIRING_BUSY`), bound to this connection; it expires after 2 minutes and ends with the connection or a lock. One `pair.begin` per 30 s (`RATE_LIMITED`). The 6-digit code is shown only in the app |
| `{"type":"pair.confirm","code":"482913"}` | `{"type":"paired","pairingId":"<32 hex>","key":"<base64 K_p, 32 bytes>"}`, once. Only on the connection that began the pairing (`NO_PENDING_PAIRING` elsewhere). A wrong code: `{"type":"error","error":"WRONG_CODE","attemptsLeft":2}`; the third ends the pairing (`PAIRING_FAILED`) |
| `{"type":"hello","pairingId":"…","instance":"<I>","nonce":"<base64 n_e, 32 bytes>"}` | `{"type":"hello","nonce":"<base64 n_a>","mac":"<base64>"}`, and the session starts. `WRONG_INSTANCE` for another `I`; `UNPAIRED` for an unknown pairing or another caller than the pairing's; `NO_ACCESS` if the open vault has no browser access; `LOCKED` |

Session keys and MAC (all strings ASCII, `||` concatenation):

```
K_h   = HKDF-SHA-256(IKM = K_p, salt = n_e || n_a, info = "hatchlock/bridge/v1/hello"   || 0x00 || I || 0x00 || O, 32 bytes)
K_enc = HKDF-SHA-256(IKM = K_p, salt = n_e || n_a, info = "hatchlock/bridge/v1/session" || 0x00 || I || 0x00 || O, 32 bytes)
mac   = HMAC-SHA-256(K_h, "hello" || 0x00 || I || 0x00 || O || 0x00 || pairingId || n_e || n_a)
```

Known answers (`SessionKeysTest`): with `K_p` = the bytes 0x00 to 0x1f, `n_e` = 0x20 to 0x3f,
`n_a` = 0x40 to 0x5f, `I = 0123456789abcdef`, `O = chromium:abcdefghijklmnopabcdefghijklmnop` and
the pairing id `00112233445566778899aabbccddeeff`:

```
K_h   = d118b6de74c3b58cbde0d570322af283c0bddf473223df80dc18e18952fb284b
K_enc = f2fbd58be3a1a409b043586b3c055d17ffd7779922dde6d58a15ea39ed670022
mac   = ebbbf5524070b9f2510dfbfc58ed21980c709d1cbcb83ce95f055f31ec5b51d4
```

`src/test/resources/vectors/bridge-vectors.json` (format in `bridge-vectors.md` beside it) holds
these and more vectors: key derivations, nonces, sealed messages in both directions, secret frames,
the pairing key of the `paired` answer, a whole exchange from `pair.begin` to `unpair`, and messages
that must be rejected with the error they end in. `BridgeVectorsTest` writes it from the app's
implementation and fails if it drifts; the extension's repository holds the same file and checks
its own implementation against every vector.

### Sealed messages

Every message after `hello`, in both directions:

```json
{ "s": 1, "c": "<base64 of AES-256-GCM(K_enc, nonce = dir || s, plaintext)>" }
```

`dir` is one byte (`0x01` extension to app, `0x02` app to extension), `s` 11 bytes big-endian;
the 16-byte tag follows the ciphertext; there is no associated data. Each direction counts from 1
and each side accepts only the next number. A replayed, reordered, dropped, truncated or altered
message, or one under another key, ends the session: the answer is `SESSION_ENDED` in clear, and
a sealed message without a session gets `NO_SESSION`; the extension sends a new `hello`.

Plaintext of the extension's requests (JSON):

| Request | Answer (sealed) |
|---|---|
| `{"type":"candidates","scheme":"https","host":"example.com","port":443}` | `{"type":"candidates","vault":"<name>","candidates":[{"ref","title","username","matchedHost","match":"exact" \| "site" \| "picked","reprompt","hasTotp"}]}`, each optionally with `"health"` (below), at most 50 (DESIGN.md 9.17), best first, and only as many as fit one frame once sealed: then `"truncated": true`. `ref` is a random handle for this session and this origin (the refs of the last 4 origins are kept). Only when the list is empty: optionally `"lookalike":"<registrable domain>"` (below) |
| `{"type":"secret","ref":"…","scheme":"https","host":"example.com","port":443,"what":"password" \| "username" \| "totp"}` | a **secret frame** (below). Answered only if the app finds the same match again for this origin |
| `{"type":"copy","ref":"…","scheme":"https","host":"example.com","port":443,"what":"username" \| "password" \| "totp"}`, for a password or code of a `site` match also `"confirmed":true` | `{"type":"copied","what":"password"}`; for `totp` also `"period":30,"remaining":17` (the code's period and the whole seconds it is still valid, never the code). The **app** copies the value to the system clipboard as `hatch totp --copy` does and clears it after 20 s if it still holds it, at once on a lock or vault switch, and when it quits; the value never crosses the bridge. Answered only if the app finds the same match again for this origin (as `secret`). A password or code of a `site` match without `"confirmed":true` (the popup's confirmation naming both hosts): `CONFIRM_SITE`. The bridge waits for the clipboard tool (at most 10 s, then it is killed); a tool that failed after it got the value counts the release and answers `UNAVAILABLE` |
| `{"type":"copyTotp","ref":"…","scheme":"https","host":"example.com","port":443}` | `{"type":"ok"}`; the earlier form of `copy` with `totp` (the same checks and budgets), kept for extensions that send it |
| `{"type":"unpair"}` | `{"type":"ok"}`; the pairing's file is deleted and the session ends |
| `save` (a request frame, below) | `{"type":"proposal",…}`; nothing is written yet ("Saving and generating") |
| `{"type":"generate","scheme","host","port","username":"…"}`, optionally `"length":20,"classes":"luds"` or `"words":6` | `{"type":"proposal",…}` |
| `{"type":"write.confirm","token":"…","scheme","host","port"}` | `save`: `{"type":"saved","action":"created" \| "updated","title":"…"}`; `generate`: a secret frame with `what` `password` |
| `{"type":"write.cancel","token":"…"}` | `{"type":"ok"}`; the proposal and its password are dropped |
| `{"type":"pick","scheme":"https","host":"example.com","port":443}` (nothing else) | `{"type":"pick.pending","expires":"…"}`; the app shows a picker for this origin ("Choosing a login in the app") |
| `{"type":"health.show","ref":"…","scheme":"https","host":"example.com","port":443}` (nothing else) | `{"type":"ok"}`; the app opens its password check at that login (below) |
| `{"type":"items","scheme":"https","host":"shop.example","port":443,"kinds":["card","identity"]}` (nothing else) | `{"type":"items","vault":"<name>","cards":[{"ref","title","brand"?,"last4"?,"reprompt"}],"identities":[{"ref","title","reprompt"}]}`, only the kinds asked for, at most 10 of each ("Cards and identities") |
| `{"type":"values","ref":"…","scheme":"https","host":"shop.example","port":443,"parts":["cc-number","cc-exp"]}` (nothing else) | a **secret frame** whose `what` is `card` or `identity` and whose value lists the parts ("Cards and identities") |

**`lookalike`** (an optional field added within `proto=1`; an extension that does not know it ignores it):
a page that gets no candidate but resembles a saved site gets
`"lookalike":{"host":"<registrable domain>","kind":"strong" | "weak"}`, e.g.
`{"type":"candidates","vault":"work","candidates":[],"lookalike":{"host":"github.com","kind":"strong"}}`
for `github.com.evil.example`. `host` is ASCII (A-labels), without a trailing dot. Never with candidates,
never a title, username or anything else of an entry, never more than one domain: if the page resembles
several saved sites, the best is named (strong before weak, then the rule order of DESIGN.md 9.17). Never for a page whose registrable domain is saved (on any scheme or
port), for IP addresses, `localhost` or public suffixes. `strong` (a homograph, the saved domain at the start
of the host, its label as the host's first or second label, or its label only through a confusable such as a
digit for a letter) is a phishing warning; `weak` (the same label
under another suffix, a hyphen part, one edit) may be a sister site of the saved one. The rules and the places
of the host they look at are in DESIGN.md 9.17. The extension shows `strong` as a warning and `weak` as a
notice, both naming the hosts, and offers nothing to fill; it ignores a value that is not an object of exactly
`host` (a canonical domain of at most 253 characters, not the page's host or a parent of it) and `kind`.
Each instance answers for its own vault: with several vaults, one may have the page's site (without a
candidate, for example an `https` login on an `http` page) while another names a lookalike; the popup then
still shows that vault's lookalike (known, accepted).

**`health`** (an optional field added within `proto=1`; an extension that does not know it ignores it): the
findings of the app's password check ("Check passwords", `hatch health`; DESIGN.md 9.16) about a
candidate's password, as flags only, in this order: `weak` (below 60 bits), `reused` (another login outside
the trash without re-prompt has the same password), `old` (set more than a year ago), `breached` (found in a
Pwned Passwords file: only after the user checked against one in the app during this unlock, and only while
the password is unchanged since; a lookup never reads the file). For example `"health":["weak","reused"]`.
Absent when there is no finding; always absent for a login with the re-prompt flag (`"reprompt":true`), whose
password and what follows from it stay in the app until the master password is entered again; and absent for
a login whose password the bridge set (`save`, `generate`) since the user last ran the check in the app,
which until then is also no partner of another login's `reused`: else a browser could save a guess and read
from the next lookups whether another login has it. Re-prompt logins and other kinds are never partners
either. No password, hash, strength in bits or number of other entries crosses the bridge. The app computes
the flags on a thread of its own after every unlock and change of entries (or takes them from the user's own
check) and keeps only them; a lookup uses the last ready flags (none for an entry changed since) and never
waits for a pass. When the app had no room for a pass (its budget per unlock or the heap, DESIGN.md 9.18), the
answer carries `"healthUnavailable":true` and no flags, until the user's own check or the next unlock. The
extension accepts only an array of at most 4 distinct strings, drops unknown flags and ignores a malformed
value; it takes `healthUnavailable` only as `true`.

**`health.show`**: the popup's *Open in Hatchlock* beside a candidate's findings. Only a `ref` of this session
and origin that still names the same match, of a login whose candidate lists findings (`NOT_FOUND` otherwise,
so always for a re-prompt login). At most once per 10 seconds together with `open` and `pick`
(`RATE_LIMITED`, and nothing is set), and each one counts as a lookup (10 a minute, 200 per unlock). The app
opens its own address in the browser and its password check at that login (`healthFocus` in
`GET /api/state`; a tab of the app that is open already shows it at its next state, or a notice if it shows
another dialog). The answer is a bare `ok`: nothing of the check, the entry or the vault comes back, and no
URL carries anything.

A sealed answer that begins with `{` is JSON; one that begins with `0x00` is a secret frame:
`0x00`, then two fields of a 4-byte big-endian length and their bytes: `what` (ASCII) and the
value (UTF-8). The app builds it in an owned byte array from the password's `char[]` or the
code's digits and wipes every buffer after sealing; a password, a code or `K_p` never becomes a
Java `String` in the bridge.

Before every sealed request the app checks that the vault is unlocked (else `LOCKED`, the session
ends), that it is still the unlock the session began in (after a lock or a vault switch:
`OTHER_VAULT`, the session ends), that the pairing's file still exists and holds the session's
`K_p` (compared in constant time; else `UNPAIRED`, the session ends, so a removal in any instance
ends the sessions of all instances), and the vault's browser access (`NO_ACCESS`; `unpair` still
works). Before every request of any kind it runs the auto-lock and lock-on-wake checks of the HTTP
API and the memory checks (`MEMORY_LOW`).

### Choosing a login in the app

"Search in Hatchlock" (docs/concepts/browser-extension.md 5.6): when a page has no login in the popup (another
domain, an app's login on its website, a new sign-in page; never for a page that imitates a saved site, which
keeps its warning), the user may choose one in the app. No search query, list or search result ever crosses the
bridge: the search runs in the app's own UI, and only the one login the user chooses there reaches the browser.

1. On a click in the popup the extension sends `{"type":"pick","scheme","host","port"}` (any other field:
   `BAD_REQUEST`). The app answers `{"type":"pick.pending","expires":"<2 minutes later>"}`, opens its own
   address in the browser (as `open` does, counted with it) and shows the picker (`pick` in `GET /api/state`):
   the page's origin, a search over the vault's logins, and *Add this website to the entry* (off for every
   page). The same request again from the same session and page gets the same picker (and opens the app again
   at most once per 10 s); any other while one is open: `PICK_BUSY`. A pairing opens at most one picker every
   10 seconds, and after a picker it cancelled or let expire it waits 1 minute, then 2, 4, 8 and at most 16,
   until a choice resets it (`RATE_LIMITED`). Every `pick` past these limits counts as a lookup (10 a minute,
   200 per unlock: `RATE_LIMITED`, `CONFIRM_IN_APP`). A page that imitates a saved site: a bare `LOOKALIKE`
   (no `host`: the extension knows the site from `candidates`), and no picker.
2. The user chooses one login and confirms (`POST /api/browsers/picks/{id}/choose`, only after the picker
   was shown for a second), or cancels: a cancelled or expired picker, one whose session ended, and one of a
   vault whose browser access was turned off, gives the browser nothing. Beside the page's origin the picker
   shows the chosen login's saved sites (`…/sites`); to add the website of a page that is none of them, the
   user must also tick a second box naming the login ("only add it if you are sure this site belongs to …").
3. A choice is held in memory only, bound to the session that asked (so to its pairing, connection and
   unlock), the origin and the login. That session's next `candidates` of that origin lists the login first
   with `"match":"picked"` and the page's host as `matchedHost` (no `lookalike` then); every other session,
   origin and pairing sees nothing of it. Its `ref` gives the username while the choice lasts, and one password
   and one code, through the normal `secret` and `copyTotp` path: the re-prompt flag, the budgets, notices and
   "No browser access" apply as to any candidate. The choice lasts 5 minutes, and once its password or code was
   released 1 minute more; it ends earlier with its session, every lock or vault switch, the pairing's removal,
   a new choice for the session, or the login moving to the trash. With *Add this website to the entry*, the
   login becomes an ordinary `exact` match of the page from then on, for every session and pairing, as a
   website saved in the app always is, and is listed as such.

Adding the website is a write the user makes in the app, so it does not need the pairing's scope "may save
logins"; a read-only vault refuses it like any edit (and then nothing is granted; the user may choose again
without the box). Browser activity shows `picked` for every choice, `websiteAdded` for an added website (also a
notice, as every change of a login through the bridge), and `pickCancelled`, `pickExpired` and `pickRefused` (a
strong lookalike) for pickers without a choice; a fill of the chosen login is a notice as any other.

### Cards and identities

Payment and address forms (docs/concepts/browser-extension.md 5.7). The extension finds the fields of the page
by their autocomplete tokens, asks for the cards or identities the page may take, and on the user's click asks
for the values of exactly the fields the page has. No list beyond ten of a kind, no search and no field value
ever comes with a list.

1. **`items`** with the page's origin and `kinds` (`"card"`, `"identity"` or both; anything else, a kind twice
   or another field: `BAD_REQUEST`). Answer: `{"type":"items","vault":"<name>","cards":[…],"identities":[…]}`
   with only the kinds asked for. A card is `{"ref","title","brand","last4","reprompt"}`: `brand` the card's
   brand field (left out when empty or longer than 40 characters), `last4` the card number hint as the app's
   lists show it (four digits, left out while the vault's *card number hint* is off); an identity is
   `{"ref","title","reprompt"}` only. At most 10 of each, favourites first, then by title; with more,
   `"cardsTruncated":true` or `"identitiesTruncated":true`. The trash is never listed. One `items` counts as
   one lookup (10 a minute, 200 per unlock). Refused: a card for an `http` page (`NOT_SECURE`; identities are
   allowed there), and either kind on a page that imitates a saved site, a strong lookalike (a bare
   `LOOKALIKE`). A `ref` is a random handle for this session and this origin and this item; the refs of
   `candidates` and `items` of one origin are kept side by side, each lookup replacing only its own kind.
2. **`values`** with the `ref`, the origin and `parts`: 1 to 18 distinct autocomplete tokens of the ref's kind.
   For a card `cc-name`, `cc-given-name`, `cc-family-name`, `cc-number`, `cc-exp`, `cc-exp-month`,
   `cc-exp-year`, `cc-csc`, `cc-type`; for an identity `name`, `given-name`, `family-name`, `email`, `tel`,
   `organization`, `street-address`, `address-line1`, `address-line2`, `address-line3`, `address-level2`,
   `address-level1`, `postal-code`, `country-name`, `bday`, `bday-day`, `bday-month`, `bday-year`. Anything
   else, a part of the other kind or one twice: `BAD_REQUEST`. A card's PIN and an identity's document number
   are no part and never cross the bridge. The ref must be of this session and origin and still name an item of
   its kind outside the trash (`NOT_FOUND`); the page's rules of `items` are checked again.
3. The answer is a **secret frame** ("Sealed messages") whose `what` is `card` or `identity` and whose value is a list of
   parts, each a 4-byte big-endian length and the part's name (ASCII), then a 4-byte big-endian length and its
   value (UTF-8), in the order asked; a part the entry has no value for is left out, and if none is left the
   answer is `NO_VALUE` (nothing released, nothing counted). Values: `cc-number` the ASCII digits of the
   number; `cc-exp` the expiry as `YYYY-MM`, `cc-exp-month` `MM`, `cc-exp-year` `YYYY`; `cc-csc` the security
   code; names (`cc-given-name`, `given-name`, `cc-family-name`, `family-name`) split at the last space, only for
   a name of two words or more; `bday` `YYYY-MM-DD`, `bday-day`, `bday-month`, `bday-year` from the birth date;
   the address parts from the identity's address field, one item per line, only when a postal line is recognised
   after a street line ("8001 Zürich", "D-10115 Berlin", "Springfield, IL 62701"): the lines before it are the
   street (`street-address` joined by line breaks, `address-line1` to `-3`), the line after it, if any, the last
   is `country-name` and the one before that `address-level1`; otherwise no address part. A value of more than
   500 characters is left out.
4. A `values` is **one secret** of the budgets, whatever the number of parts: 1 a second, 20 per unlock, 60 per
   pairing and day, then `CONFIRM_IN_APP` and *Allow once* (which names the item and `card` or `identity`). A
   `values` that finds none of its parts (`NO_VALUE`) counts as a lookup and as the second's secret.
5. **Every card fill needs the user's click in the app**: a card's `values` answers `CONFIRM_IN_APP` (a `secret`
   confirmation with `what` `card` and `reason` `card`, naming the card and the page) until the user's *Allow
   once* for this card, pairing and origin, which allows one fill within 2 minutes, whatever the card's flags and
   the budgets say. A card with the re-prompt flag answers `REPROMPT` instead, until the user entered the master
   passphrase in the app; that grant (this card, pairing and origin, **one** fill) is its confirmation. The web UI
   and the importers create cards with the re-prompt flag on (the user may turn it off per card).
6. **Identities need the scope "may fill identities"** of the pairing, off by default: without it an identity's
   `values` answers `NO_IDENTITIES` and the app asks the user (once per unlock; *Refuse* keeps it from asking
   again until the next unlock); *Allow filling identities* or the switch under *Browsers*
   (`PUT /api/browsers/pairings/{id}/identities`) turns it on. Stored as `identities=1` in the pairing's file. An
   identity with the re-prompt flag needs the grant as a card does.
7. Every released `values` is a notice and a line of *Browser activity*, `what` `card` or `identity`. "No browser
   access" refuses both requests.

### Saving and generating

On the user's click in the extension's popup, never by itself and never from page content alone
(docs/concepts/browser-extension.md 9), the extension saves the login of the visible form or has the
app generate a password for the page, in two steps: a **proposal** that names the target, shown in
the popup, and a **confirmation** on a second click. Nothing is written before `write.confirm`.

**Request frame.** `save` carries the typed password, which must never become a JSON string in the
app: its sealed plaintext is `0x00`, a 4-byte big-endian length and the JSON head
`{"type":"save","scheme":"https","host":"example.com","port":443,"username":"ann"}` (UTF-8), a
4-byte big-endian length and the password (UTF-8). Only `save` is a frame, and `save` only a frame;
anything else, lengths that do not add up or bytes after the value: `BAD_REQUEST`. The app decodes
the password strictly into an owned `char[]` and wipes every buffer.

**Proposal** (`save` and `generate`):

```json
{"type":"proposal","token":"<random, 22 characters>","kind":"save" | "generate","action":"create" | "update",
 "title":"<the new login's title, or the target's>","username":"ann","host":"example.com"}
```

`action: "update"` names the one login of this origin that a write may change: a login whose website
matches the page's origin **exactly** (DESIGN.md 9.17: the same host, and the scheme and port rules of
the index) and whose username is the same (trimmed, case-insensitive). Never a login of another host,
a `site` match or a lookalike. Without one, `action: "create"`: a new login titled with the page's
host, its website the page's origin (`https://example.com`, from the tabs API and the probe, never
from page content), the username, nothing else. A page that may be a sister site of a saved one
(a weak lookalike) adds `"lookalike":{"host":"…","kind":"weak"}`. One proposal per session; a new
one replaces it; it expires after 2 minutes, with the session and with every lock.
`generate` options: `length` (8 to 128) and `classes` (`l`, `u`, `d`, `s`; at least 64 bits) for a
generated login (a token, the default kind), or `words` (5 to 10) for a passphrase, stored; none
means the app's default, 32 characters of all classes.

**Confirmation** (`write.confirm` with the proposal's token and the same origin) checks everything
again (scope, read-only, browser access, budgets, the target still the same, else `NOT_FOUND`) and
writes:

* `save`, create: a **stored** login. Update: the new password replaces the stored one and the old
  one becomes *previous password 1* (as *Set password* in the app). The same password as saved:
  nothing is written, but the answer is `updated` all the same and it counts as the write and as the
  login's replacement of the day, so the browser never learns whether a password was the saved one
  (the app's notice and *Browser activity* say `unchanged`).
* `generate`, create: the login is written **before** its password leaves the app (a failed fill or
  sign-up never loses it), then the password comes as a secret frame for one fill. Update: a new
  password for the target, stored or generated (a new token, *Rotate*; the old one becomes previous
  password 1); a passphrase only for a stored target. The released password counts against the
  secret budgets.
* **The history of a login is protected:** through the bridge a login's password is replaced at most
  **once per calendar day** (all pairings and instances; the file `pairings/replaced`, `date=…` and one
  entry id per line, written under its lock; a record that is unreadable or malformed is rewritten as
  `*`, every login replaced today, and one that cannot be written counts as replaced, so both fail
  closed for the day and are normal again the next day),
  and never when its history is full (5 previous passwords: a replacement would drop the oldest).
  Either needs *Allow once* in the app, which names the login (`CONFIRM_IN_APP`). So a compromised
  extension cannot push the current and the previous passwords out of the history.
* At the confirmation the target is checked again: still the same login, not re-prompt-protected,
  and (for a typed password or a passphrase) still stored; an allowance is used only once every
  check, the memory check included, has passed.

**Refusals** (sealed; the session stays): `NO_WRITE` (the pairing may not save logins; the app asks
the user once per unlock, "Allow saving logins"), `READ_ONLY`, `NO_ACCESS`, `NOT_SECURE` (a new login
only for an `https` page; an `http` page may update its own exact `http` login only), `LOOKALIKE`
(with `"host"`, the saved domain a strong lookalike imitates: nothing is saved for it),
`AMBIGUOUS`, `REPROMPT` (a protected login is changed in the app only), `GENERATED_ENTRY` (a typed
password or a passphrase never replaces a generated one here), `INVALID_VALUE`, `NOT_FOUND`,
`CONFIRM_IN_APP`, `RATE_LIMITED`, `MEMORY_LOW`.

**Values are plain text.** Hatchlock interprets no value (the placeholder check is defence in depth
for other tools, not something Hatchlock needs), but a value saved from a page must stay
inert in every tool an export may reach (the KeePassXC 2.8.0 finding, entry references planted
through an extension). Refused with `INVALID_VALUE`: a username over 256 or a password over 1024
UTF-16 code units, an empty password, invalid UTF-8, unpaired surrogates, control and format
characters (C0, C1, DEL, bidi controls, line and paragraph separators), private-use and unassigned
code points, and a placeholder or reference `{NAME}` or `{NAME:…` (`{REF:P@I:…}`, `{USERNAME}`,
`{S:…}`, `{CMD:…}`). Braces alone are fine.

**Scope "may save logins".** Per pairing, off by default, granted only in the app: the user's
*Allow saving logins* on the request that a first `save` or `generate` raises, or the switch per
pairing under *Browsers* (`PUT /api/browsers/pairings/{id}/write`). Stored as `write=1` in the
pairing's file; a file of an earlier version has no scope (and such a version drops it when it
rewrites the file).

**Visibility.** Every write is a notice and a line of *Browser activity* (`what`: `saved`,
`updated`, `unchanged`, `generated`, `regenerated`), as every released secret and every `copy` is
(`password`, `totp`, `copiedPassword`, `copiedCode`, `copiedUsername`, and `card` and `identity` for `values`).

### Limits

| What | Limit | Beyond it |
|---|---|---|
| secrets (`secret` and `copy` with `password` or `totp`, `copyTotp`, `values`; `secret` with `username` is free) | 1 per second | `RATE_LIMITED` |
| secrets per unlock (all pairings together) | 20 | `CONFIRM_IN_APP`; *Allow once* in the app for each further secret |
| secrets per pairing and calendar day (all instances, file `pairings/<id>.day`, updated under a lock; a count that does not parse, or that could not be written, counts as reached) | 60 | `CONFIRM_IN_APP`, whatever the unlock budget says |
| lookups (`candidates`, `items`; `copy` with `username`, which changes the clipboard) | 10 per minute | `RATE_LIMITED` |
| pickers (`pick`) | one open at a time (all pairings); one every 10 seconds per pairing, after one without a choice 1, 2, 4, 8, 16 minutes until a choice; each counts as a lookup | `PICK_BUSY`, `RATE_LIMITED`, as lookups |
| lookups per unlock | 200 | `CONFIRM_IN_APP`; *Allow 200 more lookups* |
| an entry with the re-prompt flag (`password`, `totp`, `copyTotp`, also as `copy`, and `values` of a card or identity; not `username`, which the list shows) | a grant after a re-entry in the app | `REPROMPT` |
| proposals (`save`, `generate`) | count as lookups: 10 a minute, 200 per unlock | as lookups |
| writes (`write.confirm`) | one every 2 seconds | `RATE_LIMITED` (the proposal stays) |
| writes per unlock (all pairings together) | 10 | `CONFIRM_IN_APP`; *Allow once* in the app for each further write |
| replacements of one login's password (all pairings, file `pairings/replaced`) | 1 per calendar day | `CONFIRM_IN_APP` naming the login |
| a replacement that would drop a previous password (history full, 5) | none without the app | `CONFIRM_IN_APP` naming the login |
| writes per pairing and calendar day (all instances, file `pairings/<id>.writes`, as `.day`) | 30 | `CONFIRM_IN_APP`, whatever the unlock budget says |
| a confirmed `generate` | also one secret of the budgets above (1 a second, 20 per unlock, 60 a day) | `CONFIRM_IN_APP` (one *Allow once* covers the write and its password) |
| memory | `HeapCheck` before each write with 1 MiB plus 4 KiB per indexed website (the host index is built again after a write, within the write) | `MEMORY_LOW` |

`status` and `candidates` never count as activity for the auto-lock; a released secret counts
only while it is within the per-unlock budget. Every lock ends every session at once (within a
second; its keys are wiped) and starts the per-unlock budgets, grants and confirmations again; the
next sealed message of the extension gets `LOCKED` (or `OTHER_VAULT` after a switch), the one after
it `NO_SESSION`.

### Errors

`{"type":"error","error":"<CODE>"}` (`WRONG_CODE` adds `attemptsLeft`). The app sends it in clear
before a session, when it ends a session, and for a frame it refuses before reading it
(`TOO_LARGE`, `MEMORY_LOW`, a frame that is not JSON); inside a session an error that leaves the
session open is sealed. An error in clear is unauthenticated: the extension never deletes its key
because of one. A clear answer to a sealed request always ends the session in the extension: it
closes the port, and the app ends its side with the connection. No error ends a pairing at the
extension: only *Disconnect* (`unpair`) and *Forget* delete its key.

"Session" below is the session of one connection; "pairing" is `K_p` and the app's file for it.
The extension's messages are those of its popup.

| Code | Meaning | Session, pairing | The extension |
|---|---|---|---|
| `BAD_REQUEST` | Not a protocol message, a field missing or invalid, an unknown `type` (also from the relay, for a message it cannot read) | Sealed: the session stays. In clear: the extension ends its session | "Hatchlock could not do this (BAD_REQUEST)." A failed `pair.confirm` cancels the pending pairing |
| `TOO_LARGE` | A frame over 64 KiB (the app answers and closes the connection; the relay drops the message, or detaches the instance it was addressed to), or a sealed answer that would not fit one frame | A closed connection ends its session; sealed, the session stays | "Hatchlock could not do this (TOO_LARGE)." |
| `LOCKED` | The vault is locked or not created yet: only `status` and `open` work | Ends the session (a lock ends every session within a second; the next sealed request gets `LOCKED`, the one after it `NO_SESSION`). Pairing kept | Closes the port. "Hatchlock is locked." with *Open Hatchlock* when no instance is unlocked, else counts the vault as locked; a failed click reloads the view |
| `NO_ACCESS` | The open vault has "No browser access" turned on | At `hello`: no session. Sealed: the session stays, `unpair` still works. Pairing kept | "The open vault has "No browser access" turned on." when it holds for every instance, else counts the vault; a failed click reloads the view |
| `UNPAIRED` | The pairing is unknown, belongs to another caller, or its file is gone or holds another key (a removal in any instance) | Ends the session; the pairing is over at the app | Closes the port. "This browser is no longer connected to Hatchlock." with *Connect again* and *Forget*; the key stays until the user picks *Forget* |
| `OTHER_VAULT` | The vault was locked and unlocked again, or switched, since `hello` | Ends the session (sent once, then `NO_SESSION`). Pairing kept | Closes the port and reloads the view: the next view sends a new `hello` |
| `WRONG_INSTANCE` | `hello` named another instance handle than the one that answers | No session | That instance gets no session; when none opens, "Hatchlock could not do this (WRONG_INSTANCE)." with *Try again* |
| `SESSION_ENDED` | A sealed request was replayed, reordered, dropped, truncated or altered, under another key or direction, or its envelope is malformed | Ends the session. Pairing kept | The extension applies the same checks to every sealed answer and ends the session itself with this code. Closes the port and reloads the view; the next request sends a new `hello` |
| `NO_SESSION` | A sealed request on a connection without a session (it ended before) | No session | As `SESSION_ENDED` |
| `CONFIRM_IN_APP` | A budget is used up (secrets per unlock or per pairing and day, lookups per unlock, writes per unlock or per pairing and day): the user must allow it in the app | Sealed; the session stays | "Confirm this in the Hatchlock app, then click again." with *Open Hatchlock*; for a lookup, "Hatchlock asks you to allow more lookups in the app." |
| `REPROMPT` | The entry has the re-prompt flag: the master passphrase must be entered in the app first (a write to such an entry is refused: it is changed in the app only) | Sealed; the session stays | "This login is protected: confirm it with your master passphrase in the Hatchlock app, then click again." with *Open Hatchlock* |
| `RATE_LIMITED` | Too many requests in a short time (see "Limits"; `status` and `hello` 10 a second, `open` one per 10 s, `pair.begin` one per 30 s; the relay's `open`) | Sealed for lookups and secrets, the session stays; in clear otherwise, no session | "Too many requests at once. Wait a moment and try again." |
| `NOT_FOUND` | The `ref` is unknown, of another session or origin, or the entry no longer matches; a write's `token` is unknown, expired, cancelled, of another origin, or the vault changed since the proposal | Sealed; the session stays | "This login changed in Hatchlock. Open Hatchlock again." |
| `CONFIRM_SITE` | A `copy` of the password or code of a `site` match without `"confirmed":true` | Sealed; the session stays | Never seen: the popup confirms a `site` match naming both hosts before it copies; otherwise "Hatchlock could not do this (CONFIRM_SITE)." |
| `NO_PASSWORD` | The login has no password | Sealed; the session stays | "This login has no password." |
| `NO_TOTP` | The login has no one-time code | Sealed; the session stays | "This login has no one-time code." |
| `PAIRING_BUSY` | Another browser has a pairing pending | No session; the other pairing goes on | Closes the port. "Another browser is connecting right now. Try again in two minutes." |
| `NO_PENDING_PAIRING` | No pairing is pending on this connection: none began, it expired, or a lock ended it | No session | Cancels its pending pairing. "The code has expired. Start again." and reloads the view |
| `WRONG_CODE` | The code is wrong; `attemptsLeft` says how many tries remain | The pending pairing stays | Keeps the pairing open: "Wrong code. 2 attempts left." |
| `PAIRING_FAILED` | The third wrong code ended the pending pairing | No session | "Connecting failed after three wrong codes. Start again." and reloads the view |
| `MEMORY_LOW` | The app has too little free memory; nothing was done | In clear, before the request is read: the app keeps its session, the extension ends it | Closes the port. "Hatchlock is low on memory. Restart Hatchlock." |
| `NO_WRITE` | The pairing may not save logins; the app asks the user (once per unlock) | Sealed; the session stays | "Allow this browser to save logins in the Hatchlock app, then click again." with *Open Hatchlock* |
| `READ_ONLY` | The open vault is read-only, or the login was written by a newer version | Sealed; the session stays | "This vault is read-only. Nothing was saved." |
| `NOT_SECURE` | A new login for an `http` page; a card for an `http` page (`items`, `values`) | Sealed; the session stays | "Hatchlock saves new logins only for https pages." (a card is never asked for there) |
| `LOOKALIKE` | The page imitates a saved site (`host` names it; bare for `pick`, `items` and `values`) | Sealed; the session stays | "This page imitates <host>. Nothing was saved." |
| `AMBIGUOUS` | Several logins of this origin have this username | Sealed; the session stays | "Several logins match. Change it in the Hatchlock app." |
| `GENERATED_ENTRY` | The target's password is generated; a typed password or a passphrase is not saved into it | Sealed; the session stays | "This login has a generated password. Change it in the Hatchlock app." |
| `INVALID_VALUE` | A value is not plain text, empty or too long, or the generator options are invalid | Sealed; the session stays | "Hatchlock cannot save this value from the page." |
| `PICK_BUSY` | The app shows a picker for another browser or page | Sealed; the session stays | "Hatchlock is waiting for a choice for another page. Choose or cancel it there first." with *Open Hatchlock* |
| `NO_IDENTITIES` | `values` of an identity from a pairing that may not fill identities; the app asks the user (once per unlock) | Sealed; the session stays | "Allow this browser to fill identities in the Hatchlock app, then click again." with *Open Hatchlock* |
| `NO_VALUE` | The card or identity has none of the parts `values` asked for | Sealed; the session stays | "This entry has none of the details this form asks for." |
| `UNAVAILABLE` | The app cannot do it: the bridge is not ready (`hello`, `pair.begin`), the pairing file cannot be written (`pair.confirm`, `unpair`), no clipboard tool (`copy`, `copyTotp`; nothing is counted), or the tool failed or hung after it got the value (counted, fail closed) | At `hello` and in a pairing: no session, nothing stored. Sealed: the session stays, the pairing is kept | "Hatchlock could not do this (UNAVAILABLE)."; after *Disconnect*, "This browser forgot its connection. Hatchlock could not be told …" (the key is deleted here all the same) |

The relay answers these itself, in clear (see "The relay"):

| Code | Meaning | The extension |
|---|---|---|
| `PROTO_MISMATCH` | A request of the relay's own without `"proto":2` (an extension of another protocol version) | Never sends one; it fails with its own `PROTO_MISMATCH` against a relay of another version: "This extension and the Hatchlock app do not fit together. Update both to their latest versions." |
| `NOT_ATTACHED` | An instance message for an instance this port has not attached, or whose attach ended as the message came (in that instance's envelope) | Drops it: it sends instance messages only on a channel it holds, and a channel that just ended has no one waiting |
| `BUSY` | 16 requests of the relay's own were waiting; answered in the request's turn | That request fails alone: "Too many requests at once. Wait a moment and try again." |
| `ATTACHED` | `attach` of an instance this port has attached already | Never sends one (overlapping views share one attach); that instance gets no session |
| `TOO_MANY` | `attach` with 8 instances attached | That instance gets no session; the code is shown with *Try again* when none opens |
| `NOT_RUNNING` | The instance of an `attach` is not live, or fails the relay's checks of its files and socket | That instance gets no session; when none opens, the code is shown with *Try again* |
| `RUNNING` | `open` while an instance is live | Reloads the view, no message |
| `NOT_INSTALLED` | `open` from a relay that does not run from an installation | "This Hatchlock is not an installed package. Start it yourself." |
| `START_FAILED` | `open` found no way to start the app | "Hatchlock could not be started from the browser. Start it yourself …" |

The extension also has codes of its own that never cross the bridge: `ROGUE` (the `hello` MAC does
not verify: "This is not your Hatchlock.", the port is closed and nothing is sent), `PROTOCOL` (an
answer that does not follow this protocol: the session ends), `NO_HOST` and `HOST_EXITED` (the
relay is not registered, or it exited), `TIMEOUT` (a request of the relay's own fails alone and its
place in the order is kept, so its late answer is consumed and dropped; more than 8 such end the
port; for an instance message that instance alone is detached), `DETACHED` (the relay detached that instance),
`CLOSED` (the port ended) and `PROTO_MISMATCH` (above).
