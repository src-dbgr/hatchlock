# Concept: browser extension

*Status: draft for review, December 2026. Nothing in this document is implemented. It decides the
architecture before any code is written and is meant to be attacked: every channel, key and rule is
stated so that a review can check it. Section numbers of the form "DESIGN 10" refer to
[DESIGN.md](../../DESIGN.md), which describes what the code does; "API" refers to
[docs/API.md](../API.md), "F7 §9.4" to [docs/vault-format-7.md](../vault-format-7.md), "EM2 4.2" to
the concept [entry-model-2.md](entry-model-2.md) and "UR 6" to the concept
[unlock-and-recovery.md](unlock-and-recovery.md). Sources are listed in section 14; `[n]` cites
them.*

Hatchlock has no way to fill a login into a web page. The user searches the vault in the
Hatchlock tab, copies the password, switches tabs and pastes. Every manager people move from
(Apple Passwords, Bitwarden, 1Password, Proton Pass, KeePassXC) fills from the page or the
toolbar, and the lack of it is the largest obstacle to moving in. Autofill is also the place where
password managers have failed most often: autofill without interaction, filling into hidden
iframes, offering credentials on lookalike or downgraded pages, clickjacked inline menus, and
local channels between extension and app that any process could use [10][11][12][13][14][15][17].

This concept adds a browser extension that asks the running Hatchlock app for the logins of the
current site and fills one on an explicit click. It keeps the security model of DESIGN.md: the vault
is opened and unlocked only by the app, no network, no cloud, nothing new listening on a TCP port.

## 1. Goals and non-goals

Goals:

1. **Fill a login** (username and password) into the page of the active tab, on an explicit click,
   from the entries whose websites match the page's origin.
2. **One-time codes:** copy the current TOTP code of the matched entry, or fill it into a code field.
3. **Chrome and Firefox first** (Edge, Brave and other Chromium browsers with the Chrome build),
   on macOS, Windows and Linux.
4. **No new attack surface for web pages:** nothing a page can reach that it cannot reach today.
5. **Least privilege:** the extension can ask for the candidates of one origin and for one secret
   at a time. It cannot list the vault, search it, export it, change it or unlock it.
6. **The user stays in control:** pairing of each browser profile is confirmed in the app, every
   pairing can be revoked there, and the app shows what the browser asked for.

Non-goals (this concept):

* Unlocking from the extension or from a page. The master passphrase, the key file and a passkey
  are entered in the Hatchlock app only (section 4.4).
* Filling without a user gesture (no "fill on page load", ever).
* Cards, identities and other entry kinds (later, section 11).
* Saving logins and generating passwords from the page: outlined only (section 9).
* Safari and mobile browsers (section 10.4, 10.5).
* Passkeys (WebAuthn) for websites.

## 2. What exists today

* **The app** is a Java 25 process that opens one vault folder (`~/.hatchlock/` by default), serves
  the web UI and the API on `http://127.0.0.1:<random port>`, and opens the browser at it
  (DESIGN 10, API). One instance runs per vault folder; it writes `proto`, `port`, `token` and
  `folder` into `<id>.instance` in a per-user, local, never-synced, owner-only folder and holds
  `<id>.lock` beside it for its whole life (DESIGN 9.4). There is no native window: the web UI in a
  browser tab *is* the app's user interface.
* **The session token** (256 bits) authorises every API request; it is sent in an
  `Authorization` header, never a cookie. `Host` and `Origin` are checked, CORS is never sent, the
  CSP is strict and the UI cannot be framed (DESIGN 10, API "Security rules"). A second start proves
  the running instance with `POST /api/instance`, an HMAC challenge, and never sends the token.
* **Secrets in memory:** the JVM runs with Epsilon GC (non-moving), no attach, no core dump;
  secrets are `char[]`/`byte[]` and wiped after use (DESIGN 7). Passwords leave the API as raw bytes
  of a `POST` response; one-time codes are computed in the backend and only the digits leave
  (EM2 4.1).
* **Entries** (format 7) have 0 to 20 URL objects `{"url": …, "ext", "crit"}`; the first is the main
  website. Format 7 neither parses nor normalises the URL; matching rules "arrive later in `ext`"
  (F7 §9.4, EM2 3.4). `vault/Hosts.siteOf` turns a URL into a lower-case host without `www.` for
  import duplicates and titles; it is not a security matcher.
* **Re-prompt:** an entry with `reprompt` releases a password, hidden value or code only within the
  two minutes after a re-entry of the master (EM2 4.2, API "Re-prompt").
* **Auto-lock** after 5 minutes without activity and lock on wake (DESIGN 10).
* **Threat model** (DESIGN 1): malware running as the user while the app runs is out of scope.

## 3. Transport

### 3.1 Options

| | A. Localhost HTTP/WebSocket API | B. Native messaging to a relay, relay to the app over loopback TCP | **C. Native messaging to a relay, relay to the app over a Unix domain socket (chosen)** |
|---|---|---|---|
| Who can reach the app | every local process of every user, every web page (blocked only by a credential) | as A for the TCP port; the extension cannot be reached by pages | only processes of the user (owner-only folder); pages and other users cannot connect at all |
| How the extension finds the app | must know the port: a fixed port (squattable) or a discovery file the extension cannot read | the relay reads the instance file | the relay reads the instance folder |
| Who may call | anyone who learns the credential | only our extension IDs (`allowed_origins`/`allowed_extensions` [19][20]) | same as B |
| Impersonation of the app | any process that binds the port first (the 2015 1Password mini attack [13]) | a process that binds a free port | a process of the same user only (out of scope) |
| Browser-side constraints | MV3 service workers may open WebSockets; extension host permission for `127.0.0.1`; mixed-content and private-network-access rules | `nativeMessaging` permission; host manifest registered per browser | same as B |

Option A was rejected. A loopback HTTP endpoint for the extension would be reachable by every web
page the user visits (cross-origin `fetch` to `127.0.0.1` is only partly restricted) and by every
local account, and the extension cannot authenticate the listener without a pairing that then
carries all the weight; the Tavis Ormandy series of findings against extension-to-binary channels
and 1Password's analysis of its old localhost WebSocket show how this goes wrong [13][16]. The web
UI already pays this price; the extension should not add a second door of that kind.

Option B keeps a TCP listener. Option C replaces it by a socket file in the private instance folder
of DESIGN 9.4: other accounts cannot open the folder, the file system enforces it, and there is no
`Host`, `Origin`, DNS rebinding or port squatting to defend. Java has supported Unix domain sockets
(`SocketChannel` with `UnixDomainSocketAddress`) on Linux, macOS and Windows 10/Server 2019 and later
since JDK 16 [30].

### 3.2 Decision

```
extension (background) ── native messaging (stdio, JSON) ──▶ hatchlock-bridge (relay, started by the browser)
                                                                 │  Unix domain socket in the private instance folder
                                                                 ▼
                                                            Hatchlock app (the instance of the vault folder)
```

* **The relay** (`hatchlock-bridge`) is a native messaging host [19][20][21]: the browser starts it
  with `connectNative` and keeps it running while the port is open. It is part of the Hatchlock
  installation (section 10.2). It holds no key and no vault; it forwards opaque, end-to-end
  protected frames (section 4.3) between the extension and the app, and adds one fact the extension
  cannot forge: the caller's origin as the browser passed it (Chrome and Edge: first argument
  `chrome-extension://<id>/`; Firefox: the add-on ID as second argument [19][20]).
* **The bridge socket** is `b-<first 32 hex characters of the instance id>.sock` in the
  `instances` folder, created by the app at start beside `<id>.instance`, deleted when it stops.
  The short name keeps the path within the `sun_path` limit (104 bytes on macOS, 108 on Linux and
  Windows); if the full path is still too long (a very long home path), the app starts without the
  bridge and the UI says why. The instance file gets one more line, `bridge=1`, so a relay knows the
  instance offers it; readers ignore unknown keys (API "One instance per vault directory").
* **Access control** is the folder: owner-only, checked and repaired at every start (DESIGN 9.4).
  The socket file inherits it (Windows: the protected DACL of `instances`). The app additionally
  refuses to serve the bridge if `instances` is not private, exactly as web mode does today.
* **Message size:** native messaging allows 1 MB from host to browser [19][20]; bridge messages are
  small (a candidate list is capped at 50 entries), so this never binds.

### 3.3 Finding the app

The relay lists the live instances in the instances folder (a `.instance` whose `.lock` is held,
DESIGN 9.4) that announce `bridge=1`:

* **Exactly one:** it connects to that one.
* **Several** (several vault folders open at once): a paired extension sends the instance id it
  was paired with (section 4.1), and the relay picks that one. For pairing, the relay sends
  `pair.begin` to every live instance; each unlocked one shows its own code in its own UI, and the
  code the user types selects the vault. A status reply never lists the instances.
* **None:** the relay answers `NOT_RUNNING`. The popup shows "Hatchlock is not running" and a
  button *Start Hatchlock*. On that click (a user gesture in the extension's own UI) the relay starts
  the installed app without arguments, exactly as the user would (default vault folder); the app
  opens its UI in the browser for the unlock. The relay never starts it on its own, never passes
  arguments from the extension, and allows one start per 10 seconds.

### 3.4 The app is locked

A locked app answers `LOCKED` and nothing else. The popup shows "Hatchlock is locked" and a button
*Open Hatchlock*, which asks the app (through the relay; one request per 10 seconds) to bring its UI
to the front, which the app does by opening its own address in the default browser, as a second
start does today. **The extension never shows a field for the master passphrase**, and no page ever
gets one: an unlock prompt inside a page or an injected frame would teach users to type the master
where a page can imitate it. The unlock happens in the Hatchlock tab (the web UI), whose origin
`http://127.0.0.1:<port>` is the app's own, or with `hatch` in a terminal.

The same applies to re-prompt (section 5.4) and to approving a pairing (section 4.1).

### 3.5 What the relay costs

The relay is a process per browser profile while the extension's port is open. Implemented in
Java it is a second, small JVM (the packaged runtime, without the hardened restart of DESIGN 7.2,
because it never sees plaintext secrets: section 4.3). Its start time (a few hundred milliseconds)
is paid once per browser session, since the port stays open; Chrome keeps the extension's service
worker alive while a `connectNative` port is open and messages flow (Chrome 105 and later [22]), and
the extension reconnects in `onDisconnect`. A native relay (Rust, Go) would start faster and be
smaller, but adds a toolchain and a second implementation of the instance-file rules; see the open
questions (section 13).

## 4. Pairing and message protection

### 4.1 Pairing a browser profile

Every browser profile in which the extension is installed is paired separately (each profile has
its own extension storage). Pairing needs an unlocked vault and the user at both the app and the
extension:

1. The user clicks *Connect to Hatchlock* in the extension popup. The extension sends
   `pair.begin {browser: "Chrome", label: "<profile name the user may edit>", version}` in clear.
2. The relay adds the caller origin from its arguments. The app (unlocked; otherwise `LOCKED`)
   creates a pending pairing with a fresh random 6-digit code and shows it **in the Hatchlock UI**,
   together with the browser, the label and the extension origin: "A browser asks to connect.
   Chrome, extension `chrome-extension://…/`. Code 482 913". Only one pairing can be pending; it
   expires after 2 minutes. `pair.begin` is limited to one per 30 seconds.
3. The user types the code into the extension popup. The extension sends `pair.confirm {code}`.
   The app compares in constant time; three wrong codes end the pending pairing.
4. On success the app creates the pairing record and returns `{pairingId, instanceId, K_p}`
   once, where `K_p` is 32 bytes from the app's DRBG (`Randomness.drbg()`).

The code flows from the app to the user to the extension (as the iCloud Passwords extension does
with its six-digit code [9]), not the other way: what the user approves in the app is bound to the
popup they are looking at. A second extension, or a second profile, that calls `pair.begin` at the
same moment cannot complete the pairing without the code shown in the app.

`K_p` crosses the relay once in clear (step 4). The relay is part of the installation and runs as
the user; anything that could read that pipe could also read the extension's storage or the app's
memory (same-user malware, out of scope). A key agreement (X25519, ML-KEM) would protect only
against that excluded attacker and would bring public-key cryptography into a design that has none
(SECURITY.md); it was rejected.

**The pairing record** is stored **in the vault** as an encrypted, authenticated vault setting
(like the card number hint setting, API `/api/settings`): `{pairingId, label, browser,
extensionOrigin, created, lastUsed, K_p}`. In the vault the keys are protected by the master like
every secret, covered by the manifest (rollback of a revocation is detected as tampering), and a
stolen copy of the user's home folder does not contain usable pairing keys. Consequences: a pairing
belongs to one vault (switching vaults needs one pairing per vault), and pairing requests can only
be checked while the vault is unlocked, which is the only time they could be answered anyway.
Whether pairings should rather be per installation is an open question (section 13).

**The extension** keeps `K_p` as a non-extractable WebCrypto key (HKDF base key) in the
extension's IndexedDB, so extension code can use it but cannot read its bytes back (CryptoKey
objects are structured-cloneable [31]); `pairingId` and `instanceId` go to `storage.local`. Nothing
is stored with `storage.sync`, so a pairing never follows the browser account to another machine.

**Revocation:** the app's settings list every pairing with its label, browser, extension origin,
creation and last use; *Remove* deletes the record, and the next request of that extension fails
with `UNPAIRED`. *Disconnect* in the extension deletes its key and tells the app, which removes the
record. Uninstalling the extension deletes its storage; the record stays until the user removes it
(the list shows "last used" for that reason). Changing the master or a re-key (UR 9) keeps
pairings; *Remove all browser pairings* is offered next to them.

### 4.2 Sessions

Each `connectNative` port opens a session:

```
extension → app   hello  {pairingId, n_e}                     n_e: 32 random bytes
app → extension   hello  {n_a, mac = HMAC-SHA-256(K_h, n_e || n_a || O)}
K_h               = HKDF-SHA-256(IKM = K_p, salt = n_e || n_a,
                                 info = "hatchlock/bridge/v1/hello" || 0x00 || O, 32 bytes)
K_enc             = HKDF-SHA-256(IKM = K_p, salt = n_e || n_a,
                                 info = "hatchlock/bridge/v1/session" || 0x00 || O, 32 bytes)
```

`O` is the extension origin the relay reported for this connection; the app compares it with the
pairing record's `extensionOrigin` and refuses a mismatch. The `hello` MAC lets the extension check
that it talks to the app that holds its pairing, not to some other program behind the host name.
`O` is encoded as its ASCII bytes; the exact encoding and labels are fixed with known-answer vectors
when implemented, as for the other derivations (DESIGN 2.2).

### 4.3 Messages

Every message after `hello` is

```
{ "s": <session sequence, starting at 1>, "c": base64(AES-256-GCM(K_enc, nonce = dir || s, plaintext = JSON)) }
```

with `dir` one byte (extension→app `0x01`, app→extension `0x02`) and the sequence as 11 bytes, so a
nonce is never reused under one session key. Each side accepts only the next sequence number of its
direction: a replayed, reordered or dropped message ends the session, and the extension opens a new
one. GCM authenticates the message; a session is bound to one port and dies with it (and with every
lock of the vault).

Why encrypt a channel that is a local pipe:

* The MAC is what authorises a request (only a paired extension can ask). Authentication without
  encryption would already give that.
* Encryption costs nothing in WebCrypto or Java and makes the relay a pipe without secrets: it
  never sees a password in clear, needs no memory hardening, logs nothing that matters, and a bug
  or a replaced relay binary cannot read or alter secrets in transit without `K_p`. KeePassXC-Browser
  encrypts its native messages for the same reason [1].
* It does not protect against malware running as the user (which can read the extension's storage
  or the app's memory), and the design does not claim that.

Only AES-GCM, HKDF and HMAC with SHA-256: symmetric primitives already used in the vault
(SECURITY.md), available in WebCrypto in every target browser.

## 5. What the extension may ask for

### 5.1 The bridge API

A separate, small API, implemented by the app behind the bridge socket. It does **not** reuse the
session token or any endpoint of the HTTP API (export, edit, settings and unlock stay out of reach),
and the HTTP API does not accept bridge credentials.

| Request | Needs | Answer |
|---|---|---|
| `status` | nothing (clear text) | `NOT_RUNNING` (from the relay), `LOCKED`, `UNLOCKED`; nothing else (no vault name, no entry count) |
| `open` | nothing; one per 10 s | the app brings its UI to the front (3.4) |
| `pair.begin`, `pair.confirm` | unlocked; limits of 4.1 | 4.1 |
| `candidates {url}` | session | up to 50 `{ref, title, username, matchedUrl, match, reprompt, hasTotp}` for this URL (section 6) |
| `secret {ref, url, what: "password" \| "username" \| "totp"}` | session, user gesture (5.2) | one value |
| `copyTotp {ref, url}` | session, user gesture | `204`; the app copies the code (5.3) |
| `unpair` | session | removes the record |

* **`ref`** is a random handle valid for one session and one URL, not the entry's id. A `secret`
  request is answered only if the app computes the same match again for the URL in the request
  (same entry, same rules); a `ref` from another session or another URL is refused.
* **No listing, no search, no bulk.** There is no request that returns more than the candidates of
  one URL, and no request that returns more than one secret. There is no write request in the MVP.
* **The URL is the browser's**, not the page's: the background takes it from the sender information
  the browser attaches to messages (`sender.url`, `sender.origin`, `sender.frameId`, `documentId`)
  and from the tabs API, never from a value the content script reports (section 7.1).

### 5.2 User gesture

A `secret` or `copyTotp` request is sent only in response to a click in the extension's own UI
(the toolbar popup or a keyboard command, section 7.2). The app cannot verify this; it is a rule of
the extension, and its enforcement is in the extension's code. The app adds what it can enforce:

* **Rate limits per pairing:** `candidates` 60 per minute; `secret` and `copyTotp` together 1 per
  second and 20 per 10 minutes. Beyond that the app answers `CONFIRM_IN_APP` and shows in its UI
  "The browser `<label>` asked for 21 passwords in 10 minutes. Allow for 10 more minutes /
  Remove the pairing". This bounds what a compromised extension can drain unnoticed (section 12).
* **A visible record:** the app keeps, in memory only, the last 100 bridge requests that returned a
  secret (time, pairing label, URL host, entry title) and shows them under *Browser activity*. It
  writes no log file.

### 5.3 One-time codes

`copyTotp` makes the **app** copy the code to the system clipboard with the mechanism of
`hatch totp --copy` (`cli/SystemClipboard`: the platform's clipboard tool, cleared after 20 s if it
still holds the code). The code never enters the extension, and the extension needs neither
`clipboardWrite` nor `clipboardRead`. Filling a code into a field (`secret … what: "totp"`) is
allowed with the same gesture; a code is worth one period.

### 5.4 Re-prompt

An entry with `reprompt` is listed (title, username, the flag), but `secret` and `copyTotp` for it
answer `REPROMPT` unless the app's two-minute re-prompt window is open (EM2 4.2). The popup then
offers *Open Hatchlock*: the user re-enters the master in the app (as for any re-prompt), and can
fill within the window. The extension never asks for the master (3.4).

### 5.5 Activity and auto-lock

`candidates` and `status` **do not count as activity**: opening pages must not keep the vault
unlocked (the same rule as `GET /api/state` and the code view, DESIGN 10). A successful `secret`
counts, because it is a deliberate act of the user. Every lock ends every bridge session; the
extension learns it with its next request (`LOCKED`).

## 6. Domain matching

### 6.1 Principles

* Matching runs **in the app**, on the URL the extension sends, against the URL objects of the
  entries. The extension gets no list of websites to match itself.
* **No fuzzy matching**, no "similar name", no title matching. A lookalike domain gets no candidate;
  that silence is the main phishing defence, as it is for every manager that fills by origin.
* The rules are fixed and documented; a deviation for one URL is stored on that URL object
  (6.5), never guessed.

### 6.2 Parsing

* **Page URL:** parsed by the browser (WHATWG URL [25]); the extension sends `scheme`, `host`
  (ASCII, punycode A-labels as the URL parser produces them) and `port` (explicit or the scheme's
  default). Only `https:` and `http:` pages are considered; `file:`, `data:`, `blob:`, `about:`,
  extension and browser pages, and every opaque origin (sandboxed documents) get no candidates.
* **Stored URL:** parsed by the app with the same rules: a URL without a scheme (`example.com/login`,
  as importers produce them) is read as `https://`; the host is converted to ASCII with IDNA
  (UTS 46, non-transitional) and lower case; userinfo, path, query and fragment are ignored for
  matching; a URL that does not parse, or has another scheme (`android://`, `iosapp://`), matches
  nothing. `Hosts.siteOf` (prefix `www.` removed) is not used for matching.
* **Registrable domain** (eTLD+1, "site" [25][26]) is computed with the Public Suffix List [24],
  **both sections** (ICANN and PRIVATE): `alice.github.io` and `bob.github.io` are different
  sites, as browsers treat them. The list is a snapshot shipped in the jar and updated with every
  release (Hatchlock makes no network requests). The list changes a few times a week [24]; a suffix
  added after the snapshot makes two sites look like one until the next release, so the release
  checklist updates it (finding 22).

### 6.3 Rules

For a page with scheme `S`, host `H`, port `P` and stored URL with scheme `S'`, host `H'`, port `P'`:

| Case | Matches when | Kind shown |
|---|---|---|
| `H` and `H'` are equal | `S`/`S'` rule below and port rule below | `exact` |
| `H` is a subdomain of `H'` or the reverse, or both have the same registrable domain | `H'` has a registrable domain (not an IP, not a bare public suffix), the URL object does not say `host` (6.5), scheme and port rules | `site` |
| `H` or `H'` is an IP address (v4 or v6) or `localhost` | only exact host and exact port | `exact` |
| `H'` is itself a public suffix (`github.io`, `co.uk`) | never | – |

* **Scheme:** an `https:` page matches stored `https:` URLs (and stored URLs without a scheme). An
  `http:` page matches only stored URLs that say `http:` explicitly, and only `exact`; the popup then
  marks the fill "not encrypted". Credentials saved for `https:` are never offered on `http:`, so an
  attacker who controls an unencrypted page (or injects into one) cannot harvest them; this is the
  downgrade of Silver et al. [10].
* **Port:** with an explicit port in the stored URL, the page's port must be equal. Without one, the
  page must be on the scheme's default port (443 or 80). A service on `example.com:8443` is a
  different thing from `example.com` and must be stored with its port.
* **Order:** `exact` before `site`; within each, the main website (first URL object) before the
  others; then favourites; then title. The popup shows the matched host next to each candidate when
  it differs from the page's host ("from `accounts.example.com`").
* **Several websites per entry** (F7 §9.4, up to 20): every URL object is matched; the best match
  of the entry counts; the entry appears once.

### 6.4 Internationalised and lookalike names

Comparison is on ASCII (A-label) hosts only, so `xn--pypal-4ve.com` never equals `paypal.com`.
Where a host contains A-labels, the popup shows the host as the browser's address bar does: Unicode
only if the label passes the same tests as Chromium's IDN display policy [27], otherwise punycode;
the MVP simply shows the punycode next to the Unicode form. No homograph can produce a candidate,
because candidates require an equal registrable domain.

### 6.5 Per-URL rules in `ext`

Format 7 reserves `ext` on URL objects for exactly this (EM2 3.4, F7 §9.4). The concept uses one
key, written by the app's entry editor:

* `"match": "host"`: only `exact` matches for this URL (for a site where subdomains belong to
  different parties, or the user wants a login to stay on `accounts.example.com`).
* `"match": "never"`: the URL is shown on the entry but never matches (a website kept for
  reference).

An unknown `match` value matches nothing (fails closed). Shared-credential groups (domains that use
one login backend, such as Apple's `shared-credentials.json` [29]) are a later phase (11): shown as
"related site" below the matches, never filled without the user choosing it.

### 6.6 Frames

* **Default:** the top-level document only. Candidates are computed for the top frame's URL.
* **Same-origin iframes** (same scheme, host and port as the top frame) are treated as the top
  frame: a login form in such a frame can be filled.
* **Cross-origin iframes** (a login widget of an identity provider embedded in a shop) are not filled
  in the MVP. Later (11): candidates are computed for the **frame's own** URL, never the top's, and
  the popup names both origins ("Fill into `login.idp.example` inside `shop.example`?"). This
  follows the findings that iframe filling turns one embedding page into a credential harvester
  [11][14][15].
* **Sandboxed and opaque-origin documents** (CSP `sandbox`, `<iframe sandbox>`, `data:`,
  `about:blank` inheriting nothing) are never filled; KeePassXC-Browser had exactly this bug
  (CVE-2025-65203) [15].

## 7. Filling

### 7.1 Who does what in the extension

* **Background** (service worker in Chrome, event page in Firefox MV3 [23]): holds the session with
  the app, decides, and is the only part that sees a secret.
* **Popup** (`action` popup, an extension page): lists candidates and takes the click.
* **Fill script:** injected with `scripting.executeScript` into exactly one document, addressed by
  `documentId` (Chrome 106 and later [22]) or by tab and frame id, at the moment of the fill, with
  the value as an argument. There is **no permanent content script** in the MVP and no message
  channel a page could talk to (no `externally_connectable`, no `window.postMessage` listener).
* **Permissions (MVP):** `nativeMessaging`, `activeTab`, `scripting`. `activeTab` grants access to
  the active tab only after the user invokes the extension (toolbar click or command) and only for
  that site [22]; no `<all_urls>` host permission, no install warning about reading all sites. No
  `clipboardWrite`, `storage` only for the pairing ids.

### 7.2 The fill, step by step

1. The user clicks the toolbar button (or presses the extension's keyboard command).
2. The background reads the active tab's URL and top document id from the tabs API, and sends
   `candidates`.
3. The popup shows the candidates (title, username, matched host, re-prompt and TOTP marks).
4. The user clicks one. The background sends `secret` for the username and the password.
5. The background injects the fill script into the same `documentId`. Before writing, the script
   checks again that the document's origin is the one the candidates were computed for (a
   navigation in between aborts), finds the login form (the focused field's form, else the single
   visible form with one password field), and checks every target field (7.3).
6. It sets the values through the native value setter and dispatches `input` and `change`, so
   frameworks see them. It never submits the form.
7. The background and the script drop every reference to the values. The popup closes.

The popup is a surface of the browser, not of the page: a page cannot cover it, change its opacity
or move it under the cursor, which is why the MVP has **no inline menu in the page** (7.4).

### 7.3 Field checks before writing

A value is written only into a field that is:

* an `<input>` of type `password` (the password) or `text`/`email`/`tel` (the username), or a field
  marked `autocomplete="one-time-code"` (a code), enabled and not read-only;
* connected, inside the viewport, at least 8×8 CSS pixels, with `visibility: visible`, `display`
  not `none` and a computed opacity of 1 on the field and every ancestor up to the root (opacity on
  `html`/`body` included, the variant Tóth used [12]);
* the topmost element at its centre (`document.elementsFromPoint`), so no overlay sits on it;
* where the browser supports IntersectionObserver v2 visibility tracking, reported visible [28].

If any check fails, nothing is written and the popup says "The login form is hidden or covered on
this page". A page can still read a filled field with its own scripts; that is inherent in filling
and the reason why matching (6) is strict.

### 7.4 Inline menu (later)

An icon or menu inside the page is what users expect from Bitwarden or 1Password, and what the 2025
DOM-based extension clickjacking research broke in most managers: the page made the extension's
injected UI transparent or covered it and let the user click it unknowingly [12]. When it comes
(phase 2), it follows these rules:

* It is shown only for a visible, focused field, inside a **closed** shadow root, in the top layer
  (`popover`), with style changes watched (`MutationObserver` on the host, `html` and `body`) and
  the checks of 7.3 repeated on every show and before every click is acted on. A closed shadow root
  hides the UI from the page's selectors but is not a security boundary by itself [28].
* **It never fills.** A click on it opens the extension's own UI (the popup, or a small extension
  window positioned next to the field), where the user picks the entry. Tóth names a separate
  window as the safest design [12]; the cost is one more click.
* No inline UI in cross-origin frames.

## 8. Secrets in the extension

* **Nothing secret at rest** except `K_p` (non-extractable, 4.1). Passwords, codes and candidate
  lists are never written to `storage.local`, `storage.session`, IndexedDB, the cache or a file.
* **Lifetime in memory:** a password exists as a JavaScript string in the background and in the fill
  script for the duration of one fill (step 4 to 7 of 7.2). JavaScript strings cannot be wiped; the
  browser's process memory is outside the hardening of DESIGN 7, as it already is for the web UI
  (DESIGN 10, "What the web UI costs"). Candidate lists live while the popup is open.
* **The session key** `K_s` is a non-extractable CryptoKey in the background's memory; when the
  service worker is stopped it is gone and the next request opens a new session (4.2).
* **DOM:** the only secrets that reach a page are the values written into the chosen fields. The
  popup never puts a password into its own DOM (no "show password" in the MVP).
* **Clipboard:** the extension does not use the clipboard; codes are copied by the app (5.3). A
  later "copy password" goes the same way.
* **Logging:** the extension and the relay log no message content, URL, title or username; the
  release build contains no `console` calls on the message path. Errors are reported as codes.
* **Remote code:** none (MV3 forbids remotely hosted code); the extension loads nothing from the network and
  needs no host permission for any server.

## 9. Saving logins and generating passwords (later phase, outline)

* **Generate and fill:** on a sign-up page, the popup offers *Generate a password for this site*.
  The app creates a **generated** entry (a token, the default kind, README) for the page's origin and
  the username the user types in the popup, then returns the password for one fill. The entry
  exists before the password is used, so a failed sign-up leaves an entry, never a lost password.
* **Save a login:** *Save this login* in the popup, on the user's click, reads the username and
  password from the visible login form (7.3 rules) and sends `save` to the app, which creates a
  **stored** entry, or proposes an update of an existing one, and asks for confirmation **in the
  popup** with the target entry shown. No automatic capture on form submit in that phase (reading
  every submitted form needs a content script on every page and turns a page's fake form into an
  injection path).
* Both need a new pairing scope `write`, granted separately in the app, and their own rate limits.
  The KeePassXC 2.8.0 finding (entry references injected through entries the extension creates)
  is a reminder that every write path is an injection path: values from the page are plain text and
  never interpreted [15].

## 10. Distribution

### 10.1 The extension

* **Its own repository** (name open, 13): a TypeScript MV3 extension, GPL-3.0 like Hatchlock, one
  code base with a Chrome build (also Edge, Brave and other Chromium browsers) and a Firefox build
  (`browser_specific_settings.gecko.id` fixed; MV3 `background.scripts` for Firefox,
  `background.service_worker` for Chrome [23][32]).
* **Chrome Web Store:** a developer registration with a one-time fee [33]; review takes days to
  weeks, longer for sensitive permissions [33]; the manifest `key` keeps the extension id stable for
  development builds [22].
* **Microsoft Edge Add-ons:** no registration fee [34]; the published id can differ from the
  development id, so the host manifest lists both [21].
* **Firefox AMO:** every release must be signed by Mozilla (listed or self-distributed); signing can
  include a manual review [32]. Firefox for Android has no native messaging [32] and is not
  supported.
* **Reproducible builds** and the store listing linking the tagged source, so a reviewer can check
  that the store package is the published code; the store accounts use hardware-key two-factor
  authentication (a hijacked store account can ship a malicious update to every user, section 12).

### 10.2 Registering the native host

The host manifest (`name: "app.hatchlock.bridge"`, `type: "stdio"`, absolute `path` to the relay,
`allowed_origins: ["chrome-extension://<Chrome Web Store id>/", "chrome-extension://<Edge id>/"]`;
Firefox: `allowed_extensions: ["<gecko id>"]`) must be placed where each browser looks [19][20][21]:

| System | Chrome | Edge | Firefox |
|---|---|---|---|
| macOS (user) | `~/Library/Application Support/Google/Chrome/NativeMessagingHosts/` | `~/Library/Application Support/Microsoft Edge/NativeMessagingHosts/` | `~/Library/Application Support/Mozilla/NativeMessagingHosts/` |
| Linux (user) | `~/.config/google-chrome/NativeMessagingHosts/` | `~/.config/microsoft-edge/NativeMessagingHosts/` | `~/.mozilla/native-messaging-hosts/` |
| Linux (system, `.deb`) | `/etc/opt/chrome/native-messaging-hosts/` | `/etc/opt/edge/native-messaging-hosts/` | `/usr/lib/mozilla/native-messaging-hosts/` |
| Windows | registry `HKCU\Software\Google\Chrome\NativeMessagingHosts\app.hatchlock.bridge` = path of the manifest | `HKCU\Software\Microsoft\Edge\NativeMessagingHosts\…` (Edge also reads Chrome's keys) | `HKCU\Software\Mozilla\NativeMessagingHosts\…` |

Chromium, Brave and others have their own folders; the app knows the common ones.

**Decision: the app registers the host on the user's request**, not silently: *Settings → Browser
extension → Set up browsers* (and `hatch browser setup`, `hatch browser remove`) writes the user-level
manifests (Windows: `HKCU` keys and a manifest in `%LOCALAPPDATA%\Hatchlock\`) for the browsers it
finds, and shows what it wrote. This works the same for every package (`.dmg`, `.msi`, `.zip`,
`.deb`, `.tar.gz`, the jar), needs no administrator rights, and is undone by the same screen. The
`.deb` may additionally install the system-wide manifests. The manifests are written owner-only and
point to the relay inside the installed app:

* **macOS:** the relay must not run from a translocated or quarantined location: the app offers
  setup only when it runs from `/Applications` (or `~/Applications`) and refuses otherwise ("Move
  Hatchlock to Applications first"), because Gatekeeper path randomisation would leave the manifest
  pointing at a temporary path.
* **Windows `.zip` and Linux `.tar.gz`:** the path is wherever the user unpacked it; moving the
  folder breaks the bridge until setup runs again (the popup says "Hatchlock's browser connection
  is not set up").

**Unsigned app.** Hatchlock is not code-signed (README). Browsers do not verify the native host
binary; they start whatever the manifest's path names [19][20]. The integrity of the relay
therefore rests on the file permissions of the installation and of the manifest, exactly as the
integrity of the app itself does. Signing would not change this for the browser; it matters for
Gatekeeper and SmartScreen when the browser starts the relay. Whether macOS blocks a quarantined
relay started by a browser, after the user allowed the app once, must be tested before the MVP
(open question, 13). 1Password, which is signed, additionally verifies the browser's code
signature from the host and still documents that it cannot detect a browser controlled by malware
[7][8]; the DEF CON 2024 bypass of its parent-process check shows the limit of that measure [8].
Hatchlock does not attempt it (same-user malware is out of scope, DESIGN 1).

### 10.3 Linux sandboxed browsers

Browsers installed as Flatpak or Snap cannot start a host outside their sandbox without extra
portal support; the MVP documents this as a known limitation and supports browsers from the
distribution's packages or the vendors' `.deb`/`.rpm`.

### 10.4 Safari (later)

A Safari web extension must be packaged in a macOS app with Xcode
(`safari-web-extension-packager`), and native messaging goes to the containing app's native app
extension, not to a host manifest [35]. Distribution requires membership in the Apple Developer
Program (App Store, or Developer ID signing and notarisation) [36]; without it an extension runs
only with *Allow unsigned extensions*, which resets every time Safari quits [37], which is not
usable for anyone but a developer. Safari therefore waits for the native macOS app (UR 3.5) and a
decision on the developer membership.

### 10.5 Mobile

Out of scope: no native messaging on Firefox for Android [32], and iOS/Android autofill belongs
to native apps (the AutoSpill findings [17] show that mobile autofill has its own failure modes).

## 11. Phases

**Phase 0, app (no extension yet):**

* bridge socket, relay (`hatchlock-bridge`), bridge API (5.1) with sessions (4.2, 4.3), pairing
  (4.1) and its settings screen, *Browser activity* (5.2);
* URL parser, IDNA and Public Suffix List matcher in `vault/` with test vectors (6), including
  the `ext.match` editor (6.5);
* host registration (10.2) and `hatch browser setup/remove`;
* DESIGN.md gets a section on the bridge, API.md the bridge protocol, this concept its review.

**Phase 1, MVP extension:** Chrome (and Edge from the same build) and Firefox, desktop; toolbar
popup and keyboard command; fill username and password into the top frame (same-origin frames
included); copy TOTP through the app; fill a code into a one-time-code field; status, *Start
Hatchlock*, *Open Hatchlock*; pairing and disconnect. Permissions `nativeMessaging`, `activeTab`,
`scripting`.

**Phase 2:** inline menu under the rules of 7.4; generate and fill; save a login (9);
cross-origin iframe filling with the frame's origin (6.6); shared-credential groups (6.5);
cards and identities into payment and address forms (with their own field checks and a re-prompt
default for cards).

**Phase 3:** Safari with the native macOS app; passkeys for websites (a separate concept).

## 12. Attacker review

Severity: **critical** (all or many secrets without user action), **high** (secrets of one or more
sites with little user action, or a cheap and broad attack), **medium** (needs an unlikely
precondition or yields little), **low** (availability, information about the vault's state). Every
critical and high finding below is resolved by a rule of this design; the residual risk is what
remains after it.

| # | Attacker | Attack | Sev. | Mitigation (section) | Residual |
|---|---|---|---|---|---|
| 1 | malicious web page | hidden or invisible login form in the page or an iframe, filled on page load: harvest every visited site's password ("sweep attack") [10][11] | critical | no fill without a click in the extension's UI; top frame only; field visibility checks (5.2, 6.6, 7.2, 7.3) | none for automatic harvesting |
| 2 | malicious web page | clickjacking of injected UI (opacity 0, overlays, top-layer popover) [12] | high | MVP has no in-page UI; later inline UI never fills and runs the checks (7.4) | the user can be tricked into opening the popup; it still fills only matching candidates into visible fields |
| 3 | malicious web page | calls the app directly (`fetch` to loopback, WebSocket) | high | no TCP listener for the extension; bridge on an owner-only Unix socket; the HTTP API keeps its token, `Host`/`Origin` and no-CORS rules (3.1, 3.2) | none new |
| 4 | malicious web page | talks to the extension: `postMessage`, fake events, DOM content that the extension trusts | high | no permanent content script, no `externally_connectable`, no message listener; URL from the browser's sender data, not from the page (5.1, 7.1) | a page can make filling fail (availability) |
| 5 | malicious web page on an `http:` origin, or a network attacker injecting into one | downgrade: get credentials saved for `https:` | high | `http:` pages match only explicit `http:` URLs, `exact` only, and are marked (6.3) | users who store `http:` URLs get the risk they chose |
| 6 | phishing lookalike domain (`paypa1.com`, IDN homograph) | user expects a fill | high | exact registrable-domain match on A-labels, no fuzzy matching, punycode shown (6.1, 6.4) | the user copies the password from the app by hand; no tool stops that |
| 7 | hostile or compromised subdomain of a trusted site, or a user-content host | gets the parent site's login offered | medium | PSL with the PRIVATE section (`github.io` users separated), `exact` ranked first and labelled, per-URL `match: host` (6.2, 6.3, 6.5); a click is still needed | on sites without separate PSL entries a subdomain is part of the site, as in every browser |
| 8 | embedding page | cross-origin or sandboxed iframe receives the top site's login [14][15] | high | no fill in cross-origin frames (MVP); later only with the frame's own origin and named in the popup; opaque origins never (6.6) | none in MVP |
| 9 | malicious other extension | reads the filled field or the page, or the Hatchlock web UI tab, with its own host permissions | high | not preventable by Hatchlock: an extension with access to all sites can read every page, including what any manager fills, and the web UI itself; the docs say so and recommend few extensions (and `hatch` for the most sensitive use) | **high, accepted** (as for every extension-based manager) |
| 10 | malicious other extension | talks to the native host | high | `allowed_origins`/`allowed_extensions` [19][20]; the relay passes the browser-provided caller origin and the app binds sessions to the paired origin (4.2) | none |
| 11 | compromised Hatchlock extension (hijacked store account, malicious update, supply chain) | asks for passwords of arbitrary URLs | high | no list or search; one secret per request after a match for a URL; rate limits with confirmation in the app; *Browser activity*; revocation (5.1, 5.2); reproducible builds, 2FA on store accounts (10.1) | it can drain about 20 passwords per 10 minutes before the app asks; **medium**, accepted |
| 12 | local malware running as the user | reads `K_p`, the instance folder, the app's or browser's memory; replaces the relay or a host manifest | – | out of scope (DESIGN 1); E2E protection keeps the relay free of secrets (4.3) | everything while unlocked, as today |
| 13 | another local user | connects to the bridge, reads the instance or pairing data, registers a host in the victim's profile | high | owner-only instance folder and socket (DESIGN 9.4, 3.2); pairing keys only in the vault (4.1); per-user manifests in the victim's home are not writable by others | an administrator can do anything (trusted) |
| 14 | stolen copy of the browser profile (backup, sync of the profile folder) | uses `K_p` | medium | `K_p` alone needs the user's bridge socket, i.e. code on the machine as the user (12); revocation in the app; no `storage.sync` (4.1) | none beyond 12 |
| 15 | rogue native host (another program registered under our name, or a planted manifest) | phishes the extension: fakes candidates, collects nothing useful | medium | registering in the user's profile needs the user's rights (12); the `hello` MAC fails without `K_p`, the extension shows "This is not your Hatchlock" (4.2) | a rogue host before pairing can show a fake pairing; the code is entered in the real app's UI only if the real app runs |
| 16 | MITM of loopback | read or alter bridge traffic | – | no loopback network traffic for the bridge (3.2); the web UI's own loopback risks are unchanged (UR 6) | none new |
| 17 | someone at an unlocked, unattended computer | fills logins one by one | medium | the same as the open web UI today; re-prompt entries need the master in the app (5.4); lookups do not keep the vault unlocked (5.5) | as today |
| 18 | pairing confusion | a second extension or profile is approved in place of the one the user sees | high | the code goes from app to user to the popup; one pending pairing; three attempts; 2 minutes (4.1) | none |
| 19 | replay or reordering of bridge messages | repeat a `secret` request seen earlier | medium | per-session keys from fresh nonces, sequence numbers, GCM; sessions end on lock and port close (4.2, 4.3) | none |
| 20 | race between candidate lookup and fill (navigation, frame swap) | value written into another document | high | fill addressed by `documentId`, origin checked again in the document before writing (7.2) | none |
| 21 | denial of service | flood `status`, `open`, `pair.begin`; spam starts of the app | low | rate limits (3.3, 3.4, 4.1); the app's memory budget and clean stop (DESIGN 10) | availability only |
| 22 | supply chain of the PSL snapshot | a wrong list merges two sites | medium | the list comes from publicsuffix.org with the release, its diff is reviewed in the release PR | a stale list until the next release |

The four critical and high findings that would be open in a naive design, and how this one closes
them:

* **#1 Autofill harvesting:** no fill without a user gesture in the extension's own UI, top frame
  only, and fields must be visible and on top.
* **#2 Clickjacking:** no in-page UI in the MVP; the later inline UI never fills by itself.
* **#3 A loopback API reachable by pages and other users:** native messaging plus an owner-only
  Unix socket; the bridge has its own credential and API, separate from the web UI's token.
* **#5/#6/#8 Wrong origin:** strict matching on registrable domains computed with the Public Suffix
  List, no `https:` credentials on `http:` pages, no cross-origin or sandboxed frames.

Two high risks are accepted and documented rather than solved: another extension with access to
all sites (#9) and a compromised Hatchlock extension, bounded by the rate limit (#11).

## 13. Open questions for the maintainer

1. **Repository name** of the extension (for example `hatchlock-browser`), and whether it lives in
   its own repository (proposed) or in this one.
2. **Browsers first:** Chrome and Firefox (proposed), with Edge from the Chrome build in the same
   release? Brave and other Chromium browsers: supported by the same build, but only the host
   registration paths need care.
3. **Store accounts and fees:** who owns the Chrome Web Store, Edge Partner Center and AMO
   accounts (registration fee for Chrome, none for Edge and AMO).
4. **Pairings per vault** (proposed, 4.1) or per installation (one pairing for all vaults, stored
   in the local state folder)?
5. **Relay in Java** (proposed for the MVP, one code base) or a small native binary (faster start,
   second toolchain)?
6. **Default matching:** registrable domain with `exact` first (proposed, the common default) or
   exact host by default with an opt-in for the site?
7. **Auto-lock while browsing:** a fill counts as activity, lookups do not (proposed, 5.5). Should
   the extension have its own, shorter idle limit?
8. **Rate limits:** 20 secrets per 10 minutes before the app asks (5.2): too strict for a morning of
   logins, too loose for a compromised extension?
9. **Safari:** wait for the native macOS app and an Apple Developer Program membership, or not at
   all?
10. **macOS unsigned relay:** test whether Gatekeeper blocks a relay that a browser starts from an
    app that the user allowed with *Open Anyway*; if it does, the MVP on macOS needs signing or a
    workaround.
11. **Flatpak/Snap browsers** on Linux: support later through the WebExtensions portal, or document
    as unsupported?
12. **Cards and identities** in phase 2: with a re-prompt by default for cards?

## 14. Sources

Password managers: connection and pairing

1. KeePassXC-Browser protocol: https://github.com/keepassxreboot/keepassxc-browser/blob/develop/keepassxc-protocol.md
2. KeePassXC browser integration (connect dialog, stored keys), university guide: https://www.rz.uni-kiel.de/en/hints-howtos/password-manager-keepassxc/integration-into-the-browser/integration-in-chrome
3. Bitwarden contributing docs, biometric unlock over native messaging: https://contributing.bitwarden.com/getting-started/clients/browser/biometric
4. Bitwarden help, biometrics and browser integration: https://bitwarden.com/help/biometrics/
5. Bitwarden blog, desktop app and fingerprint phrase confirmation: https://bitwarden.com/blog/bitwarden-desktop-app/
6. Proton Pass, biometric unlock for the desktop: https://proton.me/support/biometric-unlock-desktop
7. 1Password, browser connection security: https://support.1password.com/1password-browser-connection-security/
8. 1Password advisory 2024 (native messaging host and browser process impersonation): https://support.1password.com/kb/202408b/ ; code signature checks: https://support.1password.com/code-signature/
9. Apple, iCloud Passwords extension and its verification code: https://support.apple.com/guide/icloud-windows/icw76039ec0f

Research and vulnerabilities

10. Silver, Jana, Boneh, Chen, Jackson: Password Managers: Attacks and Defenses, USENIX Security 2014: https://www.usenix.org/conference/usenixsecurity14/technical-sessions/presentation/silver
11. Oesch, Ruoti: That Was Then, This Is Now: A Security Evaluation of Password Generation, Storage, and Autofill in Browser-Based Password Managers, USENIX Security 2020: https://www.usenix.org/conference/usenixsecurity20/presentation/oesch
12. Marek Tóth, DOM-based extension clickjacking (DEF CON 33, 2025): https://marektoth.com/blog/dom-based-extension-clickjacking/
13. 1Password, inter-process communication: a discussion (localhost WebSocket, 2015): https://1password.com/blog/1password-inter-process-communication-a-discussion
14. Flashpoint, Bitwarden iframe autofill: https://flashpoint.io/blog/bitwarden-password-pilfering/ ; CVE-2023-27974: https://nvd.nist.gov/vuln/detail/CVE-2023-27974
15. CVE-2025-65203, KeePassXC-Browser fill into sandboxed documents: https://osv.dev/vulnerability/CVE-2025-65203 ; KeePassXC 2.8.0 release notes: https://github.com/keepassxreboot/keepassxc/releases/tag/2.8.0
16. LastPass, security updates after Project Zero reports (2017): https://blog.lastpass.com/posts/important-security-updates-for-our-users
17. Gangwal, Singh, Srivastava: AutoSpill (Black Hat Europe 2023): https://i.blackhat.com/EU-23/Presentations/EU-23-Gangwal-AutoSpill-Zero-Effort-Credential-Stealing.pdf
18. Mozilla, password manager improvements: https://wiki.mozilla.org/Security/Features/PasswordManagerImprovements

Browser platform

19. Chrome, native messaging: https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging
20. MDN, native messaging and native manifests: https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/Native_messaging , https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/Native_manifests
21. Microsoft Edge, native messaging: https://learn.microsoft.com/en-us/microsoft-edge/extensions/developer-guide/native-messaging
22. Chrome extension docs: service worker lifecycle https://developer.chrome.com/docs/extensions/develop/concepts/service-workers/lifecycle ; activeTab https://developer.chrome.com/docs/extensions/develop/concepts/activeTab ; scripting https://developer.chrome.com/docs/extensions/reference/api/scripting ; storage https://developer.chrome.com/docs/extensions/reference/api/storage ; manifest key https://developer.chrome.com/docs/extensions/reference/manifest/key
23. MDN, `background` in manifest.json (Firefox MV3 event pages): https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/manifest.json/background

Domain matching and UI defences

24. Public Suffix List: https://publicsuffix.org/list/ (file: https://publicsuffix.org/list/public_suffix_list.dat)
25. WHATWG URL Standard, registrable domain: https://url.spec.whatwg.org/#host-registrable-domain
26. WHATWG HTML, sites and same site: https://html.spec.whatwg.org/multipage/browsers.html#sites
27. Chromium, IDN display policy: https://chromium.googlesource.com/chromium/src/+/main/docs/idn.md
28. IntersectionObserver v2 (visibility): https://w3c.github.io/IntersectionObserver/v2/ ; MDN `attachShadow` (closed roots): https://developer.mozilla.org/en-US/docs/Web/API/Element/attachShadow
29. Apple, password-manager-resources (shared credentials): https://github.com/apple/password-manager-resources
30. JEP 380, Unix-domain socket channels: https://openjdk.org/jeps/380
31. MDN, CryptoKey (serializable, non-extractable keys): https://developer.mozilla.org/en-US/docs/Web/API/CryptoKey

Distribution

32. Firefox signing and distribution: https://extensionworkshop.com/documentation/publish/signing-and-distribution-overview/ ; `browser_specific_settings`: https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/manifest.json/browser_specific_settings ; native messaging on Firefox for Android (compatibility data): https://github.com/mdn/browser-compat-data/blob/main/webextensions/api/runtime.json
33. Chrome Web Store, registration and review: https://developer.chrome.com/docs/webstore/register , https://developer.chrome.com/docs/webstore/review-process
34. Microsoft Edge, developer account: https://learn.microsoft.com/en-us/microsoft-edge/extensions/publish/create-dev-account
35. Apple, packaging a web extension for Safari and messaging with the app: https://developer.apple.com/documentation/safariservices/packaging-a-web-extension-for-safari , https://developer.apple.com/documentation/safariservices/messaging-between-the-app-and-javascript-in-a-safari-web-extension
36. Apple, distributing a Safari web extension: https://developer.apple.com/documentation/safariservices/distributing-your-safari-web-extension
37. Apple, running a Safari web extension (unsigned extensions): https://developer.apple.com/documentation/safariservices/running-your-safari-web-extension
