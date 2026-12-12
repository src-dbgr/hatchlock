# Concept: browser extension

*Status: accepted, December 2026; the questions of section 14 are decided. The app's side of phase 0
is built (DESIGN 9.17, 9.18 and 9.19: matcher, bridge socket, pairing, sessions, the bridge API, the
Browsers area of the web UI, the relay `hatchlock-bridge`, the host registration with
`hatch browser setup` and *Set up browsers*, the installation check and the detached start); the
extension itself is not, and the store ids in the host manifests are placeholders until the
store listings exist; developers register the ids of the extension's unpacked development build with
`hatch browser setup --dev` (DESIGN 9.19). It decides the
architecture and is meant to be attacked: every channel, key and rule is
stated so that a review can check it. Section numbers of the form "DESIGN 10" refer to
[DESIGN.md](../../DESIGN.md), which describes what the code does; "API" refers to
[docs/API.md](../API.md), "F7 §9.4" to [docs/vault-format-7.md](../vault-format-7.md), "EM2 4.2" to
the concept [entry-model-2.md](entry-model-2.md) and "UR 6" to the concept
[unlock-and-recovery.md](unlock-and-recovery.md). Sources are listed in section 15; `[n]` cites
them. The findings of two rounds of independent security review are folded in (section 13).*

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
   at a time. It cannot search the vault, export it, change it or unlock it, and it cannot list its logins.
   (When the user chooses a login in the app for a page, 5.6, the search runs in the app and the extension
   learns only that one login.) One exception is bounded on purpose: for a page with a payment or address
   form, `items` (5.7) names up to 20 entries, the first 10 cards and the first 10 identities (favourites
   first), the same ones on every page, with titles and a card's brand and last four digits only; their
   values come one entry at a time, and every card's only after the user's click in the app.
6. **The user stays in control:** pairing of each browser profile is confirmed in the app, every
   pairing can be revoked there, and the app shows what the browser asked for.

Non-goals (this concept):

* Unlocking from the extension or from a page. The master passphrase, the key file and a passkey
  are entered in the Hatchlock app only (section 4.4).
* Filling without a user gesture (no "fill on page load", ever).
* Other entry kinds than logins, cards and identities (cards and identities: 5.7, built in phase 2).
* Saving logins or generating passwords by themselves (on page load or form submit): only on a click in
  the extension's UI (section 9).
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
extension (background) ── one native messaging port (stdio, JSON) ──▶ hatchlock-bridge (one relay per browser profile)
                                                                          │  one Unix domain socket connection per attached instance
                                                                          ▼
                                                                     Hatchlock app(s) (one instance per vault folder)
```

* **The relay** (`hatchlock-bridge`) is a native messaging host [19][20][21]: the browser starts it
  with `connectNative` and keeps it running while the port is open. It is part of the Hatchlock
  installation (section 10.2). It holds no key and no vault; it forwards opaque, end-to-end
  protected frames (section 4.3) between the extension and the app (the pairing key passes through
  it once, 4.1), and adds one fact the extension cannot forge: the caller's identity as the browser
  passed it (Chrome and Edge: first argument `chrome-extension://<id>/`; Firefox: the add-on ID as
  second argument [19][20]). The relay turns it into the **canonical caller** `O`:
  `chromium:<32-letter id>` or `gecko:<add-on id>` (ASCII, the id checked against its syntax); any
  other form ends the relay.
* **One relay per browser profile.** The extension keeps one native port open and multiplexes
  everything over it: the relay's own requests (`status`, `open`, `attach`, `detach`, versioned
  with `"proto":2`) and, per attached instance, `{"instance":"<I>","message":<m>}` in both
  directions (docs/API.md "The relay"). The relay keeps one socket connection per attached
  instance and labels every frame with the instance of the connection it came from, so a frame can
  reach only its own instance's channel; and since `I` is part of the session keys (4.2), a frame
  that a broken relay labels wrongly does not open in the other session, which then ends. Detaching
  one instance (its session ended, a lock, the app quit) closes that connection alone.
* **The bridge socket** is `b<first 16 hex characters of the instance id>.s` (19 bytes) in the
  `instances` folder. A socket path must fit `sun_path`: 104 bytes including the terminating zero on
  macOS, 108 on Linux and Windows. With the instances folders of DESIGN 9.4 the path is
  `len(home) + 68` bytes on macOS (`/Users/<name>` allows names of up to 28 bytes),
  `len(home) + 53` on Linux and `len(home) + 54` on Windows. If it does not fit (a long or network
  home path), the app uses a private folder `hatchlock` in a per-user runtime folder: on Linux
  `$XDG_RUNTIME_DIR` (`/run/user/<uid>`, owned by the user, `700`, kept by the login manager for the
  session); on macOS the per-user temporary folder `confstr(_CS_DARWIN_USER_TEMP_DIR)` (owned by the
  user, `700`); on Windows `%LOCALAPPDATA%\Temp`. Never a folder in the shared `/tmp`, where another
  user could create the name first. The folder is checked with the rules of DESIGN 9.4 for
  `instances` (owner, mode or DACL, no link). If none fits or is private, the app runs without the
  bridge and its UI says why. Temporary-file cleaners (systemd-tmpfiles, the macOS cleanup of old
  temporary files) can delete the socket file of a long-running app; the app checks once a minute
  that its socket path still exists and is its own, and binds it again if not.
* **The bridge file** `<id>.bridge` beside `<id>.instance` (owner-only, written atomically, deleted
  at stop like the instance file) holds `proto=1` and `socket=<base64url of the socket path>`. The
  relay reads only this file, never `<id>.instance`, so it never touches the web UI's session token.
* **Stale sockets:** a socket file left by a crash is deleted by the next instance only while it
  holds `<id>.lock` (DESIGN 9.4), and then bound again; nothing else ever deletes a socket.
* **Access control** is the folder: owner-only, checked and repaired at every start (DESIGN 9.4).
  The socket file inherits it (Windows: the protected DACL of `instances`; a test checks that another
  account cannot connect). The app refuses to serve the bridge if the folder is not private, exactly
  as web mode does today. As defence in depth, where the JDK offers peer credentials
  (`ExtendedSocketOptions.SO_PEERCRED`, Linux and macOS) the app drops a connection whose peer user
  is not its own.
* **The relay checks the server before it sends anything**, `pair.begin` included: the folder of
  the socket path read from `<id>.bridge` must pass the DESIGN 9.4 rules (owned by the user,
  owner-only, no link on the way), the socket file must belong to the user, and, where the JDK
  offers peer credentials, the listening peer must be the user. Otherwise the relay answers
  `NOT_RUNNING` and sends nothing to that socket.
* **Limits:** at most 4 bridge connections at a time, messages of up to 64 KiB, and the heap check
  of DESIGN 10 before every request, as for the HTTP API.
* **Message size:** native messaging allows 1 MB from host to browser [19][20]; bridge messages are
  small (a candidate list is capped at 50 entries), so this never binds.

### 3.3 Finding the app

The relay lists the live instances in the instances folder (a `<id>.bridge` whose `<id>.lock` is
held, DESIGN 9.4):

* **One or more:** `status` returns, per live instance, an opaque handle `I` (the first 16 hex
  characters of its id) and `LOCKED` or `UNLOCKED`. The extension opens one session per unlocked
  instance (4.2; pairings belong to the installation, so every instance knows them) and shows the
  candidates grouped by vault; the vault's name travels inside the session, never in `status`.
* **None:** the relay answers `NOT_RUNNING`. The popup shows "Hatchlock is not running" and a
  button *Start Hatchlock*. On that click (a user gesture in the extension's own UI) the relay starts
  the installed app without arguments, exactly as the user would (default vault folder); the app
  opens its UI in the browser for the unlock. The relay never starts it on its own, never passes
  arguments from the extension, and allows one start per 10 seconds.

The started app must outlive the relay and must not share its pipes. Browsers end a native host
together with its children (Firefox on Windows kills the host's Job object; children survive only
with `CREATE_BREAKAWAY_FROM_JOB` [20]), so the relay starts the app **detached**:

* **macOS:** through LaunchServices, `open` with the absolute path of the installed bundle (the
  path the relay itself runs from, never an application name that LaunchServices could resolve
  to another copy). The app then runs outside the browser's process tree.
* **Linux:** in a new session (`setsid`), the launcher of the installation given by its absolute
  path.
* **Windows:** `CreateProcessW` through the Foreign Function API (as `WindowsSecurity` already calls
  Windows), with `lpApplicationName` set to the absolute path of the launcher and the command line
  built with the quoting rules of `CommandLineToArgvW` (the path quoted, no arguments), with
  `CREATE_BREAKAWAY_FROM_JOB | DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP`. If the browser's Job
  object does not allow breakaway (`JOB_OBJECT_LIMIT_BREAKAWAY_OK` missing, the call fails with
  access denied), the start fails and the popup says "Start Hatchlock from the Start menu".
  (`ShellExecuteExW` is no way out: it creates the process inside the relay, so the app would stay in
  the Job and get the relay's environment unfiltered.)
* **Everywhere:** standard input, output and error on the null device; the working directory is the
  home folder; the environment is cleaned to the user's standard variables (`HOME`/`USERPROFILE`,
  `PATH`, `LANG` and `LC_*`, `TMPDIR`/`TEMP`) plus, on Linux, what a desktop app needs to open the
  browser: `DISPLAY`, `WAYLAND_DISPLAY`, `XDG_RUNTIME_DIR` and `DBUS_SESSION_BUS_ADDRESS`. Nothing
  else from the browser (no `LD_*`, `DYLD_*`, `JAVA_TOOL_OPTIONS`) is passed on.

Tests cover Chrome and Firefox on all three systems, including closing the browser right after the
start and a Job object without breakaway.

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

The relay is one process per browser profile while the extension's port is open, however many
instances it serves. Implemented in Java it is a second, small JVM (the packaged runtime, without
the hardened restart of DESIGN 7.2, because it never sees a password, hidden value or code in clear,
section 4.3; the pairing key passes it once, 4.1). Its start time (a few hundred milliseconds at
most) is paid once per browser session, since the port stays open; Chrome keeps the extension's
service worker alive while a `connectNative` port is open and messages flow (Chrome 105 and later
[22]), and the extension reconnects in `onDisconnect`.

Until protocol 2 the extension opened one port for `status` and `open` and one more per unlocked
instance (and one for a pairing or an *Open Hatchlock*), so N instances cost N + 1 relay JVMs per
browser profile and more for short moments. Now it is one, measured in DESIGN 9.19 (resident memory
and start time). A native relay (Rust, Go) would start faster and be smaller still, but adds a
toolchain and a second implementation of the instance-file rules; see the open questions
(section 14). The runtime's default CDS archive (`jlink --generate-cds-archive`) or an AOT cache
(`-XX:AOTCache`, JDK 25) would cut the start by a third or more; the first makes the runtime half
again as large, the second must be made on each system from the image's own runtime and jar, so
both are left for later (DESIGN 9.19).

## 4. Pairing and message protection

### 4.1 Pairing a browser profile

Every browser profile in which the extension is installed is paired separately (each profile has
its own extension storage). Pairing needs an unlocked vault and the user at both the app and the
extension:

1. The user clicks *Connect to Hatchlock* in the extension popup. The extension sends
   `pair.begin {browser: "Chrome", label: "<profile name the user may edit>"}` in clear. The relay
   sends it to one unlocked instance (the first in its list; none: `LOCKED`) over one socket
   connection, and keeps that connection for step 3.
2. The app takes the caller `O` from the relay (3.2). It cleans the label: at most 40 characters,
   every control, format and bidirectional character (Unicode categories `Cc`, `Cf`, `Zl`, `Zp`)
   removed, shown as text, never as markup; `browser` must be one of a fixed list. It creates a
   pending pairing with a fresh random 6-digit code, **bound to that socket connection**, and shows
   it in the Hatchlock UI with the browser, the label and `O`: "A browser asks to connect **for all
   vaults on this computer** that are unlocked while it asks. Chrome, extension `chromium:abc…`.
   Code 482 913". The web UI learns of it from `GET /api/state` (a field
   `pairing` with these values and the expiry), which it already asks for when its tab becomes
   visible or gets the focus (DESIGN 10); while a pairing is pending, an open Hatchlock tab asks
   every 2 seconds. If no tab asks within 3 seconds, the app opens its address in the browser, as a
   second start does. Only one pairing can be pending; it expires after 2 minutes. `pair.begin` is
   limited to one per 30 seconds.
3. The user types the code into the extension popup. The extension sends `pair.confirm {code}`; it
   is accepted only on the connection that began the pairing. The app compares in constant time;
   three wrong codes end the pending pairing.
4. On success the app creates the pairing record and returns `{pairingId, K_p}` once, where `K_p` is
   32 bytes from the app's DRBG (`Randomness.drbg()`).

The code flows from the app to the user to the extension (as the iCloud Passwords extension does
with its six-digit code [9]), not the other way: what the user approves in the app is bound to the
popup they are looking at. A second extension, or a second profile, that calls `pair.begin` at the
same moment cannot complete the pairing without the code shown in the app.

`K_p` crosses the relay once in clear (step 4). The relay is part of the installation and runs as
the user; anything that could read that pipe could also read the extension's storage or the app's
memory (same-user malware, out of scope). A key agreement (X25519, ML-KEM) would protect only
against that excluded attacker and would bring public-key cryptography into a design that has none
(SECURITY.md); it was rejected.

**The pairing record belongs to the installation**, not to a vault: one file per pairing,
`pairings/<pairingId>` in the per-user, local, never-synced folder beside `instances` and `locks`
(DESIGN 9.4), created and checked owner-only by the same rules, written atomically:
`{pairingId, label, browser, O, created, lastUsed, K_p}`. Every instance of the user reads it, so
one pairing serves every vault folder and every vault, and switching vaults needs nothing. The file
holds `K_p` in clear, as `<id>.instance` holds the session token: both are protected by the
owner-only folder and are usable only by code running as the user on this machine (finding 12).
Nothing of a pairing is written into a vault: no manifest write per use, nothing synced, and
read-only vaults work. `lastUsed` is written at most once a day.

**Scope per vault.** Because a pairing reaches every vault, each vault has a setting **"No browser
access"** (a vault setting like the card number hint, API `/api/settings`; off by default, shown in
the pairing prompt and in the vault's settings). With it on, the instance answers every bridge
request for that vault with `NO_ACCESS` and lists nothing, for every pairing. A vault that holds
only one-time codes, kept apart from the passwords (EM2 4.1), should turn it on.

Pairings were also considered as a record **in the vault** (keys protected by the master, revocation
covered by the manifest). That was rejected: a pairing per vault breaks on every vault switch,
needs a write into the vault (and a sync upload) for every change, and cannot be used with a
read-only vault, while the protection gained is against an attacker who already runs code as the
user.

**The extension** keeps `K_p` as a non-extractable WebCrypto key (HKDF base key) in the extension's
IndexedDB, so the extension's own code cannot read its bytes back (CryptoKey objects are
structured-cloneable [31]). This is not protection at rest: the browser stores the key's bytes in
the profile's IndexedDB files, so a copy of the profile contains `K_p` (finding 14). `pairingId` goes
to `storage.local`. Nothing is stored with `storage.sync`, so a pairing never follows the browser
account to another machine.

**Revocation:** the app's settings list every pairing with its label, browser, `O`, creation and
last use (to the day); *Remove* deletes the file, in whichever instance the user does it. **Every
instance checks before each bridge request** that the pairing's file still exists and holds the same
`K_p` (compared in constant time with the key the session was opened with; the file is small and
read into a wiped `byte[]`), and ends the session with `UNPAIRED` if not. So a removal in one
instance ends the open sessions of all instances at their next request, and the next `hello` fails
with `UNPAIRED`. The extension does **not** delete its key on `UNPAIRED` (an unauthenticated answer,
which a rogue host could send to cut it off); it shows "This browser is no longer connected to
Hatchlock" with *Connect again* and *Forget*. *Disconnect* in the extension deletes its key and
tells the app (`unpair`, inside a session), which deletes the file. Uninstalling the extension
deletes its storage; the file stays until the user removes it. Changing a master or a re-key
(UR 9) keeps pairings; *Remove all browser pairings* is offered next to them.

### 4.2 Sessions

The extension's one `connectNative` port carries one session per unlocked instance `I` (3.3), each
on that instance's channel, i.e. its own socket connection behind the relay:

```
extension → app   hello  {pairingId, I, n_e}                  n_e: 32 random bytes
app → extension   hello  {n_a, mac = HMAC-SHA-256(K_h, T)}
T                 = "hello" || 0x00 || I || 0x00 || O || 0x00 || pairingId || n_e || n_a
K_h               = HKDF-SHA-256(IKM = K_p, salt = n_e || n_a, info = "hatchlock/bridge/v1/hello"   || 0x00 || I || 0x00 || O, 32 bytes)
K_enc             = HKDF-SHA-256(IKM = K_p, salt = n_e || n_a, info = "hatchlock/bridge/v1/session" || 0x00 || I || 0x00 || O, 32 bytes)
```

`O` is the canonical caller the relay reported for this connection (3.2); the app compares it with
the pairing record's `O` and refuses a mismatch. `I` binds the session to the instance that
answers: a session key of one instance is useless at another. The `hello` MAC lets the extension
check that it talks to a Hatchlock that holds its pairing, not to some other program behind the
host name. All strings are ASCII; the exact encoding is fixed with known-answer vectors, as for the
other derivations (DESIGN 2.2): `src/test/resources/vectors/bridge-vectors.json`, which the
extension checks as well. `K_h` and `K_enc` are the only session keys.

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

**In the app, the rules of DESIGN 7 apply to the bridge.** The plaintext of a message is a JSON
object only for requests and answers without secrets (`candidates`, errors). An answer with a
secret (`secret`) is a secret frame (API "Secret frames": length-prefixed bytes), built in an owned
`byte[]` from the `char[]` of the password or the digits of the code, encrypted in place, and wiped
after sending; the password never becomes a `String`. `K_p` is read from its file into a `byte[]`
that is wiped after the HKDF runs; HKDF and HMAC use the wipeable `Hmac` of DESIGN 7.2, AES-GCM
runs on Bouncy Castle's engine with a `KeyParameter` (wiped through `getKey()` at the end of the
session), never on JCE `Cipher` or `Mac`, which copy keys where they cannot be wiped.

## 5. What the extension may ask for

### 5.1 The bridge API

A separate, small API, implemented by the app behind the bridge socket. It does **not** reuse the
session token or any endpoint of the HTTP API (export, edit, settings and unlock stay out of reach),
and the HTTP API does not accept bridge credentials.

| Request | Needs | Answer |
|---|---|---|
| `status` | nothing (clear text) | `NOT_RUNNING` (from the relay), or per instance its handle `I` and `LOCKED`/`UNLOCKED`; nothing else (no vault name, no entry count) |
| `open` | nothing; one per 10 s | the app brings its UI to the front (3.4) |
| `pair.begin`, `pair.confirm` | unlocked; limits of 4.1 | 4.1 |
| `candidates {scheme, host, port}` | session, user gesture (5.2) | up to 50 `{ref, title, username, matchedHost, match, reprompt, hasTotp}` for this origin (section 6), each optionally with `health`, the app's password check as flags (below); the vault's name once; with no candidate, optionally one `lookalike` registrable domain (6.4) |
| `secret {ref, scheme, host, port, what: "password" \| "username" \| "totp"}` | session, user gesture (5.2) | one value |
| `copy {ref, scheme, host, port, what: "username" \| "password" \| "totp"}` | session, user gesture | the app copies the value; the answer names `what` and, for a code, its period and the seconds left, never the value (5.3) |
| `copyTotp {ref, scheme, host, port}` | session, user gesture | the earlier form of `copy` with `totp`, answered `ok` |
| `pick {scheme, host, port}` | session, user gesture | `pick.pending`; the app shows a picker for this origin, and the login the user chooses there appears in the next `candidates` of this origin (5.6) |
| `health.show {ref, scheme, host, port}` | session, user gesture | `ok`; the app opens its password check at that login (below) |
| `items {scheme, host, port, kinds}` | session, a page with payment or address fields | up to 10 cards and 10 identities, display data only (5.7) |
| `values {ref, scheme, host, port, parts}` | session, user gesture | the values of the parts asked for of one card or identity (5.7) |
| `unpair` | session | deletes the pairing |

* **`ref`** is a random handle valid for one session and one origin, not the entry's id. A `secret`
  request is answered only if the app computes the same match again for the origin in the request
  (same entry, same rules); a `ref` from another session or another origin is refused.
* **No listing, no search, no bulk.** There is no request that returns more than the candidates of
  one origin, and no request that returns more than one secret. `pick` (5.6) carries no query and
  answers nothing of the vault; the one login the user chooses in the app is all that comes of it. The write requests of section 9
  (`save`, `generate`, `write.confirm`, `write.cancel`) need the pairing scope `write` and reach only
  the page's own origin; a proposal tells no more than a lookup does.
* **The URL is the browser's**, not the page's: the background takes it from the tabs API (the
  active tab's `url`, readable under `activeTab`) and checks it against the origin the document
  itself reports through the probe of 7.2 (`self.origin`); it never takes a URL from page content
  (section 7.1), and it sends only the origin (scheme, host, port), as 6.2 describes.
* **`matchedHost`, not the stored URL:** the extension learns which host of the entry matched,
  never the entry's other websites, paths or notes.
* **`health`, flags only:** the app's password check ("Check passwords", DESIGN 9.16) about a
  candidate's password: `weak`, `reused` (another login without re-prompt has the same one), `old` (set
  over a year ago), `breached` (only from the user's last check against a downloaded leak list in this
  unlock, never looked up for the browser). No password, hash, strength or count of other entries; nothing
  for a login with the re-prompt flag, whose password and what follows from it stay in the app until the
  master password is entered again (5.4); nothing for a password the extension saved or generated until the
  user runs the check in the app, and until then it is no partner of another's `reused` either (12, #33).
  The app computes the flags on its own thread after each unlock and change and keeps only them (DESIGN
  9.18); a lookup never waits for them, and says `healthUnavailable` when the app had no room for the check.
  The popup shows each flag as a text badge beside the login and offers *Open in Hatchlock*:
  `health.show` opens the app's check at that login (throttled with `open`, a lookup), and the answer
  carries nothing back.

### 5.2 User gesture

`candidates` is sent when the user opens the popup; `secret`, `copy` and `copyTotp` only in response to a
click in the popup (section 7.2); `save`, `generate` and `write.confirm` only in response to clicks
in the popup (section 9). The app cannot verify a gesture; it is a rule of the extension,
enforced in the extension's code. The app adds limits that hold even against a compromised
extension, counted **per unlock** (all pairings together; every lock resets them, nothing refills
with time):

* **Secrets:** at most 1 per second and **20 per unlock** (`secret` and `copy` with `password` or
  `totp`, and `copyTotp`: a copied password is counted exactly like a filled one; `secret` with
  `username` alone is not counted). The 21st and every later one answer
  `CONFIRM_IN_APP`: the Hatchlock UI shows "The browser `<label>` asks for the password of `<entry>`
  on `<host>`. Allow once / Refuse / Remove the pairing", and each further secret needs its own
  click there. A user who fills more than 20 logins between two unlocks pays one click in the app
  per extra fill; an extension cannot click in the app. *Allow once* becomes clickable only
  1 second after the request is shown, and only while the Hatchlock tab has had the focus for that
  second, so a click meant for something else cannot land on it.
* **Per pairing and day:** the per-unlock budget is per instance and starts again at each unlock.
  Across unlocks and instances, each pairing has a cap of **60 secrets per calendar day**, counted in
  a small file beside its pairing file (`pairings/<pairingId>.day`: date and count, owner-only,
  written with each counted secret; nothing is written into a vault). Beyond it every secret of
  that pairing needs *Allow once* in the app until the next day, whatever the unlock budget says.
* **Lookups:** `candidates` at most 10 per minute and **200 per unlock**; beyond that `CONFIRM_IN_APP`
  with "Allow 200 more lookups". A `copy` of a username counts as a lookup: the username is in the
  list already, so it is no secret, but each copy changes the system clipboard and is bounded like a
  lookup. This bounds how many sites a compromised extension can probe for
  titles and usernames.
* **Visible as it happens:** every released secret appears at once in the Hatchlock UI, if a tab is
  open (a notice "Chrome filled `<entry>` on `<host>`", picked up by the state request the tab makes
  while a bridge session is open, every 5 seconds). The notices stay until the user acknowledges
  them (*Seen*), also across a lock (in memory, until the app quits), so releases while the user
  looked away are not lost; a tab opened later shows the unacknowledged ones. *Browser activity* keeps the last 100 releases in
  memory only (time, pairing label, host, entry title). The app writes no log file.

### 5.3 One-time codes and copies

`copy` makes the **app** copy the username, the password or the current code to the system
clipboard with the mechanism of `hatch totp --copy` (`cli/SystemClipboard`: the platform's clipboard
tool, cleared after 20 s if it still holds the value). The value never crosses the bridge and never
enters the extension, its popup or its DOM, and the extension needs neither `clipboardWrite` nor
`clipboardRead`. For a code the answer carries only its `period` and the whole seconds `remaining`
in it, so the popup can count down how long the copied code is valid. A password or a code of a
`site` match is copied only after the popup's confirmation that names both hosts, as for a fill
(`"confirmed": true`; the app answers `CONFIRM_SITE` without it); a username needs none. The
settings' switches apply as to fills: *Fill logins* off refuses *Copy password*, *Fill one-time codes*
off refuses *Copy code* (the same exposure); *Copy username* follows neither. A lock or vault switch
clears what the app copied at once (if unchanged), and so does quitting the app; a crash leaves it.
The clipboard tools are started by their absolute paths in the system's folders, never from the
inherited `PATH`, and killed after 10 s; a tool that fails or hangs after it got the value still
counts the release (fail closed) and the answer is `UNAVAILABLE`. The bridge waits for the tool
while it runs, so a hanging clipboard can hold other bridge requests for up to 10 s. `copyTotp`, the first form of
the code copy, is the same request with `totp` and answers `ok`. A copied password counts against
the secret budgets and needs a re-prompt grant exactly like a fill; a copied code too; a copied
username counts as a lookup (5.2). Every copy is a notice and a line of *Browser activity*
(`copiedPassword`, `copiedCode`, `copiedUsername`). Without a clipboard tool the app answers
`UNAVAILABLE` and counts nothing. The popup offers *Fill* as its main button and the copies as
secondary ones: a fill reaches only the checked field of the page, a copy the whole system (row 32). Filling a code into a field (`secret … what: "totp"`) is allowed
with the same gesture; a code is worth one period.

### 5.4 Re-prompt

An entry with `reprompt` is listed (title, username, the flag), but `secret`, `copy` and `copyTotp` for
its password or code answer `REPROMPT` (a copy of its username does not: the list shows it). The two-minute window that a re-entry opens in the app
(EM2 4.2) does **not** apply to the bridge: that window can be opened by any re-entry, an export
for example, and would release every re-prompt entry to the browser at once. Instead the app shows
"The browser `<label>` asks for `<entry>` on `<host>`", the user re-enters the master there (one
Argon2id run, as for any re-entry, API "Re-entry"), and the app records a **grant for this entry,
this pairing and this origin**, valid for 2 minutes and for one fill (the password, and the code if
asked within the same minute). The grant is used up by the fill and ended by any lock. The popup
offers *Open Hatchlock* for this. The extension never asks for the master (3.4).

### 5.5 Activity and auto-lock

`status` and `candidates` **do not count as activity**: opening the popup must not keep the vault
unlocked (the same rule as `GET /api/state` and the code view, DESIGN 10). A released secret counts
only while it is within the per-unlock budget of 5.2: at most 20 times, so filling from the browser
can keep a working session alive for a while but never indefinitely, and a compromised extension
cannot keep the vault open. Every lock ends every bridge session; the extension learns it with its
next request (`LOCKED`).

### 5.6 Choosing a login in the app ("Search in Hatchlock")

A page often has no candidate although the user has its login: the site moved to another domain, the
login was saved for an app rather than a website, or the page is a new sign-in host of a known service.
Typing a search into the popup would turn the bridge into a search API over the vault (goal 5). Instead
the popup offers **Search in Hatchlock**, and the choice is made where the vault already is, in the app:

* The click sends `pick` with the page's origin and nothing else (any other field is refused). The app
  brings its UI to the front (as `open`, 3.4, and throttled with it) and shows a picker: the page's origin
  prominently, a search over the vault's logins with the app's own search, and *Add this website to the
  entry*. The answer is only "a picker is open"; no query, list or result ever crosses the bridge.
* Not offered on a page that imitates a saved site (6.4, strong): the popup keeps its warning and offers
  nothing, and the app refuses `pick` there with a bare `LOOKALIKE`. A weak lookalike is marked in the picker.
* The user chooses one login and confirms; the confirmation works only once the picker was shown for a
  second (as *Allow once*, 5.2). Cancel, the 2-minute timeout, the end of the session, "No browser access"
  and every lock close the picker, and the browser gets nothing.
* The choice is a **grant in memory**, bound to the session that asked (so to its pairing, connection and
  unlock), the origin and the one login. That session's next `candidates` of that origin lists exactly that
  login, `match: "picked"`; no other session, origin or pairing sees it. Its `ref` gives one password and
  one code through the ordinary `secret` path, where the re-prompt rule (5.4), the budgets and notices
  (5.2) and "No browser access" all apply. It lasts 5 minutes, and once used 1 minute more (for the code
  after the password); a new choice, the session's end and every lock end it. *One fill* rather than
  "until lock" because the user decided for this page now; a login wanted again belongs on its website.
* *Add this website to the entry* is **off for every page**. Beside the page's origin the picker shows the
  sites (registrable domains) of the chosen login's saved websites. If the page's site is none of them, the
  picker warns "This page is not one of the saved websites of this login. Only add it if you are sure this
  site belongs to <entry>" and needs a second box naming the login and the host; the server refuses the add
  without it. The origin is added before the grant, so the page is an ordinary `exact` match of that login
  from then on (for every browser, as any website saved in the app). It is a write the user makes in the app,
  not one the browser asks for, so it does not need the pairing's scope `write` (9); a read-only vault or
  login refuses it as any edit, and then nothing is granted. Every added website is a notice in the app.
* Limits: one picker at a time (for all pairings, `PICK_BUSY` for any other); one per pairing every 10
  seconds, and after one the user cancelled or let expire 1 minute, doubling up to 16, until a choice; each
  `pick` counts against the lookup budget of 5.2. Every choice, added website, cancelled, expired or refused
  picker is a line of *Browser activity*.

### 5.7 Cards and identities

Phase 2 fills payment cards into payment forms and identities (name, contact, address, birth date) into address
and contact forms, with the protections of logins and a few of their own. Cards and identities have no websites,
so there is no match: the rules below decide what a page may get instead.

* **The page asks first, by its fields.** The extension looks for fields by their autocomplete tokens (`cc-number`,
  `cc-exp`, `postal-code`, `email` …) in the top document only, and asks the app for cards only if the page has
  card fields and for identities only if it has an address or contact form (two parts of an identity or more),
  each only while its switch in the extension's settings is on (both on by default).
* **A bounded list, not a listing.** `items` gives at most 10 cards and 10 identities, always the same first ones
  (favourites first, then by title), display data only: a card's title, brand and last four digits (the card number
  hint the app's lists show; none while the vault's hint is off) and whether it is protected; an identity's title and
  whether it is protected. No name, number, expiry or address. It counts as a lookup of 5.2. An entry past the
  tenth cannot be filled from the browser; the popup says so (make it a favourite to bring it forward).
* **Only the fields the page marks for it.** The popup names the parts the form will receive before *Fill* ("Name,
  E-mail, Birth date …"). A click sends `values` with the parts the page's checked fields need (autocomplete
  tokens) and gets exactly those, computed in the app: a page with a postal-code field alone gets the postal code,
  not the street. A card's PIN and an identity's document number are never a part. One `values` is one secret of
  the budgets of 5.2 (one a second, 20 per unlock, 60 a day), a notice and a line of *Browser activity*
  (`card`, `identity`); one that finds none of its parts (`NO_VALUE`) releases nothing but counts as a lookup
  and waits the second, so it is no free oracle.
* **Every card is confirmed in the app.** Each card fill through the bridge needs the user's *Allow once* in the
  app, which names the card and the page, whatever the card's flags and the budgets say: cards made before, imported
  or with the re-prompt flag off are protected as well, and a compromised extension gets no card number without a
  click in the app per card. A card with the re-prompt flag (on for new and imported cards, the user may turn it off
  per card) asks for the master passphrase instead, which names the card and the page as well (a grant of 5.4 for
  one fill).
* **Identities need the pairing's permission.** "May fill identities" is a scope per pairing, off by default and
  granted only in the app: the first identity fill of a pairing without it is refused (`NO_IDENTITIES`) and asks
  the user once per unlock (*Allow filling identities*, or the switch under *Browsers*). Then identities are filled
  within the budgets. Birth date, address parts and phone need a second click in the popup that names them.
* **Cards only on `https` pages**, never on a strong lookalike (6.4), never in an iframe (6.6, top document only);
  the app refuses a card for an `http` page (`NOT_SECURE`) and either kind on a strong lookalike itself, since it
  cannot see the page. Identities fill on `https` and on `http` pages; on an `http` page the popup says "This page is
  not secure" and every fill needs its second click.
* **Field checks of their own** (7.3): the card number only into a field marked `cc-number`, the security code
  only into one marked `cc-csc`, never into a field that is not marked so; every target passes the visibility
  checks of 7.3 and stricter ones for disguised fields; identity values only into fields marked with their token
  (or, where a field has no token, a conservative name of it, never a password field).

## 6. Domain matching

### 6.1 Principles

* Matching runs **in the app**, on the origin (scheme, host, port) the extension sends, against the
  URL objects of the entries. Paths and queries of the page never leave the browser. The extension
  gets no list of websites to match itself.
* **No fuzzy matching**, no "similar name", no title matching. A lookalike domain gets no candidate;
  that silence is the main phishing defence, as it is for every manager that fills by origin. Similarity is
  used only the other way round: to *warn* on a page that gets nothing (6.4), never to offer a login.
* The rules are fixed and documented; a deviation for one URL is stored on that URL object
  (6.5), never guessed.
* **Memory:** under Epsilon GC (DESIGN 7.2) nothing allocated is ever freed, so the app builds a
  **host index** once at unlock (registrable domain → URL objects, parsed and converted to ASCII)
  and updates it when an entry changes; a lookup then takes one page origin and walks one bucket.
  A test fixes an allocation budget per `candidates` and per `secret` (measured with
  `ThreadMXBean.getThreadAllocatedBytes`), so that the per-unlock limits of 5.2 also bound what
  the bridge can allocate; the heap check of DESIGN 10 runs before every bridge request.

### 6.2 Parsing

* **Page URL:** parsed by the browser (WHATWG URL [25]); the extension sends `scheme`, `host`
  (ASCII, punycode A-labels as the URL parser produces them) and `port` (explicit or the scheme's
  default). Only `https:` and `http:` pages are considered; `file:`, `data:`, `blob:`, `about:`,
  extension and browser pages, and every opaque origin (sandboxed documents) get no candidates.
* **Stored URL:** parsed by the app with the same rules. A URL without `://` before its first `/`,
  `?` or `#` has no scheme (`example.com/login`, `example.com:8443/x`, as importers produce them)
  and is read with `https://` put in front, so `example.com:8443` is never taken for a scheme.
  Userinfo, path, query and fragment are ignored for matching; a URL that does not parse, or has
  another scheme (`android://`, `iosapp://`), matches nothing. `Hosts.siteOf` (prefix `www.`
  removed) is not used for matching.
* **IDNA:** the host is converted to ASCII exactly as the URL Standard's "domain to ASCII" does
  [25]: UTS 46 [38] with non-transitional processing, `CheckBidi` and `CheckJoiners` on,
  `CheckHyphens`, `UseSTD3ASCIIRules` and `VerifyDnsLength` off. The JDK's `java.net.IDN` implements
  IDNA2003, which maps `faß.de` to `fass.de` where browsers produce `xn--fa-hia.de`; an entry for
  one would be offered on the other. The app therefore uses ICU4J's UTS 46 implementation
  (`IDNA.getUTS46Instance` with `NONTRANSITIONAL_TO_ASCII`, `CHECK_BIDI`, `CHECK_CONTEXTJ`, without
  `USE_STD3_RULES`). ICU always reports some errors that the URL Standard switches off, so exactly
  these are masked out of `IDNA.Info.getErrors()`: for `CheckHyphens = false` `HYPHEN_3_4`,
  `LEADING_HYPHEN` and `TRAILING_HYPHEN`; for `VerifyDnsLength = false` `LABEL_TOO_LONG`,
  `DOMAIN_NAME_TOO_LONG` and `EMPTY_LABEL`. Without the mask a host such as
  `r3---sn-abc.googlevideo.com` (hyphens in positions 3 and 4) would never match. Any other error
  makes the host match nothing. If the ICU4J dependency is not accepted (section 14, question 13),
  the fallback is strict: a stored host that is not pure ASCII matches nothing, and the editor asks
  for the address as the browser shows it. Test vectors: the web-platform-tests `toascii` cases
  [39], and in particular `ß` (`faß.de`), final sigma `ς`, ZWJ and ZWNJ, the full-width and
  ideographic dots (U+FF0E, U+3002, U+FF61), upper case, mixed scripts, and hosts that only the masked
  checks would refuse: `r3---sn-abc.googlevideo.com`, `-leading.example`, `trailing-.example`, a
  label of 64 characters, a host of more than 253 characters and a trailing dot.
* **Registrable domain** (eTLD+1, "site" [25][26]) is computed with the Public Suffix List [24],
  **both sections** (ICANN and PRIVATE): `alice.github.io` and `bob.github.io` are different
  sites, as browsers treat them. The list is a snapshot shipped in the jar and updated with every
  release (Hatchlock makes no network requests). The list changes a few times a week [24]; a suffix
  added after the snapshot makes two sites look like one until the next release, so the release
  checklist updates it (finding 22).

### 6.3 Rules

For a page with scheme `S`, host `H`, port `P` and stored URL with scheme `S'`, host `H'`, port `P'`:

The scheme and port rules below must hold first. Then the first row that applies decides:

| # | Case | Result | Kind |
|---|---|---|---|
| 1 | `H` and `H'` are equal | match | `exact` |
| 2 | `H` or `H'` is an IP address (v4 or v6) or `localhost`, or `H'` is itself a public suffix (`github.io`, `co.uk`), or the URL object says `match: host` (6.5) | no match | – |
| 3 | `H` and `H'` have the same registrable domain | match | `site` |
| 4 | otherwise | no match | – |

* **Scheme:** an `https:` page matches stored `https:` URLs, stored URLs without a scheme, and
  stored `http:` URLs (an upgrade: a login once used without encryption is safe to offer on the
  encrypted page of the same site; LastPass and older Bitwarden exports contain many `http:` URLs).
  An `http:` page matches only stored `http:` URLs, and only `exact`; the popup then marks the fill
  "not encrypted". Credentials stored for `https:` (or without a scheme) are never offered on
  `http:`, so an attacker who controls an unencrypted page (or injects into one) cannot harvest
  them; this is the downgrade of Silver et al. [10].
* **Port:** with an explicit port in the stored URL, the page's port must be equal. Without one, the
  page must be on its scheme's default port (443 or 80; a stored `http:` URL without a port matches
  an `https:` page on 443). A service on `example.com:8443` is a different thing from `example.com`
  and must be stored with its port.
* **`site` matches need a second click.** One click fills only an `exact` candidate. A `site`
  candidate is listed under "Other addresses of `example.com`" with its matched host, and its click
  opens a confirmation in the popup that names both hosts: "Fill the login of `accounts.example.com`
  into `sites.example.com`?". A multi-tenant host or a subdomain taken over through a dangling DNS
  record that shares the registrable domain cannot get the login with the single click the user
  makes out of habit.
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

Silence alone is easy to overlook: "No logins" on `g1thub.com` looks like a missing entry, and the user
copies the password from the app. So when a page gets no candidate but resembles a saved site, the app adds
that site's registrable domain and a strength to the `candidates` answer (`lookalike`; never with candidates,
never with anything of an entry, at most one domain: the best match, so that a common brand added to the host
cannot hide the warning). A **strong** resemblance (a homograph, the saved domain at the start of the host as in
`github.com.evil.example`, the saved brand as the host's first or second label as in
`paypal.secure-login.com`, or the brand only through a confusable as in `g1thub.com`) gets a warning that names
both hosts: "This is not github.com. You saved a login for github.com; this page is g1thub.com." A **weak**
one (the same label under another suffix, `amazon.de` for `amazon.com`; a hyphen part, `github-login.example`;
one edit on a label of at least 6 characters) may be a sister site, so it gets a calm notice: "You saved a
login for amazon.de, not for this site." Neither offers anything to fill. The rules look only at fixed
places of the host, so one lookup can test only a few saved domains (DESIGN 9.17, finding 11). A page of a
saved registrable domain never gets either (its subdomains, other ports, `http`), nor do IP addresses,
`localhost` and public suffixes. The warning is a hint: a lookalike that the rules do not catch still gets
only "No logins", as before.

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
* **Same-origin iframes** (same scheme, host and port as the top frame): not in the MVP, which
  injects into the top document only (7.2). Later they are treated like the top frame, with their
  own probe (`self.origin` equal to the top's origin).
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
* **Probe and fill scripts:** injected with `scripting.executeScript` into the top document only,
  the fill addressed by `documentId` (Chrome 106 and later [22]) where the browser supports it, by
  tab and frame id otherwise (Firefox), with the values as arguments. Without the inline menu there
  is **no permanent content script** and no message channel a page could talk to (no
  `externally_connectable`, no `runtime.onMessage` handler for content scripts, no
  `window.postMessage` listener).
* **Inline menu script (opt-in, 7.4):** only while the user has turned the inline menu on, a small
  content script is registered at run time (`scripting.registerContentScripts`, top frame only). It
  holds no secret, never fills, and can send exactly one request (`inline-open`), which the
  background accepts only from frame 0 of the active tab whose URL origin matches the sender,
  rate-limited per tab.
* **Permissions (MVP):** `nativeMessaging`, `activeTab`, `scripting`, `storage`. `activeTab` grants
  access to the active tab only after the user invokes the extension (toolbar click or command) and
  only for that site [22]; no `<all_urls>` host permission, no install warning about reading all
  sites. No `clipboardWrite`, no `webNavigation`. `storage.local` holds only settings; the pairing
  id lives in the extension's IndexedDB next to `K_p`.
* **Optional permissions:** `http://*/*` and `https://*/*` as `optional_host_permissions`, asked
  for only in the click that turns the inline menu on and removed when it is turned off. While they
  are granted, content scripts (and a compromised renderer of any web page) can read and write
  `storage.local`, so no setting may weaken a security check (7.4).

### 7.2 The fill, step by step

1. The user clicks the toolbar button, or presses the extension's keyboard command, which only
   opens the popup (`_execute_action`); no command fills directly.
2. The background reads the active tab's `url` from the tabs API (`tabs.Tab` has no document id)
   and injects a **probe** into the tab's top frame. The probe returns `self.origin`, the origin of
   the document as the browser enforces it: `"null"` for a document with an opaque origin (CSP
   `sandbox`), where `location.origin` would still show the URL's origin. The injection result
   carries the `documentId` (Chrome) and `frameId`. If `self.origin` is not the origin of the tab's
   URL, there are no candidates. Otherwise the background sends `candidates`.
3. The popup shows the candidates (title, username, matched host, re-prompt and TOTP marks).
4. The user clicks one (a `site` candidate needs the confirmation of 6.3). The background sends
   `secret` for the username and the password.
5. The background injects the fill script into the same `documentId` (Firefox: the same tab and
   frame id). Before writing, the script checks that `self.origin` still equals the expected origin
   (a navigation or a swapped document in between aborts), finds the login form and checks every
   target field (7.3), **all of them before writing any**.
6. It writes the username, then the password, through the `value` setter taken from
   `HTMLInputElement.prototype`, and only then dispatches `input` and `change` on each, so a page's
   synchronous event handler cannot move or hide the second field between the checks and the
   writes. It never submits the form.
7. The background and the script drop every reference to the values. The popup closes.

**Finding fields without trusting the page's DOM shape.** Content scripts run in an isolated world,
so the page cannot change the prototypes they see, but it can still clobber named properties:
`<input name="elements">` replaces `form.elements`, an element with `id="forms"` can shadow
`document.forms`. The scripts therefore use only methods and getters taken from the prototypes
(`Document.prototype.querySelectorAll`, `Element.prototype.getAttribute`,
`Node.prototype.contains`, the `type`, `form` and `value` accessors of
`HTMLInputElement.prototype`, called with `.call`), never a named property of a form or the
document. The login form is the focused field's form, else the single visible form with exactly
one password field; anything else asks the user to click into the username field first.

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
this page".

**Cards and identities (5.7)** use the same checks on every target field, plus these: a value goes only into an
`<input>` (text, tel, email, number, password only for `cc-csc`, date for `bday`, month for `cc-exp`), a
`<select>` (an option matching the value; none, and the field is left alone) or a `<textarea>` (the street), never
into a hidden or covered one; the card number only into a field whose autocomplete token is `cc-number`, the
security code only into `cc-csc`; identity values into fields with their token, or, for a field without any token,
a name or id that names it plainly (`email`, `phone`, `zip`, `postcode`, `city` …), never into a password field;
the fields of one form and one section (`section-*`, `shipping`/`billing`): the focused field's group, else the
only group, else the popup asks to click into the form first. Against disguised fields: at least 16×16 CSS pixels,
at least half as high as the tallest field of the group, and a text colour that is not transparent and not the
field's own background colour. A field that fails a check is not a target (and its part is not asked for). A
page with more than 300 fields or 20 000 elements is not searched for payment or address forms at all. The
write pass finds its targets again and writes only if they are exactly the targets of the check pass (the same
fields with the same parts, in the same order); any difference, or a target failing a check again right before the
writes, and nothing is written. A page can still read a filled field with its own scripts; that is inherent in filling
and the reason why matching (6) is strict.

### 7.4 Inline menu (opt-in)

An icon or menu inside the page is what users expect from Bitwarden or 1Password, and what the 2025
DOM-based extension clickjacking research broke in most managers: the page made the extension's
injected UI transparent or covered it and let the user click it unknowingly [12]. It is off by
default and follows these rules:

* It is shown only for a visible, focused field, inside a **closed** shadow root, in the top layer
  (`popover`), with style changes watched (`MutationObserver` on the host, `html` and `body`) and
  the checks of 7.3 repeated on every show and before every click is acted on. A closed shadow root
  hides the UI from the page's selectors but is not a security boundary by itself [28].
* **It never fills.** A click on it opens the extension's own UI (the popup, or a small extension
  window positioned next to the field), where the user picks the entry. Tóth names a separate
  window as the safest design [12]; the cost is one more click.
* No inline UI in cross-origin frames.

As built (extension repository, `src/page/inline.ts`, `src/background/inline.ts`):

* **Showing:** a button in a closed shadow root of a `popover="manual"` host, styled with
  `!important` rules from constructed style sheets; hidden while the page's window is not focused.
  Pages whose `html` element is transformed, filtered or not fully opaque get no button.
* **Accepting a click:** only a trusted event on the button, at least 500 ms after it last appeared,
  moved or changed (and after the page's window regained focus), at most once a second, and only if
  the 7.3 checks pass again at that moment: not covered (`elementsFromPoint`, other top-layer
  elements including ones inside shadow roots, IntersectionObserver v2 where available), visible,
  in the viewport. DOM methods are taken from the prototypes; any check that throws counts as
  covered.
* **Opening:** `action.openPopup()` where the browser allows it, else a small extension window
  centred over the browser window (never at the cursor or the field), bound to the target tab by a
  128-bit token and the window's tab id.
* **Choosing:** in the popup and the window, *Fill*, *Fill code*, *Copy code* and *Disconnect* act
  only after the list has been visible with the window focused for 600 ms; any input before that
  restarts the time, so a rapid-click game never reaches them.
* **Residual:** a page can still trick the user into opening the extension's UI; it cannot make it
  fill, and the UI fills only matching candidates into checked fields.

## 8. Secrets in the extension

* **Nothing secret at rest** except `K_p` (non-extractable for the extension's code, but stored as
  bytes in the profile, 4.1). Passwords, codes and candidate
  lists are never written to `storage.local`, `storage.session`, IndexedDB, the cache or a file.
* **Lifetime in memory:** a password exists as a JavaScript string in the background and in the fill
  script for the duration of one fill (step 4 to 7 of 7.2). JavaScript strings cannot be wiped; the
  browser's process memory is outside the hardening of DESIGN 7, as it already is for the web UI
  (DESIGN 10, "What the web UI costs"). Candidate lists live while the popup is open.
* **The session keys** `K_h` and `K_enc` are non-extractable CryptoKeys in the background's memory; when the
  service worker is stopped it is gone and the next request opens a new session (4.2).
* **DOM:** the only secrets that reach a page are the values written into the chosen fields. The
  popup never puts a password into its own DOM (no "show password" in the MVP).
* **Clipboard:** the extension does not use the clipboard; usernames, passwords and codes are
  copied by the app (5.3), so a copied value never passes through the extension, its messages or the
  popup. It is on the system clipboard, though, where other programs can read it (12, row 32), and once
  the user pastes it into a page that page has it, as after a fill.
* **Logging:** the extension and the relay log no message content, URL, title or username; the
  release build contains no `console` calls on the message path. Errors are reported as codes.
* **Remote code:** none (MV3 forbids remotely hosted code); the extension loads nothing from the network and
  needs no host permission for any server.

## 9. Saving logins and generating passwords

As built (app: `BridgeService`, DESIGN 9.18 "Writes"; protocol: API.md "Saving and generating";
extension: popup, `src/page/inject.ts`). Both act only on a click in the extension's own UI, never on
page load or form submit, and never from page content alone.

* **Generate and fill:** on a sign-up or change-password page (a `new-password` field, a password with
  its confirmation, or a field named as a new password), the popup offers *Generate a password for
  this site* with the app's defaults (32 characters of all classes) or chosen length, classes or
  passphrase words, and a username the user types or edits (prefilled from a visible email or
  username field). The app proposes the target (a new login for the page's origin, or the exact login
  of this origin and username, whose password it replaces); on *Confirm* it writes the login (a
  **generated** login, a token, the default kind, README; a passphrase is stored) and only then
  returns the password for one fill into the new-password field and its confirmation. The entry
  exists before the password is used, so a failed sign-up leaves an entry, never a lost password.
* **Save a login:** *Save this login* reads the username and password from the visible form (7.3
  rules; a confirmation field must hold the same password) at the click and sends `save`; the app
  proposes a **stored** login, or an update of the exact login of this origin and username, and the
  popup shows the target for confirmation. An update keeps the old password as previous password 1.
  The same password is not written but answered as an update (the app's notice says unchanged). No automatic capture on form submit (reading every
  submitted form needs a content script on every page and turns a page's fake form into an
  injection path).
* **Scope:** a pairing scope `write`, off by default, granted separately in the app (asked on the
  first write, once per unlock, with what it allows; a switch per pairing under *Browsers*).
* **Limits:** one write every 2 s, 10 per unlock, 30 per pairing and day, then *Allow once* in the
  app per write; proposals count as lookups; a generated password counts as a secret (5.2).
* **History:** a login's password is replaced through the bridge at most once a day, and never when
  that would drop a previous password (5 are kept), without *Allow once* in the app naming the login.
  The undo this offers is bounded: the replaced password is the newest previous password until the
  user changes it again; older ones age out of the 5 slots only with the app's consent.
* **Where:** only the page's origin from the tabs API and the probe; a new login only for `https`
  pages; an update only of an exact match (6.3 rule 1) with the same username; never another origin's
  login, a `site` match or a lookalike (a strong lookalike gets nothing saved); never a re-prompt
  login, a read-only vault or a vault with "No browser access". *Save* never writes a typed password
  into a generated login; *generate* may give a generated or stored login a new password (a rotation).
* **Values are plain text:** the KeePassXC 2.8.0 finding (entry references injected through entries
  the extension creates) is a reminder that every write path is an injection path [15]. Hatchlock
  interprets no value; values from the page are checked as plain text (lengths, no control or format
  characters, no `{NAME}`/`{NAME:` placeholders) so that they stay inert in any tool an export reaches.
* **Secrets:** the typed password crosses the bridge in a binary request frame and is held by the app
  as `char[]` only until the confirmation (at most 2 minutes); the extension keeps it in the
  background's memory for one request and stores nothing.

## 10. Distribution

### 10.1 The extension

* **Its own repository** (name open, 14): a TypeScript MV3 extension, GPL-3.0 like Hatchlock, one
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

**The installation must be private before the browser may run it.** The browser runs the relay as
the user, so whoever can replace the relay, its Java runtime, the jar or any folder above them
(renaming a folder replaces everything below it) gets code running as the user the next time the
browser connects. On Windows a folder created directly under `C:\` gives *Authenticated Users* the
right to modify it, so a `.zip` unpacked to `C:\Hatchlock` is writable by every account of the
machine; on Linux a `.tar.gz` unpacked into a group-writable folder is writable by the group.
Therefore:

* **Setup checks** (in the app and in `hatch browser setup`) two sets of paths. "Trusted" below
  means the user, root, or (Windows) SYSTEM, TrustedInstaller and Administrators; on macOS also the
  group `admin` (as on `/Applications`), on Linux no group at all besides the user's private group
  (administrators there are root, which is trusted; `sudo` and `wheel` members are not counted).
  * **The installation itself:** the relay binary, the runtime folder with everything in it, the
    jar, and the folders that contain them up to the installation's top folder (`Hatchlock.app`,
    `%LOCALAPPDATA%\Programs\Hatchlock`, `/opt/hatchlock`). Each must belong to a trusted owner,
    and nobody else may write: Linux and macOS no group (except a trusted group) or other write
    bit; Windows no allow entry for any untrusted principal that grants write data, append data,
    create files or folders, write attributes, delete, delete child, change permissions or take
    ownership, inherited entries included.
  * **The folders above the top folder,** up to the root: only rights that let someone replace or
    redirect the path below count, because creating a new file or folder next to it (what
    *Authenticated Users* may do in `C:\`, or anyone in a sticky `/tmp`) changes nothing in the
    installation. Refused are: an untrusted owner; on Windows an untrusted principal with
    `DELETE`, `WRITE_DAC` or `WRITE_OWNER` on the folder, or `FILE_DELETE_CHILD` on its parent
    (each of which allows renaming or replacing the folder); on Linux and macOS a group (except a
    trusted group) or other write bit on the parent without the sticky bit (which would allow
    renaming the folder away and putting another in its place).
  * A link or junction anywhere on the way is refused. If a check fails, setup refuses and names the
    path: "Others can change `C:\Hatchlock`; move Hatchlock to `%LOCALAPPDATA%\Programs\Hatchlock`
    and set up again". The host manifests and their folders are checked the same way after
    writing.
* **The app repeats the check at every start** for the registered relay; if the installation has
  become changeable by others, it removes its host registrations and says why. The relay runs the
  same check on itself at start and exits, writing nothing, if it fails (this helps against a
  folder that became writable later; a relay that was already replaced does not check anything,
  which is why setup and the app check first).
* **Recommended locations:** on Windows `%LOCALAPPDATA%\Programs\Hatchlock` (private to the user) or
  `C:\Program Files\Hatchlock` (administrators only), for the `.zip` in its documentation and for
  the `.msi` as its install folder (the phase 0 work checks the current installer against the rule); the `.deb` installs under `/opt` or `/usr` (root only); the `.tar.gz`
  documentation names `~/.local/opt/hatchlock`; macOS uses `/Applications` (above).

**Unsigned app.** Hatchlock is not code-signed (README). Browsers do not verify the native host
binary; they start whatever the manifest's path names [19][20]. The integrity of the relay
therefore rests on the file permissions of the installation and of the manifest, exactly as the
integrity of the app itself does. Signing would not change this for the browser; it matters for
Gatekeeper and SmartScreen when the browser starts the relay. Whether macOS blocks a quarantined
relay started by a browser, after the user allowed the app once, must be tested before the MVP
(open question, 14). 1Password, which is signed, additionally verifies the browser's code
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
* URL parser, UTS 46 IDNA and Public Suffix List matcher with the host index in `vault/`, with
  test vectors and the allocation budget test (6), including the `ext.match` editor (6.5);
* host registration with the installation checks (10.2) and `hatch browser setup/remove`;
* the detached start of the app from the relay, tested per browser and system (3.3);
* DESIGN.md gets a section on the bridge, API.md the bridge protocol, this concept its review.

**Phase 1, MVP extension:** Chrome (and Edge from the same build) and Firefox, desktop; toolbar
popup and keyboard command (opening the popup); fill username and password into the top
document; copy TOTP through the app; fill a code into a one-time-code field; status, *Start
Hatchlock*, *Open Hatchlock*; pairing and disconnect. Permissions `nativeMessaging`, `activeTab`,
`scripting`, `storage`.

**Phase 2:** inline menu under the rules of 7.4 (built, opt-in); generate and fill, save a login (9, built);
same-origin and cross-origin iframe filling with the frame's origin (6.6); shared-credential groups (6.5);
cards and identities into payment and address forms (with their own field checks and a re-prompt
default for cards; 5.7, built for the top document).

**Phase 3:** Safari with the native macOS app; passkeys for websites (a separate concept).

## 12. Attacker review

Severity: **critical** (all or many secrets without user action), **high** (secrets of one or more
sites with little user action, or a cheap and broad attack), **medium** (needs an unlikely
precondition or yields little), **low** (availability, information about the vault's state). Every
critical and high finding below is resolved by a rule of this design; the residual risk is what
remains after it.

| # | Attacker | Attack | Sev. | Mitigation (section) | Residual |
|---|---|---|---|---|---|
| 1 | malicious web page | hidden or invisible login form in the page or an iframe, filled on page load: harvest every visited site's password ("sweep attack") [10][11] | critical | no fill without a click in the extension's UI; top document only; field visibility checks (5.2, 6.6, 7.2, 7.3) | none for automatic harvesting |
| 2 | malicious web page | clickjacking of injected UI (opacity 0, overlays, top-layer popover) [12] | high | the inline menu is opt-in, never fills, accepts only trusted, delayed clicks after the checks of 7.3, and opens the extension's UI away from the cursor, whose actions wait 600 ms (7.4) | the user can be tricked into opening the popup; it still fills only matching candidates into visible fields |
| 3 | malicious web page | calls the app directly (`fetch` to loopback, WebSocket) | high | no TCP listener for the extension; bridge on an owner-only Unix socket; the HTTP API keeps its token, `Host`/`Origin` and no-CORS rules (3.1, 3.2) | none new |
| 4 | malicious web page | talks to the extension: `postMessage`, fake events, DOM clobbering, synchronous event handlers during the fill | high | no `externally_connectable`, no `postMessage` listener; a content script only while the opt-in inline menu is on, with one gated, rate-limited request (`inline-open`) that cannot reach a fill (7.1, 7.4); URL from the tabs API and `self.origin`; prototype methods only; all checks before any write, events after all writes (5.1, 7.1, 7.2) | a page can make filling fail (availability) |
| 5 | malicious web page on an `http:` origin, or a network attacker injecting into one | downgrade: get credentials saved for `https:` | high | `http:` pages match only stored `http:` URLs, `exact` only, and are marked; the upgrade direction (`http:` stored, `https:` page) is allowed (6.3) | users who store `http:` URLs get the risk they chose |
| 6 | phishing lookalike domain (`paypa1.com`, IDN homograph) | user expects a fill | high | exact registrable-domain match on A-labels, no fuzzy matching, punycode shown; a page that resembles a saved site gets a warning (strong) or a notice (weak) naming both hosts instead of "No logins" (6.1, 6.4) | the user copies the password from the app by hand despite the warning, or the lookalike is one the rules do not catch |
| 7 | hostile or taken-over subdomain of a trusted site (dangling DNS record), or a multi-tenant host | gets the parent site's login with one click | medium | PSL with the PRIVATE section; a `site` match needs a second click on a confirmation naming both hosts; per-URL `match: host` (6.2, 6.3, 6.5) | a user who confirms the named foreign host; **accepted**: the confirmation states it, and exact-host-only would break the common login on `www.` or `accounts.` hosts |
| 8 | embedding page | cross-origin or sandboxed iframe receives the top site's login [14][15] | high | no fill in any iframe (MVP); later only with the frame's own origin and named in the popup; opaque origins never, checked with `self.origin` (6.6, 7.2) | none in MVP |
| 9 | malicious other extension | reads the filled field or the page, or the Hatchlock web UI tab, with its own host permissions | high | not preventable by Hatchlock: an extension with access to all sites can read every page, including what any manager fills, and the web UI itself; the docs say so and recommend few extensions (and `hatch` for the most sensitive use) | **high, accepted** (as for every extension-based manager; outside what an application can control) |
| 10 | malicious other extension | talks to the native host | high | `allowed_origins`/`allowed_extensions` [19][20]; the relay passes the canonical caller `O` and the app binds pairing and sessions to it (3.2, 4.2) | spoofing our extension id needs an action as the user (an unpacked extension copying the store `key`, a Firefox temporary add-on with our add-on id, developer mode) and then still a pairing confirmed in the app: out of scope (12) |
| 11 | compromised Hatchlock extension (hijacked store account, malicious update, supply chain) | asks for passwords of arbitrary URLs; probes which sites have entries; keeps the vault unlocked | high | no list or search; per unlock at most 20 secrets and 200 lookups, per pairing at most 60 secrets a day, then a click in the app for each further secret; lookups never count as activity, secrets only within the budget; `matchedHost` only; every release shown live in the app; revocation (5.1, 5.2, 5.5); reproducible builds, 2FA on store accounts (10.1) | up to 20 passwords per unlock and 60 per day, and the titles and usernames of up to 200 probed sites per unlock (or, through `lookalike`, at most one saved registrable domain per probe, found only at the few fixed places of the probed host that 6.4 names), visible in the app as they happen; **medium, accepted**: the same as one ordinary session of use, and the extension cannot extend it |
| 12 | local malware running as the user | reads `K_p` (pairing file, browser profile), the instance folder, the app's or browser's memory; replaces the relay or a host manifest | – | out of scope (DESIGN 1); E2E protection keeps the relay free of secrets (4.3) | everything while unlocked, as today |
| 13 | another local user | connects to the bridge, reads the instance or pairing data, registers a host in the victim's profile | high | owner-only instance and pairings folders and socket (DESIGN 9.4, 3.2, 4.1); peer-user check where available; per-user manifests in the victim's home are not writable by others | an administrator can do anything (trusted) |
| 14 | another local user | replaces the relay, its runtime, the jar or a folder above them (a `.zip` unpacked to `C:\`, a `.tar.gz` in a group-writable folder), so the browser runs the attacker's code as the victim | high | setup refuses an installation that anyone but the user or administrators can change, the app re-checks at every start and removes the registration, the relay checks itself; recommended private locations (10.2) | none while the checks pass |
| 15 | stolen copy of the home folder or browser profile (backup, profile sync) | uses `K_p` from the profile's IndexedDB or the pairing file | medium | `K_p` works only through the user's bridge socket, i.e. with code running as the user on that machine (12); revocation in the app; no `storage.sync` (4.1) | none beyond 12 |
| 16 | rogue native host (another program registered under our name, or a planted manifest) | phishes the extension, or sends `UNPAIRED` to cut it off | medium | registering in the user's profile needs the user's rights (12); the `hello` MAC fails without `K_p` and the extension shows "This is not your Hatchlock"; `UNPAIRED` never deletes the key (4.1, 4.2) | a rogue host before pairing can show a fake pairing; the code is shown only by the real app |
| 17 | MITM of loopback | read or alter bridge traffic | – | no loopback network traffic for the bridge (3.2); the web UI's own loopback risks are unchanged (UR 6) | none new |
| 18 | someone at an unlocked, unattended computer | fills logins one by one | medium | as with the open web UI today; re-prompt entries need the master in the app, per entry (5.4); lookups do not keep the vault unlocked (5.5); **accepted**, the same exposure as the open web UI | as today |
| 19 | re-prompt bypass | the browser gets every re-prompt entry because the user re-entered the master for something else (an export) | medium | the bridge ignores the app's re-prompt window; a per-entry, per-pairing, single-use grant after a re-entry in the app (5.4) | none |
| 20 | pairing confusion | a second extension or profile is approved in place of the one the user sees | high | the code goes from app to user to the popup; the pending pairing is bound to the socket connection that began it; one pending pairing; three attempts; 2 minutes; the label is cleaned (4.1) | none |
| 21 | replay or reordering of bridge messages | repeat a `secret` request seen earlier | medium | per-session keys from fresh nonces, bound to the instance and caller; sequence numbers; GCM; sessions end on lock and port close (4.2, 4.3) | none |
| 22 | race between candidate lookup and fill (navigation, frame swap) | value written into another document | high | probe and fill addressed by `documentId` (Firefox: frame id), `self.origin` checked again before writing (7.2) | none |
| 23 | IDNA mismatch | an entry for `faß.de` offered on `fass.de` because the app and the browser convert differently | medium | UTS 46 non-transitional as the URL Standard, with ICU4J, any error matches nothing; strict fallback without ICU4J; test vectors (6.2) | none |
| 24 | bridge flood or a looping extension | pushes the app's never-freed heap to the clean stop | medium | host index built at unlock, allocation budget per request with a test, per-unlock limits, 4 connections, 64 KiB messages, the heap check before each request (3.2, 5.2, 6.1) | the clean stop of DESIGN 10 (availability only) |
| 25 | denial of service | flood `status`, `open`, `pair.begin`; spam starts of the app | low | rate limits (3.3, 3.4, 4.1); the app's memory budget and clean stop (DESIGN 10) | availability only |
| 26 | the started app dies with the relay, or holds the browser's pipe | availability | low | detached start with null stdio and a clean environment (3.3) | none |
| 27 | supply chain of the PSL snapshot | a wrong list merges two sites | medium | the list comes from publicsuffix.org with the release, its diff is reviewed in the release PR; **accepted**: the stale-list window is one release | a stale list until the next release |
| 28 | broken or compromised relay, or a bug in it | delivers a frame of instance A on B's channel, or reorders frames | medium | the relay labels a frame by the connection it came from, not by its content; `I` and `O` are in the HKDF info of `K_enc` and in the hello MAC, and each channel accepts only the next sequence number, so a misdelivered or reordered frame does not open and ends that session (`SESSION_ENDED`); an answer on a channel that asked nothing ends that channel; instance messages for an instance without a channel are dropped (3.2, 4.2, 4.3) | a relay can always stop or delay sessions (availability only); it never sees a secret in clear but `K_p` once (4.1) |
| 29 | compromised extension, or one in a loop | attaches to many instances, floods one port, or makes one instance block the others | low | at most 8 attaches per relay and a second attach of one instance refused; at most 1 MiB waiting per instance, more ends that attach alone; at most 16 requests of the relay's own waiting, each further one answered `BUSY` in its turn and a flood ending the relay; `status` answers within 4 seconds however many instances hang, and in the extension a request of the relay's own that times out fails alone; a frame that is not JSON ends its attach alone; every instance still takes at most 4 connections (3.2). A further port starts a further relay: the browser allows that, so the instance's 4 connections, not the relay, are the real bound | availability only |
| 30 | compromised Hatchlock extension, or a page that fools it | writes: plants logins or references, overwrites passwords and flushes their history, uses `save` as an oracle for a saved password, saves a phishing site's login | high | scope `write` off by default and granted only in the app; two steps with the target shown; exact origin and username only, `https` for new logins, no strong lookalike, no re-prompt target, no typed password or passphrase into a generated login (`generate` may rotate a generated or stored one); target checked again at the confirmation; plain-text values without placeholders; 1 write per 2 s, 10 per unlock, 30 a day, then a click in the app; **one replacement of a login's password per day** and **none that drops a previous password** without a click in the app naming the login; an identical password is answered `updated` and counted (no oracle); every write shown in the app (9) | per unlock up to 10 new logins on origins the extension names, and per login at most one replaced password a day, whose predecessor stays in the history (up to 5 kept; dropping one needs the app); visible as it happens; **medium, accepted** |
| 31 | compromised Hatchlock extension, or a page that fools the user | uses "Search in Hatchlock" to search or list the vault, to probe lookalikes, to get a login filled on a phishing page or saved for it, or to spam the user with pickers | medium | `pick` carries only the origin and answers only `pick.pending` (a bare `LOOKALIKE` on a strong lookalike); the search runs in the app's UI; only the login the user chooses there is listed, to that session and origin, for 5 minutes and one fill through the ordinary checks and budgets; never on a strong lookalike; the origin shown prominently beside the login's saved sites; *Add this website* off by default, and for a page of another site only after a warning and a second explicit confirmation naming the login, each add a notice; *Use this login* only after a second; one picker at a time, one per pairing every 10 s, backing off from 1 to 16 minutes after pickers without a choice, each a lookup of the lookup budget; nothing while "No browser access"; every choice, add and refusal in *Browser activity* (5.6) | a user who confirms a login, and possibly its website, for a page the rules do not recognise as a lookalike gets it filled there once (as if they copied it by hand) and, after the second confirmation, offered there later; **low, accepted** |
| 32 | other local programs, clipboard managers, the system's clipboard history and sync (Universal Clipboard on macOS and iOS, Windows clipboard history and cloud sync), and after a paste the page or a compromised extension | read a password or code that *Copy password* / *Copy code* put on the system clipboard | medium | the app copies only on a click in the popup (600 ms guard), within the secret budgets and the re-prompt grant of a fill, and a `site` match only after the confirmation naming both hosts (5.3); the clipboard is cleared after 20 s if unchanged, at once on a lock or vault switch, and when the app quits; the tools are started by absolute path and killed after 10 s; the popup offers *Fill* first and the copies as secondary buttons | a copied value is readable by every program of the user for up to 20 s, and a clipboard history, a clipboard manager or a sync to other devices may keep a copy the app cannot clear; a crash or SIGKILL of the app leaves the value; once pasted, the page (and any extension with access to it) has it as after a fill |
| 33 | compromised Hatchlock extension | learns from `health` which of the probed sites' passwords are weak, shared, old or leaked, to pick targets; uses `save` as a reuse oracle (save a guessed password, then read from the next lookups which other login turned `reused`); spams `health.show` | low | flags only, never a password, hash, strength or which other entry shares it; none for re-prompt logins, and they are no reuse partners; only for candidates of the lookup budget (5.1, 5.2); `breached` only after the user's own check with a leak list; a password the bridge set carries no flag and is no partner until the user's next check in the app; `health.show` only for a candidate with findings, once per 10 s with `open` and `pick`, a lookup, answered `ok` (5.1) | per probed site one bit each of weak, reused, old, leaked; after the user's next check, one guess per bridge write (at most 10 per unlock, 30 a day, each visible in the app) tested against the logins of the sites the extension then probes; flags lag a change by one pass (about 30 ms for 2 000 logins), showing the last ready ones for unchanged logins; **low, accepted**: the extension gets the password itself on a fill anyway, and the user sees the same in the app |
| 34 | compromised Hatchlock extension, or a malicious payment or address form | lists the vault's cards and identities; gets card numbers and personal data for many sites; fills a hidden or disguised field, a field of another meaning (the security code into a comment field) or a phishing page | high | `items` only display data of the first 10 cards and 10 identities (always the same ones), a lookup; `values` only the parts asked for, one secret of the budgets each, a notice each, `NO_VALUE` a lookup; **every card fill only after the user's click in the app naming the card and the page** (or the master passphrase for a protected card); identities only for a pairing the user allowed in the app; never a PIN or a document number; re-prompt on for new and imported cards; no card for `http` pages, nothing on a strong lookalike, top document only; number and code only into fields marked `cc-number` and `cc-csc`; the popup names the parts before *Fill*, sensitive ones and `http` pages need a second click; fields pass the checks of 7.3 and those against disguised fields (5.7, 7.3) | the titles of up to 20 entries (the same 10 cards and 10 identities on every page, a card's brand and last four digits); for a pairing allowed to fill identities, up to 20 identity fills per unlock (60 a day) without a click in the app, visible as they happen; a card number only with a click in the app per card; a field the checks cannot tell from a real one; **medium, accepted** |

The critical and high findings that a naive design would leave open, and how this one closes them:

* **#1 Autofill harvesting:** no fill without a user gesture in the extension's own UI, top
  document only, and fields must be visible and on top.
* **#2 Clickjacking:** the inline menu is opt-in, never fills by itself, and its click and the
  extension UI's actions are delayed and checked (7.4).
* **#3 A loopback API reachable by pages and other users:** native messaging plus an owner-only
  Unix socket; the bridge has its own credential and API, separate from the web UI's token.
* **#5, #6, #8 Wrong origin:** strict matching on registrable domains computed with the Public
  Suffix List, no `https:` credentials on `http:` pages, no iframes and no opaque origins.
* **#11 Compromised extension:** a hard per-unlock budget with a click in the app for every further
  secret, lookups that never keep the vault open, live display; remaining exposure medium.
* **#14 Replaceable relay:** the installation must be private before the browser may run it.

One high risk is accepted and documented rather than solved, because no application can solve it:
another extension with access to all sites (#9).

## 13. Review

An independent security review of this concept found the following; each is handled as stated.

| Finding | Sev. | Handling (section) |
|---|---|---|
| R1. The rolling limit (20 per 10 minutes) and fills counting as activity let a compromised extension drain thousands of secrets per unlock; 60 lookups per minute enumerate sites and leak `matchedUrl` | high | per-unlock budget of 20 secrets, each further one confirmed in the app; lookups 10 per minute and 200 per unlock; lookups never count as activity, secrets only within the budget; `matchedHost` instead of the URL; live display (5.1, 5.2, 5.5); #11 re-rated medium and accepted |
| R2. Other local users can replace the relay (`.zip` under `C:\`, `.tar.gz` in group-writable folders) | high | setup checks relay, runtime, jar and every folder above them and refuses; the app re-checks at start, the relay checks itself; private install locations (10.2); #14 |
| R3. One re-entry (even for an export) opens all re-prompt entries to the bridge for 2 minutes | medium | the bridge ignores that window; per-entry, per-pairing, single-use grant after a re-entry in the app (5.4); #19 |
| R4. `java.net.IDN` is IDNA2003 and differs from browsers (`faß.de`) | medium | UTS 46 non-transitional with the URL Standard's flags through ICU4J; errors match nothing; strict fallback; test vectors (6.2); #23 |
| R5. The socket path exceeds `sun_path` for user names over 8 characters; stale sockets; no peer check | medium | 19-byte socket name (macOS names up to 28 bytes), a private temporary folder otherwise; stale sockets deleted only under `<id>.lock`; peer-user check where the JDK offers it; Windows DACL test (3.2) |
| R6. Pairings per vault break on a vault switch; `hello` lacks the instance; `pair.confirm` routing open | medium | pairings belong to the installation (local, owner-only folder); `I` in `hello`, transcript and key derivation; the pending pairing is bound to its socket connection; `UNPAIRED` never deletes the extension's key (4.1, 4.2, 3.3) |
| R7. `lastUsed` written into the vault on every fill | medium | nothing of a pairing is in the vault; `lastUsed` in the local file, at most daily (4.1) |
| R8. JSON plaintext turns passwords into `String`s; JCE copies keys; per-request allocation on the Epsilon heap | medium | secret answers as secret frames in owned `byte[]`; wipeable `Hmac` and Bouncy Castle GCM with `KeyParameter`; host index at unlock; allocation budget test; limits (4.3, 6.1); #24 |
| R9. `location.origin` ignores CSP `sandbox`; `tabs.Tab` has no `documentId` | medium | `self.origin` checked in probe and fill; `documentId` from the probe's injection result, frame id on Firefox (7.2) |
| R10. "Start Hatchlock" from the relay dies with the browser's Job object or holds its pipes | medium | detached start per system, null stdio, clean environment, home as working directory; tests per browser and system (3.3); #26 |
| R11. Imported `http:` URLs never match on `https:` pages; `host:port` without a scheme parses as a scheme | medium | upgrade allowed (stored `http:` on an `https:` page), never the downgrade; "no scheme" detected by the absence of `://` before parsing (6.2, 6.3) |
| R12. `site` matches fill a multi-tenant or taken-over subdomain with one click | medium | `site` candidates need a second click on a confirmation naming both hosts (6.3); #7 accepted with that confirmation |
| R13. Inconsistencies: relay "never sees secrets" but carries `K_p` and reads the session token; `sender.url` without messages; `storage` missing in the permissions; `K_s`/`K_enc`; 6.3 rows in conflict; origin form per browser | low | relay text states the one-time `K_p` pass; separate `<id>.bridge` file; URL from tabs API and probe; `storage` listed; `K_h` and `K_enc` only; 6.3 as ordered rules; canonical caller `O` (3.2, 3.5, 4.1, 4.2, 5.1, 6.3, 7.1) |
| R14. A stolen home folder does contain usable pairing keys (IndexedDB stores CryptoKey bytes) | low | corrected: non-extractable protects only against the extension's own code; a copy is usable only with code running as the user (4.1); #15 |
| R15. #10 residual "none" overstated: the extension id can be spoofed by the user's own actions | low | residual states it, out of scope as same-user action (#10) |
| R16. DOM clobbering and synchronous `input`/`change` handlers; a command that fills directly | low | prototype methods only; all checks before any write, events after all writes; the command only opens the popup (7.2) |
| R17. Browser-supplied pairing label unchecked; how the code reaches the web UI, and with no tab open | low | label cleaned and limited; `pairing` in `GET /api/state`, polled while pending; the app opens its UI if no tab asks (4.1) |

A second review of the revised concept found no open critical or high finding, and these:

| Finding | Sev. | Handling (section) |
|---|---|---|
| N1. The installation rule refuses every Windows install, since `C:\` lets *Authenticated Users* create folders; the Linux administrators' group is undefined | medium | two sets: the installation itself (no write of any kind by others) and the folders above it, where only rights that replace or redirect the path count (`DELETE`, `WRITE_DAC`, `WRITE_OWNER` on the folder, `FILE_DELETE_CHILD` on its parent; non-sticky group or other write on the parent); on Linux no group counts as administrators, only root (10.2) |
| N2. A removal in one instance leaves open sessions of other instances; the consent covers all vaults without saying so | medium | every instance checks the pairing file and its `K_p` before each bridge request and ends failing sessions; the prompt says "for all vaults on this computer"; per-vault setting "No browser access" (4.1) |
| N3. Budgets are per instance and reset at every unlock; notices can be missed; *Allow once* can be clickjacked by timing | low | a cap of 60 secrets per pairing and calendar day across unlocks and instances; notices stay until acknowledged; *Allow once* enabled after 1 second of focus (5.2) |
| N4. Temporary-file cleaners can delete the socket; another user can create `/tmp/hatchlock-<uid>` first | low | Linux uses `$XDG_RUNTIME_DIR`, never the shared `/tmp`; the app re-binds a deleted socket; the relay checks the socket's folder, owner and peer user before sending anything, `pair.begin` included (3.2) |
| N5. ICU's UTS 46 reports errors that the URL Standard ignores (hyphens, lengths), so hosts like `r3---sn-abc.googlevideo.com` never match | low | exactly the errors for `CheckHyphens = false` and `VerifyDnsLength = false` are masked; such hosts added to the vectors (6.2) |
| N6. `CREATE_BREAKAWAY_FROM_JOB` fails without `JOB_OBJECT_LIMIT_BREAKAWAY_OK`; command-line quoting; `open` by name; the cleaned environment lacks the desktop variables | low | no breakaway: a message to start Hatchlock from the Start menu (not `ShellExecuteExW`, which starts the app inside the Job); `lpApplicationName` and `CommandLineToArgvW` quoting; `open` with the absolute bundle path; `DISPLAY`, `WAYLAND_DISPLAY`, `XDG_RUNTIME_DIR`, `DBUS_SESSION_BUS_ADDRESS` kept, `LD_*`, `DYLD_*`, `JAVA_TOOL_OPTIONS` dropped (3.3) |
| N7. `candidates` still sent a full URL, against R11 and 6.2 | low | `candidates`, `secret` and `copyTotp` carry only scheme, host and port; refs and grants are per origin (5.1, 5.4, 6.1) |

## 14. Decisions on the open questions

The maintainer accepted the proposals of this concept:

1. **Repository:** the extension lives in its own repository, `hatchlock-browser`; the app side
   (bridge, relay, host registration) lives in this one.
2. **Browsers first:** Chrome and Firefox; Edge from the Chrome build in the same release. Brave and
   other Chromium browsers are supported by the same build where their host registration paths
   are known.
3. **Store accounts:** the maintainer's own Chrome Web Store, Edge Partner Center and AMO
   accounts; publishing is a separate step.
4. **Pairings per installation** (4.1).
5. **Relay in Java**, one code base for the MVP.
6. **Default matching:** registrable domain, with a second click for a non-exact host (6.3).
7. **Auto-lock:** no separate idle limit for the extension; secrets count as activity only within
   the per-unlock budget (5.5).
8. **Budgets:** 20 secrets and 200 lookups per unlock, 60 secrets per pairing and day (5.2).
9. **Safari:** later, together with the native macOS app.
10. **macOS unsigned relay:** tested before the MVP; if Gatekeeper blocks it, the MVP on macOS waits
    for signing or a workaround. *Result (DESIGN 9.19):* a quarantined, ad-hoc signed relay started
    by a parent process is killed until the bundle is approved, and runs once the bundle carries the
    user's approval, even with the relay's own file still quarantined. Since setup needs the app from
    the same bundle to run first, the registered relay runs. The approval was simulated by the
    quarantine flag rather than through *Open Anyway*, and the parent was a plain process, not a
    browser; a check with a real download and a real browser before the MVP remains.
11. **Flatpak/Snap browsers:** documented as unsupported for the MVP; the WebExtensions portal later.
12. **Cards and identities:** phase 2, with a re-prompt by default for cards (5.7: the per-entry flag, on for
    new cards).
13. **ICU4J** for UTS 46 (6.2).

## 15. Sources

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
38. Unicode Technical Standard #46, IDNA compatibility processing: https://www.unicode.org/reports/tr46/
39. web-platform-tests, IDNA ToASCII cases of the URL tests: https://github.com/web-platform-tests/wpt/blob/master/url/resources/toascii.json
