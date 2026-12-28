# Concept: Hatchlock as a passkey provider

*Status: draft, December 2026 (revision 3: the re-check of revision 2 folded in, section 11.3;
revision 2: the findings of an independent adversarial review folded in, section 11.2; revision 1: an adversarial self-review, section 11.1). Nothing in it is built. It adds **stored passkeys** (WebAuthn credentials of websites)
to the vault and lets the browser extension of [browser-extension.md](browser-extension.md) sign
in with them, with the native credential provider of macOS and iOS as a later step. The vault file
keeps `user_version = 7`: everything fits the rules for later additions of format 7. Section
numbers of the form "DESIGN 9.10" refer to [DESIGN.md](../../DESIGN.md), "F7 §9.3" to the
specification [docs/vault-format-7.md](../vault-format-7.md), "EM2 8.5" to the concept
[entry-model-2.md](entry-model-2.md), "BE 5.2" to [browser-extension.md](browser-extension.md),
"DS 13" to [device-slot.md](device-slot.md), "FS 5.4" to [folder-sync.md](folder-sync.md) and
"UR 3.2" to [unlock-and-recovery.md](unlock-and-recovery.md). Sources are listed in section 15;
`[n]` cites them. Statements about browsers that the cited documentation does not settle are marked
**(spike)** and are answered by phase 0 (section 13) before anything else is built.*

A passkey is a WebAuthn credential: a key pair whose private half stays with an *authenticator*
and whose public half the website (the *relying party*, RP) keeps. Signing in is a signature over
a challenge of the RP and over the origin the browser reports, so a passkey cannot be phished to a
lookalike domain and is worthless in a server breach. Apple Passwords, Google Password Manager,
Bitwarden, 1Password and Proton Pass store passkeys today, and users who move to Hatchlock lose
them: every importer names passkeys as "not taken over" (DESIGN 9.10, API `ITEM_PASSKEY`). Sites
increasingly offer passkeys first and some offer nothing else.

This concept decides how Hatchlock could keep such credentials in the vault, which part of the
system holds and uses the private key, how the extension takes the browser's WebAuthn calls when
no browser offers an official provider interface to extensions, and what each of these choices
costs in security. Section 13 recommends whether to build it and in which order.

## 1. Goals and non-goals

Goals:

1. **Create and use passkeys** of websites in Chrome, Edge (and other Chromium browsers) and
   Firefox on macOS, Windows and Linux, through the existing extension and the running app.
2. **The private key never leaves the app.** It is generated, stored, used and wiped in the Java
   process (later the Rust core); the extension and the relay see only public data, the RP's
   challenge and the finished signature.
3. **No new vault format:** passkeys are a field kind and an entry kind under F7 §19 rule 4; a
   Hatchlock of today keeps them unchanged, cannot export their private keys, and stays able to
   edit the rest of the vault.
4. **Phishing resistance is not weakened:** the origin and the RP ID are checked as a browser
   checks them (WebAuthn Level 3 [1]), from the browser's own view of the page, never from page
   content.
5. **Sync-friendly:** a stored passkey never changes after it is created, so using it writes
   nothing into the vault and two devices never conflict over it (FS 5.3).
6. **Export only encrypted**, and only by a version that knows passkeys.
7. **Fallback always available:** the user can hand any request to the browser's own WebAuthn
   (security key, phone, platform passkey) with one click.

Non-goals:

* **Unlocking Hatchlock with a stored passkey.** The vault's *passkey slot* (F7 §4, UR 3.2) is a
  different thing: an external authenticator's PRF output that opens the vault. A passkey stored
  *in* the vault can never open the vault that holds it.
* Acting as a roaming authenticator for other devices (CTAP over USB, NFC or the hybrid transport).
* Attestation other than `none` (5.4).
* Safari and mobile browsers through the extension (BE 10.4, 10.5); they come only through the
  native provider (section 9).
* Related origin requests (4.5) and cross-origin iframes (4.5) in the first phases.
* Large blobs, `devicePubKey` and other WebAuthn extensions besides `credProps` (and `prf` later,
  5.8).

## 2. Terms, and what exists today

* **Stored passkey** (this concept): a WebAuthn credential of a website, held in a vault entry.
  The UI says "passkey" only where no confusion is possible; the vault security page keeps saying
  "passkey (unlock)" for slots of kind 2.
* **Passkey slot** (F7 §4.1, kind 2): unlocks the vault with an external passkey's PRF output.
  Untouched by this concept.
* **Client**: in WebAuthn, the browser, which computes the origin, checks the RP ID and builds the
  client data. Here the extension *replaces* the browser's client for the requests it takes, so it
  inherits those duties (section 4).
* **Authenticator**: here the Hatchlock app. It holds the key, builds the authenticator data and
  signs.

What exists:

* The extension (BE, in development, not published) talks to the app over native messaging, a
  relay and an owner-only Unix socket, in an authenticated and encrypted session per pairing
  (BE 3, 4). It has `activeTab`, `scripting`, `nativeMessaging` and `storage`; all-site host
  permissions only while the opt-in inline menu is on (BE 7.1). It never holds a secret at rest
  (BE 8).
* The app enforces budgets for released secrets (20 per unlock, 60 per pairing and day), shows
  every release as it happens, and confirms writes from the browser only with the pairing scope
  `write` (BE 5.2, 9).
* The matcher computes registrable domains with a Public Suffix List snapshot (PSL, both
  sections) and converts hosts with UTS 46 as the URL Standard does (BE 6.2).
* Format 7 has `ext`/`crit` on entries and fields, unknown entry kinds (read-only for older
  readers) and unknown field kinds (kept, entry stays writable) (F7 §9.3, §9.6, §12, §19).
* Importers skip passkeys and name them (DESIGN 9.10).
* Memory: Epsilon GC (non-moving, never frees), secrets in `byte[]`/`char[]` wiped after use, no
  core dumps (DESIGN 7).

## 3. Decisions in short

| # | Question | Decision | Section |
|---|---|---|---|
| D1 | How does the extension take WebAuthn calls? | A content script in the page's main world replaces `navigator.credentials.create`/`get`, as Bitwarden, 1Password and Proton Pass do; no browser offers a provider API to extensions. Opt-in, with the all-sites permission it needs | 4 |
| D2 | Who decides origin and RP ID? | The background, from the browser's `sender` data of the isolated-world content script, which must agree with the document's own `self.origin`; checked again in the app. The main-world shim has no authority, and the relay accepts messages only from its own window | 4.3, 4.4 |
| D3 | Where is the key used? | Only in the app. The extension sends the request; the app builds `clientDataJSON` and the authenticator data and signs | 5 |
| D4 | Frames, related origins, permissions policy | Top-level documents only; a cross-origin iframe, a related-origin RP ID or a policy that forbids the call goes to the browser's own WebAuthn unchanged | 4.5 |
| D5 | Counter, flags | Signature counter always 0; BE = 1; BS = 1 only with folder sync on; UV only after a verification made in this ceremony | 5.3, 5.7 |
| D6 | Attestation | `none`, AAGUID all zeros | 5.4 |
| D7 | Algorithms | ES256 required, EdDSA (Ed25519) when the RP offers it first | 5.5 |
| D8 | Storage | Field kind `passkey` (public data in the field's `ext.passkey`, private key in its `secret`), on `login` entries and on a new entry kind `passkey` for accounts without a password; no `crit`; no new `user_version` | 6 |
| D9 | Protection of pre-passkey exports | Every passkey secret record begins with the byte `0xFF` and a type tag, so no released version can open it as text and export it; proposed as a general F7 §19 rule for records of later kinds | 6.5 |
| D10 | Export | Only the encrypted complete export carries private keys; plain JSON and CSV never | 7.2 |
| D11 | Recommendation | Implement, in phases, starting after the extension's MVP has shipped; phase 0 (specification, vectors, spikes) can start now | 13 |

## 4. The extension as a passkey provider

### 4.1 Mechanisms surveyed (December 2026)

| Mechanism | What it is | Usable here? |
|---|---|---|
| **Main-world override** of `navigator.credentials.create`/`get` by a content script | The extension injects a script into the page that keeps references to the native functions and replaces them with its own; Bitwarden documents exactly this [8]; 1Password does it too [10], and a WebAuthn working-group post notes that both still do [20]; Proton Pass offers passkeys in its extension [9] | **Yes**, Chrome, Edge and Firefox. Chrome runs content scripts in `world: "MAIN"` and warns that "the host page can access and interfere with the injected script" [5]. Firefox supports the main world for `scripting.executeScript` since Firefox 128 [6]; for registered content scripts **(spike S2)**; alternatively Firefox's `exportFunction` defines the replacement from the isolated world |
| **`chrome.webAuthenticationProxy`** | Lets an extension intercept WebAuthn requests and answer them; documented for "remote desktop software running on a remote host"; only one extension can be attached at a time [4] | **No**: its stated purpose is remote desktop; only one extension can attach; while attached the browser's own WebAuthn is set aside and the extension answers with the complete response, client data included, so it gains nothing over the override in who builds the client data, and it takes the browser's own passkeys and security keys away. Spike S4 only confirms this and is expected to be negative |
| **Firefox: extensions asserting RP IDs** | Firefox lets an extension's own pages use the RP ID of a domain the extension has host permission for (bug 1956484, fixed) [7] | **No**: that is the extension *using* WebAuthn as a client for its own service, not providing credentials to pages |
| **OS provider interfaces** | Windows 11 plugin passkey managers (general availability with the November 2025 update; 1Password and Bitwarden first) [11]; Apple `ASCredentialProviderExtension` with passkey registration from iOS 17 and macOS 14 [12]; Android Credential Manager | Not through the extension; only by a native app (section 9). The browser then asks the OS, and the OS asks the provider, which is the cleanest model: the browser keeps building the client data |
| **Safari Web Extensions** | Content scripts as in the other browsers; Proton Pass reports creating and using passkeys in Safari through its extension [9] | Not now: Hatchlock has no Safari extension (BE 10.4); the native provider (section 9) is the better route on Apple platforms |

There is no browser API, in any of the three engines, that lets an extension register itself as a
WebAuthn authenticator for web pages. Every extension-based provider today patches the page's
JavaScript.

### 4.2 Decision

The main-world override, opt-in, with these consequences:

* **Permission.** The replacement must be in place before the page's own scripts run, so it is a
  content script registered for `https://*/*` at `document_start`. That needs the all-sites host
  permission, which the MVP avoids (BE 7.1). It becomes a setting *Use Hatchlock for passkeys*,
  off by default, which asks for the optional host permission in the click that turns it on and
  gives it back when it is turned off, exactly as the inline menu does. The install warning stays
  as it is.
* **Fallback.** Every request keeps a way to the native function (4.6).
* **No content script without the setting:** with the setting off nothing is injected, and pages
  see the browser's own `navigator.credentials`.

### 4.3 Three worlds, one authority

```
page script ──▶ shim (main world) ──▶ relay script (isolated world) ──▶ background ──▶ app
   untrusted        untrusted              trusted for "this document"     decides       signs
```

* **The shim** (main world) replaces `create` and `get` with functions that pass the options,
  converted to JSON (`PublicKeyCredential.toJSON` form: base64url for every buffer [1]), to the
  isolated-world relay script, and turns the answer into objects that behave like the browser's
  (`instanceof PublicKeyCredential`, `toJSON()`, `getClientExtensionResults()`,
  `response.getPublicKey()`, `getAuthenticatorData()`, `getPublicKeyAlgorithm()`,
  `getTransports()`) **(spike S1)**. It defines the replacements as non-writable, non-configurable
  properties, which only keeps honest page code from breaking them by accident. It is **not a
  security boundary**: any script of the page can call it, replace it, wrap it or post the same
  messages it posts [10]. A page can also detect it (its functions are not native code).
* **Why that is acceptable:** the shim can only ask for what the page could ask for anyway, a
  WebAuthn ceremony *for this document*. The page cannot choose the origin, cannot widen the RP
  ID beyond what the origin allows, and cannot skip the user's click. A forged message is the same
  as a legitimate call. Everything that decides is outside the page's reach.
* **The relay script** (isolated world) accepts a message from the shim only if
  `event.source === window` and `event.origin === self.origin` (its own isolated-world view of the
  document), so that a frame of another origin cannot `parent.postMessage` a forged request into the
  top document and have it treated as a top-level call (finding H1). It answers only into the same
  window, with `window.postMessage(answer, self.origin)`, never with the target `"*"`, and only once
  per request id. It accepts one message type, validates its shape and sizes (5.9), checks the
  permissions policy (4.5), refuses to act if `self.origin` is `"null"` (an opaque origin), and
  forwards the request on a `runtime.connect` port of its own, one per request, together with
  `self.origin`.
* **The background** takes the document's origin from the browser and requires that it agrees with
  the document's own view: in Chrome `sender.origin`, which must equal the origin of `sender.url`
  and the relay's `self.origin`; in Firefox, which has no `sender.origin`, the origin of
  `sender.url`, which must equal the relay's `self.origin`. A missing value, `"null"` or any
  disagreement hands the request to the browser. The reason (finding H2): a document served from
  the RP's URL with CSP `sandbox` (a user-upload preview on the RP's own host) has an opaque origin,
  for which native WebAuthn refuses, while `sender.url` still says `https://rp.example`; the
  document's `self.origin` is `"null"` and the isolated world sees it unmodified by the page.
  Further: `sender.frameId` must be 0; in Chrome `sender.documentLifecycle` must be `"active"`
  (no prerendered or back/forward-cached document); the sender must be a tab; the scheme `https:`.
  It never takes an origin from the message alone. This is the rule of BE 5.1 ("the URL is the
  browser's") applied to WebAuthn.
* **One channel per request** (finding M4): the answer goes back only on the port the request came
  on; the port's disconnect (the relay sends it on `pagehide`, the browser on navigation) cancels the
  request in the chooser and in the app. Before it asks the app to sign, and again before it sends
  the answer, the background reads the tab's current URL (`tabs.get`) and cancels if its origin is
  no longer the request's.
* **The app** re-checks the RP ID against that origin (4.4) with its own code, so that a bug in the
  extension's check is not enough.

### 4.4 Origin and RP ID

WebAuthn lets an RP ID be the origin's *effective domain* or a *registrable domain suffix* of it;
otherwise the client consults related origins or throws `SecurityError` [1] (§5.1.3 step 8,
§5.1.4.1 step 7). The extension and the app apply it as follows; anything else is handed to the
browser's own WebAuthn unchanged (4.6), never refused with an error of our own, so that the
browser gives the page the answer it would have given without Hatchlock.

1. The origin is `https:` with a host that is a domain. IP addresses, `localhost` and `*.localhost`
   are handed to the browser (the matcher's rule 2 of BE 6.3; developers keep using the browser's
   own authenticator there).
2. The RP ID is absent (then it is the origin's host) or a string of 1 to 253 ASCII characters,
   lower case, no trailing dot, that is a valid domain after the URL Standard's domain-to-ASCII
   (the same UTS 46 settings as BE 6.2) **and is unchanged by it**. A non-canonical spelling is
   handed to the browser.
3. The RP ID equals the host, or the host ends with `.` + RP ID, **and** the RP ID is not a public
   suffix by the PSL snapshot (both sections: `github.io` is refused for `alice.github.io`, as
   browsers do).
4. Ports do not matter (an RP ID has none); `https://example.com:8443` may use `example.com`.

The app runs the same check on the origin it receives and on the RP ID of the request, and adds the
RP ID's registrable domain to the confirmation text. **PSL drift:** a suffix added to the PSL after
the snapshot makes our check more permissive than the browser's until the next release (BE
finding 22); the release checklist already updates the snapshot. Because of it (finding M5), the
chooser names both whenever the page's host is not the RP ID itself, as its first line:
"`evil.foo.app` asks for a passkey of `foo.app`", and lists each passkey with the host it was
created on (the entry's website); a page on a host that is neither the RP ID, nor the creation
host, nor a subdomain of the creation host gets the passkey only after a second click on that
line, like a `site` match of BE 6.3.

Phishing follows from rule 3: on `paypa1.com` or `xn--pypal-4ve.com` no passkey of `paypal.com`
can be requested, so none is offered; the lookalike warning of BE 6.4 is shown in the chooser if the
page's registrable domain resembles one that has passkeys.

### 4.5 Frames, permissions policy, related origins

* **Top-level documents only** in phases 1 and 2. The content script is registered with
  `all_frames: false`; a call inside a frame never reaches it and goes to the browser. A later
  phase may take **same-origin** frames whose ancestors all share the top's origin (then
  `crossOrigin` is `false` as for the top, 5.2), as the extension already does for fills (BE 6.6).
* **Cross-origin iframes** need `crossOrigin: true` and `topOrigin` in the client data, the
  `publickey-credentials-create`/`get` permissions policy of the embedding page, and for `create`
  transient activation [1] (§5.1.3, §5.9). Every one of these is a check the browser makes with
  information the extension sees only partly. Handed to the browser, always.
* **Permissions policy of the top document.** A site may switch WebAuthn off with
  `Permissions-Policy: publickey-credentials-get=()` on pages that load untrusted scripts. A
  wrapper that ignores it gives those scripts a working ceremony the site had forbidden; 1Password's
  wrapper had exactly this flaw in May 2026 [10]. The relay script asks the document's policy
  (`document.permissionsPolicy`/`featurePolicy` `allowsFeature`, where the browser offers it) in the
  isolated world and, if the feature is not allowed, hands the call to the native function (which
  then fails as the site intended). Where the browser offers no way to read the policy, the
  extension does not take the call at all on that browser **(spike S3)**: failing closed means
  "the browser decides", never "Hatchlock answers".
* **Related origins** (§5.11 of [1]): an RP ID that is not a suffix of the host is valid only if
  the RP ID's `/.well-known/webauthn` lists the origin. The app makes no network requests, and an
  extension fetch would need host permission for the RP ID. Not supported: such a request is
  handed to the browser.

### 4.6 Mediation, choosing and fallback

* **Modal `get` and `create`:** the background opens the **chooser**, an extension page in a small
  browser window of its own (`windows.create`, type `popup`), never UI inside the page, which the
  page could cover or imitate (BE finding 2). It names the RP ID and the page's host, lists the
  vault's passkeys for the RP ID (display data only, 5.10), and offers *Use another device or
  security key*, which calls the saved native function with the original options. Buttons become
  active after 600 ms and while the window has had the focus for that time, as *Allow once* does
  (BE 5.2).
* **No passkey for this RP ID** (`get`), or none of the `allowCredentials`: the request goes to the
  browser at once, without a chooser, so the user is not shown an empty window. A page *can* tell
  the two cases apart for its own RP ID (the chooser and the browser's UI settle the promise
  differently, and the shim is detectable), so it learns whether this user keeps a passkey for it
  in Hatchlock. It learns nothing about other RP IDs. Accepted (finding L1): the RP already knows
  which credentials it registered.
* **Conditional mediation** (`mediation: "conditional"`, passkeys in the autofill of a username
  field): phase 2 passes it to the native function **and** keeps it pending in the relay script;
  if the user opens the extension's popup on that page and chooses a passkey, the extension aborts
  the native request (with its own `AbortController` chained to the page's signal) and answers with
  the assertion. Nothing happens without that click. Hatchlock passkeys in the browser's own
  autofill list are not possible from an extension.
* **`AbortSignal` from the page:** closes the chooser and cancels the request in the app.
* **Against chooser spam** (finding M3): one request per tab at a time, and **at most one chooser
  open in the whole browser**; a further request is handed to the browser. After a chooser is
  aborted by the page or cancelled by the user, the same tab and origin get no chooser for 10
  seconds (handed to the browser). A modal request made without transient user activation
  (`navigator.userActivation.isActive` read in the isolated world) is handed to the browser, except
  conditional mediation, which never opens a chooser by itself. Navigating away cancels a request.
* **Vault locked or app not running:** a modal request opens the chooser with *Open Hatchlock*
  (unlock happens in the app, BE 3.4) and *Use another device or security key*; it stays pending
  until the vault is unlocked and then lists the passkeys. Conditional requests stay with the
  browser. The MV3 background (a service worker in Chrome) may be stopped while it waits; the open
  chooser and the relay's port keep it alive with periodic messages, and if it is stopped anyway the
  request fails closed (the page gets `NotAllowedError`, the chooser closes) and the user retries
  (finding N3). Also bounded by the page's own `timeout`.
* **Other mediation modes and methods** (finding M6). Hatchlock acts only through the chooser or the
  popup, never without UI:
  * `mediation: "silent"` and `"immediate"`, and `create` with `mediation: "conditional"`
    (conditional create, an automatic upgrade to a passkey after a password sign-in): handed to the
    browser.
  * `PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable()`,
    `isConditionalMediationAvailable()`, `getClientCapabilities()` and the parsing helpers: not
    replaced; the browser answers.
  * The L3 signal methods (`signalUnknownCredential`, `signalAllAcceptedCredentials`,
    `signalCurrentUserDetails`): passed to the browser; a later phase may *mark* a Hatchlock passkey
    the RP says it no longer knows ("the site says this passkey was removed"), never delete or
    change one by itself.
* **The same account again** (findings M7, N1, N2): a `create` for an RP ID and user handle for which
  the vault already has a passkey. Order: `excludeCredentials` is checked **first** (5.6); if it lists
  the existing passkey, the page gets `InvalidStateError` after the click and nothing is replaced.
  Only if the RP did not exclude it does the chooser say "Replace the passkey for `<user name>` on
  `<rpId>`". On confirmation the new passkey is a new field (new credential id, new key) in the same
  entry, and the old field is **kept and marked superseded** (`ext.passkey.supersededBy`: the new
  credential id; `rev` + 1), never deleted in the create transaction: the registration can still fail
  after Hatchlock signed (the page aborts, the network fails, the tab closes), and a deletion would
  then lock the user out at the RP, on every synced device. A superseded passkey is not listed in the
  chooser, except under a collapsed *Replaced passkeys* and whenever the RP's `allowCredentials`
  names it but not its successor. The entry view offers *Remove the old passkey*; after the first
  sign-in with the new passkey in the same unlock, the app offers it in a notice (held in memory
  only: using a passkey writes nothing, 5.3). Fallback: if the entry with the existing passkey is
  read-only for this version, in the trash, or protected by re-prompt without a re-entry, the new
  passkey is saved as a new entry and the old entry is left as it is.

### 4.7 Other providers in the same browser

Two extensions that both replace `navigator.credentials` break each other: the last one wins, or a
non-configurable property of the first makes the second fail; users of 1Password and Bitwarden
report this [21]. The shim detects another provider at injection, by checking that
`navigator.credentials` is still the original `CredentialsContainer` object (not a `Proxy` or a
replacement, finding L5) and that its `create` and `get` are the native functions; it then does
not install itself on that page, and the popup says which setting conflicts. The user guide advises
one passkey provider per browser profile.

## 5. The authenticator in the app

### 5.1 Bridge requests

Two requests are added to the bridge API (BE 5.1), carried in the existing encrypted session:

| Request | Needs | Answer |
|---|---|---|
| `passkey.list {origin, rpId, allow: [credentialId…] \| null, mediation}` | session | up to 20 `{ref, title, userName, userDisplayName, created}` for the RP ID: display data only; its own budget (5.10) |
| `passkey.get {ref, origin, rpId, challenge, uv}` | session, user gesture in the chooser | `{credentialId, clientDataJSON, authenticatorData, signature, userHandle}` |
| `passkey.create {origin, rp, user, challenge, pubKeyCredParams, excludeCredentials, uv, residentKey, extensions, attach}` | session, pairing scope `write`, user gesture in the chooser | `{credentialId, clientDataJSON, attestationObject, publicKeyAlgorithm, publicKey}`; the shim adds the transports (5.6) |

* `origin` is the background's (4.3), sent as scheme, host and port like every bridge request.
* `ref` follows BE 5.1: a random handle per session and origin; `passkey.get` is answered only if
  the app finds the same credential again for the same origin and RP ID.
* The app **never returns a private key** and has no request that would; there is no "export
  passkey" in the bridge, as there is no "export" at all (BE 5.1).
* `attach` is the user's choice in the chooser: an existing login of the site (by the matcher's
  rules, BE 6) or a new `passkey` entry (6.3).

### 5.2 Client data

The app builds `clientDataJSON` itself, so that the bytes it signs over contain the origin it
checked and showed, exactly as §5.8.1.1 of [1] serialises them:

```
{"type":"webauthn.get","challenge":"<base64url, no padding>","origin":"https://example.com","crossOrigin":false}
```

* `type` is `webauthn.create` or `webauthn.get`; the members appear in this order; `crossOrigin` is
  always present and `false` (only top-level and same-origin documents are taken, 4.5); there is
  no `topOrigin` and no other member.
* `origin` is the ASCII serialisation of the origin: `https://` + host (A-labels) + `:port` only if
  it is not 443.
* `challenge` is the RP's bytes (1 to 1 024 bytes accepted) in base64url without padding.
* All strings are ASCII here, so the escaping rules of `CCDToString` never apply; the app refuses
  any input that would need them.
* The extension forwards the bytes unchanged; it never builds client data itself. An RP that uses
  the limited verification algorithm of §5.8.1.2 [1] accepts exactly these bytes (vector, 12).

### 5.3 Authenticator data, flags and counter

`authenticatorData = SHA-256(rpId) || flags || signCount (4 bytes, big-endian) || [attestedCredentialData]`
([1] §6.1); attested credential data (only in `create`) is
`aaguid (16) || credentialIdLength (2) || credentialId || credentialPublicKey (COSE_Key [19], CTAP2 canonical CBOR [2])`.
No extension outputs in the authenticator data (`ED` = 0).

| Flag | Bit | Value |
|---|---|---|
| UP | 0 | 1: every ceremony needs the click in the chooser |
| UV | 2 | 1 only after a verification (5.7) |
| BE | 3 | **1**: the key lives in a file that can be backed up, copied and synced; it is a multi-device credential, and BE is permanent [1] |
| BS | 4 | 1 only while folder sync is on (FS): then another device holds a copy. A backup in the app's backup folder may sit on the same disk and does not count (finding L4); the app cannot know where the user copied it. Else 0. BS may change over time [1] |
| AT | 6 | 1 in `create` only |

So a `get` has flags `0x09` (UP, BE) or `0x0d` (with UV), a `create` `0x49` or `0x4d`, and with
folder sync on `0x19`/`0x1d`/`0x59`/`0x5d`.

**The signature counter is always 0.** Authenticators that do not implement a counter keep it at
zero, and RPs then skip the clone check [1] (§6.1.1). An incremented counter would be wrong for
Hatchlock in three ways: (a) a passkey in a vault that two devices sync *is* a legitimate clone, so
any counter would go backwards and trip the RP's check; (b) every sign-in would be a write of the
entry (`rev` + 1), so two devices would produce conflict copies (FS 5.3) and old backups would hold
older counters; (c) the counter would be the only mutable part of a passkey. Apple's and Google's
synced passkeys behave the same. A passkey **imported** with a non-zero counter (section 7.3)
continues at 0. §6.1.1 checks "if either is non-zero, and the new value is less than or equal
to the stored value", so the first sign-in with an imported passkey trips the clone check at the
RP: an RP that only warns stores 0 and is quiet from then on; an RP that refuses refuses for good,
and the user registers a new passkey there. The import screen says so; how the large RPs behave is
spike S5. Continuing an imported counter would bring back every problem of (a) to (c).

### 5.4 Attestation

Always the `none` format: `attestationObject = CBOR {"fmt": "none", "attStmt": {}, "authData": …}`
in CTAP2 canonical key order. `none` is the default of `attestation` [1] (§5.4), and the client may
replace any statement by `none`. A Hatchlock key has no hardware to attest; a self-attestation
would only prove that the key signed itself.

**AAGUID all zeros**, which says "unknown provider" [13]; the community list [16] maps the AAGUIDs
of providers that disclose one. A Hatchlock AAGUID registered in that list would let RPs show
"Hatchlock" next to the passkey, but it would also tell every RP which password manager the user
runs, without attestation to make it trustworthy [13]. Privacy first; open question 3.

### 5.5 Algorithms and signatures

* **ES256** (COSE `-7`, ECDSA P-256 with SHA-256) is required: RPs list it almost without
  exception, and user agents must be able to hand its public key to the page (`getPublicKey()`,
  [1] §5.2.1.1). Signatures in ASN.1 DER (`Ecdsa-Sig-Value`), as WebAuthn requires for ES256.
* **EdDSA** (COSE `-8`, Ed25519, pure EdDSA over the message) when the RP lists `-8` **before**
  `-7` in `pubKeyCredParams`; otherwise ES256. The order is the RP's preference [1] (§5.3).
* RS256 and every other algorithm: not offered. An RP that accepts neither ES256 nor EdDSA gets the
  browser's WebAuthn (4.6).
* **Signing.** Over `authenticatorData || SHA-256(clientDataJSON)` ([1] §6.3.3). ES256 with
  **deterministic nonces (RFC 6979)** [17], so that no signature depends on the DRBG at signing
  time and the vectors pin exact bytes; Ed25519 is deterministic by construction (RFC 8032 [18]).
  *Hedged* signatures (RFC 6979 with added randomness) resist fault injection better; faults need
  physical or local access, which is out of scope (DESIGN 1), and they would make the vectors
  verify-only, so the deterministic form is chosen.
  The key pair is generated from the app's DRBG (F7 §1): Ed25519 a 32-byte seed, P-256 a scalar
  drawn uniformly from `[1, n − 1]` by rejection.
* **Memory.** Bouncy Castle's `Ed25519` works on byte arrays the app can wipe. Its ECDSA signer
  holds the private scalar and the nonce as `BigInteger`, which cannot be wiped and which the
  Epsilon GC keeps for the life of the process (DESIGN 7). That is a copy of each used P-256 key in
  the heap until the app quits: reachable only by someone who can read the app's memory (out of
  scope, DESIGN 1; core dumps are off), but it breaks the rule that secrets are wiped. Phase 1
  either signs with an implementation over wipeable arrays (Bouncy Castle's internal fixed-size
  P-256 field arithmetic, with an own RFC 6979 and DER step) or records the exception in DESIGN 7;
  open question 5. An allocation budget per signature is pinned by a test, as for bridge requests
  (BE 6.1).
* **Timing.** Local only (the signature leaves after a click); a constant-time implementation is
  preferred, not required.

### 5.6 Credential id, user handle, discoverability, exclusions

* **Credential id:** 16 random bytes for passkeys Hatchlock creates (WebAuthn asks for at least 100
  bits of entropy in ids an authenticator generates; at most 1 023 bytes in any id [1] §4). An
  imported id keeps its bytes.
* **User handle:** the RP's `user.id`, 1 to 64 bytes [1] (§5.1.3 step 5), kept as given and
  returned in every assertion.
* **Display data:** `user.name`, `user.displayName` and `rp.name`, each truncated by the app to 64
  bytes of UTF-8 on a code point boundary ([1] §6.4.1 allows authenticators to truncate at no less
  than 64 bytes); control characters and the bidirectional overrides U+202A–U+202E and
  U+2066–U+2069 are removed before they are shown (an RP name that reverses the RP ID's text in
  the chooser).
* **Discoverable.** Every Hatchlock passkey is discoverable (a client-side resident credential):
  it is stored in full anyway. `credProps` answers `{"rk": true}`. `residentKey: "discouraged"`
  changes nothing.
* **`allowCredentials`** in `get`: only passkeys whose id is in the list are offered; with an empty
  list every passkey of the RP ID.
* **`excludeCredentials`** in `create`: if the vault holds a passkey of the RP ID with a listed id,
  the chooser says "You already have a passkey for this account in Hatchlock"; after the click the
  page gets `InvalidStateError`, without the click `NotAllowedError` ([1] §6.3.2: the error is
  returned only after user consent, so that a page cannot probe for credentials silently). This
  check comes before the replacement of 4.6 (finding N2): an excluded credential is never replaced.
* **Transports** reported in `create`: `["internal"]` would claim a platform authenticator; the
  shim reports `[]` (unknown) **(spike S1: what RPs do with an empty list)**.

### 5.7 User presence and user verification

* **User presence** is the click in the chooser (4.6), a gesture in an extension window that the
  page cannot synthesise or cover. Every ceremony needs one. The app cannot verify the gesture
  (BE 5.2); its budgets (5.10) hold against a compromised extension.
* **User verification** means the authenticator verified *who* the user is [1] (§6.2.3), and many
  RPs treat a passkey with UV as two factors. Hatchlock sets UV = 1 only if a verification was made
  **in this ceremony** (finding M2): a re-entry (master, passkey slot, later device slot with
  biometry, UR 5.3) or an interactive unlock that the chooser asked for. A verification made
  earlier for something else (a re-prompt, an export) does not count: it says "verified recently",
  not "verified for this sign-in".
  * `userVerification: "required"`: the chooser says "Confirm in Hatchlock" and the app asks for the
    re-entry; then UV = 1. To spare a second prompt in one sign-in flow, a re-entry made for an
    earlier ceremony **of the same RP ID** within the last two minutes counts.
  * `"preferred"` (the default): the chooser offers *Verify in Hatchlock* beside the plain choice;
    UV = 1 only if the user takes it (or the vault had to be unlocked for this ceremony), otherwise
    0. An RP that needs UV sets `required`.
  * `"discouraged"`: UV = 0 unless the ceremony included a verification anyway.
  * The native apps later verify with Touch ID or Face ID for every ceremony (section 9).
* The alternative, "an unlocked vault is a verified user" (unlock counts for the whole session),
  would give UV = 1 to anyone at an unattended, unlocked computer for up to five minutes of
  inactivity. Open question 2.

### 5.8 WebAuthn extensions

* `credProps`: answered by the shim (`rk: true`).
* `prf` (L3): useful (some sites derive encryption keys from it) and simple (an HMAC-SHA-256 under a
  per-credential 32-byte random key). Later, phase 4; until then the shim answers
  `prf: {enabled: false}` on `create` and nothing on `get`. Its storage is fixed now, so that the
  first passkey-aware readers already keep it (finding M1): the PRF key is a second secret record of
  the field, named in the field's `secrets` (`[prf key id]`), with the same `0xFF` prefix and its own
  type tag (6.5). A version-1 reader keeps `secrets`, counts its ids as references (F7 §10.1) and
  ignores them otherwise.
* Every other extension input is ignored, as the client may do; `getClientExtensionResults()`
  returns only what Hatchlock answered.

### 5.9 Input limits

The relay script and the app both check, before anything else: the whole request at most 64 KiB of
JSON; `challenge` 1 to 1 024 bytes; `user.id` 1 to 64 bytes; `allowCredentials` and
`excludeCredentials` at most 64 entries of at most 1 023 bytes each; `pubKeyCredParams` at most 16;
strings at most 4 096 code units before truncation; nesting at most 8. A violation hands the
request to the browser (4.6). The app's heap check (DESIGN 10) runs before each request, as for
every bridge request.

### 5.10 Budgets and visibility

* `passkey.list` has a **budget of its own**, 100 per unlock, separate from the fill lookups of
  BE 5.2, so that a page that loops `get` and `abort` cannot use up the user's fill lookups (finding
  M3), and one origin may use at most a quarter of it (25 per unlock) however many tabs it opens
  (finding N3). The background keeps the answer per tab and origin for 60 seconds and asks again only after
  that, a change in the vault (the app says so in the session) or a `create`. With the cooldown of
  4.6 and the activation rule, a hostile page gets a few lists per minute at most; beyond the budget
  `CONFIRM_IN_APP` as for lookups. The budget bounds what a compromised extension can probe.
* `passkey.get` counts as a **secret** (20 per unlock, 60 per pairing and day; beyond them
  `CONFIRM_IN_APP`). A signature is not the key, but it is a sign-in, and a compromised extension
  must not sign in to fifty sites unseen.
* `passkey.create` is a write (`write` scope, BE 9) and shows a notice in the app.
* Every assertion appears at once in the app: "Chrome signed in to `example.com` with the passkey of
  `<entry>`" (BE 5.2, *Browser activity*).
* A protected entry (`reprompt`) needs the re-entry for every assertion, as for its password.

## 6. Storage in format 7

### 6.1 What §19 allows

F7 §19 rule 4 allows, without a new format: new entry kinds and field kinds matching the grammars,
new roles, new keys of `ext` (with `crit` where a reader must understand them), state keys. A new
field kind uses only the keys of the unknown-kind column of F7 §9.3: `id`, `kind`, `label`, `role`,
optional `value` (a string of at most 4 000 code units), `secret` (an id), `secrets` (at most 8
ids), `ext`, `crit`. Its secret records hold 0 to 16 320 bytes, "defined by a later version, not
interpreted" (F7 §10). Older readers (F7 §12):

* keep a field of an unknown kind **unchanged** with all its keys, show it with its label "as a
  field of a newer Hatchlock" without a value, count its `secret`/`secrets` as references; the
  entry stays writable; they may remove the whole field (rule 4), which deletes its secrets;
* show an entry of an unknown kind as `other`, **read-only** (rule 3);
* never interpret `ext`; `ext` never holds a reference (rule 6).

The example of EM2 8.5 (data in `ext`, the key in `secrets`, `crit` on the field, a string
counter) predates this concept; this section replaces it.

### 6.2 The field kind `passkey`

Shown wrapped; the stored form is the canonical form of F7 §8.4 (no white space; the field's
required `ext` and `crit` always present, `crit` as `[]`):

```json
{"id":"7d0c…","kind":"passkey","label":"Passkey (example.com)","role":"","secret":"5f0c…",
 "ext":{"passkey":{"v":1,"rpId":"example.com","credentialId":"q1Xh…","userHandle":"AAEC…",
   "userName":"octo@example.com","userDisplayName":"Octo","rpName":"Example",
   "alg":-7,"publicKey":"pQECAyYgASFYI…","created":"2026-12-14T10:00:00Z"}},
 "crit":[]}
```

* `secret`: the private key (6.5). No `value`: a version that predates passkeys exports `value` as
  text (DESIGN 9.10, `exportOf` adds the `value` of every field), and public data such as the user
  handle has no place in an old version's plain export.
* `ext.passkey` (an optional `ext` key, rule 2): `v` 1; `rpId` (4.4); `credentialId` and
  `userHandle` in base64url without padding; `userName`, `userDisplayName`, `rpName` as truncated
  (5.6, may be `""`); `alg` `-7` or `-8`; `publicKey` the COSE_Key in base64url (needed by phase 3
  export and for display of the fingerprint; recomputable from the private key, and checked against
  it on every use); `created` an *instant*; optional `supersededBy`, the base64url credential id of
  the passkey that replaced this one (4.6). At most about 1 900 bytes with a 1 023-byte imported
  id, well inside the 14 000-byte entry limit (F7 §9.9).
* **No `crit`.** A version that predates passkeys keeps the field byte for byte (F7 §12, unknown
  field kinds), so nothing in it can go stale; `crit` would make every login that has a passkey
  read-only for that version, which would block password changes during a mixed-version period
  (FS: several devices) for no gain. The one thing an old version can do is delete the whole field
  on the user's request, and that is a deletion the user asked for. The release notes of the first
  passkey version say so (finding L3): "Hatchlock versions before X.Y show passkeys as a field of a
  newer Hatchlock and let you delete them; a deleted passkey cannot be recovered except from a
  backup."
* **The label** written by passkey-aware versions is "Passkey (`rpId`)", truncated to the field
  label limit of 100 code units (F7 §9.3; finding L2) on a code point boundary; an old version shows
  it with "a field of a newer Hatchlock", which is enough to recognise it.
* **Using a passkey never writes it:** no counter, no "last used" (5.3). Only the user changes it:
  editing the shown user name rewrites `ext.passkey` with the same `secret` (`rev` + 1, an ordinary
  content change, F7 §9.8); the key, the RP ID, the credential id and the user handle never change.
* **Where allowed (writer rule):** on entries of kind `login` and `passkey`, at most 8 per entry,
  at most one per `(rpId, credentialId)` in the whole vault (6.7).
* **Reader rules of a passkey-aware version** for a field of kind `passkey`: `secret` present,
  `value` absent, `secrets` absent or an array of ids (kept and ignored by version 1, used for the
  PRF key, 5.8), `ext.passkey` of the form above. A field that breaks them is shown
  as damaged and never used to sign; it does not refuse the vault (a version that predates them
  could have written nothing else, so only a bug or a hostile writer with `RK` produces it).

### 6.3 The entry kind `passkey`

A login needs exactly one password reference (F7 §9.1: `token` or `secret` not `null`), and
`other` must have an empty `username`. An account with only a passkey fits neither, and changing
those reader rules would need format 8 (§19 rule 5). So accounts without a password get a new
entry kind:

* `kind: "passkey"`; `username` the account name (the RP's `user.name` by default); `urls` the
  origin of creation; `token`, `secret` `null`; `history` `[]`; one or more `passkey` fields; any
  other fields, notes, tags as on a login.
* **Writer rules:** adding a password to a `passkey` entry changes its kind to `login`; removing the
  last passkey field of a `passkey` entry is offered as "delete the entry". A `login` with passkeys
  stays a `login` (its password can be removed only by deleting the entry, as today).
* **Older readers** show it as `other`, read-only (rule 3): visible with title and fields, not
  editable, not trashable. That is acceptable, and it is what rule 3 is for.

The extension's fill (BE 7) is unchanged: a `passkey` entry has no password to fill and is not a
fill candidate; it appears only in the chooser.

### 6.4 Which entry a new passkey goes to

`passkey.create` proposes, in this order: the login of the site (exact match of the page's host,
BE 6.3) whose `username` equals `user.name`; otherwise a new `passkey` entry titled with `rp.name`
(or the RP ID) and the origin as its website. The chooser lists the proposal and *Save as a new
entry*; the app shows the notice. A passkey is never added to an entry that is read-only for this
version, in the trash, or protected by re-prompt without a re-entry.

### 6.5 The secret record

Every secret record of a passkey field begins with `0xFF` and a three-byte type tag: `hpk` the
private key (below), `hpr` the PRF key (5.8: `0xFF`, `hpr`, version `0x01`, a 16-byte binding
computed as below but with the label `seed-perm-pw-mgr/v1/passkey/prf-bind`, so that a PRF key can
never pass for a private key's binding, then 32 random bytes). The plaintext of the private key's secret record (sealed as every
secret, F7 §10, aad `entry id || "/secret/" || secret id`):

| Bytes | Content |
|---|---|
| 1 | `0xFF` |
| 3 | ASCII `hpk` |
| 1 | version `0x01` |
| 1 | algorithm: `0x01` ES256, `0x02` Ed25519 |
| 16 | binding: the first 16 bytes of `SHA-256("seed-perm-pw-mgr/v1/passkey/bind" \|\| 0x00 \|\| rpId \|\| 0x00 \|\| credentialId)` |
| 32 | ES256: the private scalar `d`, big-endian, `1 ≤ d ≤ n − 1`; Ed25519: the 32-byte seed |

54 bytes in all. A passkey-aware reader checks the length, the prefix, the version, the algorithm
against `ext.passkey.alg`, the binding against `rpId` and `credentialId` of the field, the range of
`d`, and that the public key derived from it equals `ext.passkey.publicKey`; any failure refuses
that passkey as damaged, never the vault. The binding makes a key that was moved to another field
(a bug of a writer that holds `RK`) unusable instead of signing for the wrong site.

**Why `0xFF` first.** A version that predates passkeys exports every field's secret as text
(`exportOf` opens `secret` and `secrets` of every field, unknown kinds included, and decodes them
as UTF-8; DESIGN 9.10). `0xFF` never occurs in well-formed UTF-8, so that version's decoder fails,
the value is "left out and named" as a value that cannot be opened, and the export goes on without
it. Without the prefix a raw 32-byte key would be refused only by chance, and a key stored as text
(PKCS#8 in base64, as other managers keep it) would land in a **plain** export in clear. A vector
(12) proves the refusal with the reference's own decoder. The same holds for the CSV export and for
copying: `fieldValue` refuses fields of unknown kinds (`FIELD_NOT_HIDDEN`). The exporter will be
changed separately to leave out the values of unknown field kinds altogether; the prefix still
protects every version released before that change, and it becomes a general rule (6.8).

### 6.6 What each version does

| Action | Version without passkeys | Passkey-aware version |
|---|---|---|
| unlock, verify | as today: the field's secret is a reference; the record is not opened on unlock | the same; the lookup index (6.7) reads only `ext.passkey` |
| show a `login` with a passkey | the field as "a field of a newer Hatchlock", entry editable | the passkey with RP ID, account, created; never the key |
| show a `passkey` entry | as `other`, read-only | as an account with passkeys |
| delete the passkey field | allowed (rule 4), deletes the key | allowed, with a warning that the RP still expects it |
| export (complete, plain or encrypted; CSV) | the key is left out and named (6.5) | plain and CSV: the passkey is left out and named; encrypted complete: included (7.2) |
| re-key, format update | re-seals the record unchanged (F7 §19) | the same |
| folder sync merge | merges the entry by `ext.sync`, never interprets (FS 5.3) | the same; deduplication on use (7.1) |

### 6.7 The lookup index

At unlock (and on every change) the app builds an index `rpId → [(entry id, field id,
credentialId)]` from `ext.passkey`, like the host index of BE 6.1, under the same allocation
budget. If two fields carry the same `(rpId, credentialId)` (a conflict copy, FS 5.4, or an import
of the same passkey twice), they are one credential in the chooser; their keys are compared on use
and, if they differ, the passkey is refused as damaged and the app names both entries.

### 6.8 Changes to the specification

F7 gets, under §19 rule 4 like `passwordSet`: the field kind `passkey` (a row in §9.3, its reader
rules for passkey-aware readers), the entry kind `passkey` (§9.1, §9.6), the key `passkey` of a
field's `ext` (§12.3), the secret plaintexts (a row in §10 and 6.5 of this concept), and the vectors
(§21). No reader rule of format 7 changes, and nothing an older reader checks.

Proposed in addition, as a writer rule in F7 §19 rule 4 for every later addition: **a secret record
of a later field kind begins with a byte that is invalid in UTF-8 (`0xFF`), followed by a type
tag**, so that no version that predates the kind can ever open it as text, whatever it does with
values it does not understand.

## 7. Sync, backup, export and import

### 7.1 Folder sync

* A passkey never changes when it is used (5.3), so it adds no conflicts: two
  devices that sign in with the same passkey write nothing.
* A conflict over its entry (a title edited on two devices) makes a conflict copy with a copy of
  every secret (FS 5.4), so the same credential then sits in two entries; the index treats them as
  one (6.7), and the user deletes the copy as usual.
* Two devices that each create a passkey for the same account create two credentials; both work at
  the RP until the user removes one there.
* Deleting a passkey in Hatchlock does not delete it at the RP; the app says so and offers to open
  the site's security page (the entry's first website).
* BS (5.3) is 1 only on a synced vault.

### 7.2 Export

* **PRF keys** (phase 4, 5.8): Bitwarden's shape has no place for them, so the encrypted complete
  export carries them in the Hatchlock-only part (as attachments, `hatchlock-passkeys`: credential id
  and the PRF key in base64url); Hatchlock's import restores them, other managers ignore the part and
  the passkey loses its PRF results there. Plain exports: never.
* **Encrypted complete export** (`.json.age`, DESIGN 9.10): passkeys are included, in the item's
  `login.fido2Credentials` array in Bitwarden's JSON shape (private key as PKCS#8 in base64url,
  counter `"0"`) [3], so that the file, once the user decrypts it on purpose, also moves passkeys to
  Bitwarden; a `passkey` entry is a Bitwarden login without a password. The exact field names are
  taken from Bitwarden's current exporter in phase 3, with a round-trip test.
* **Several passkeys in one entry** (up to 8, 6.2; Bitwarden keeps one per login [3], finding L6):
  the first goes into the entry's own item; each further one becomes an item of its own, a login
  without a password with the same title, username and websites and the custom field
  `hatchlock-passkey-of` naming the export position of the first item. Bitwarden imports them as
  separate logins; Hatchlock's import joins them back into one entry.
* **Plain JSON and CSV:** never a private key. The passkey is left out and named in the warnings
  (`PASSKEY_NOT_EXPORTED`), as attachments are left out of plain exports today (docs/backup.md).
* **Selected export** and every later export path: the same rule, enforced in the exporter, not in
  the UI.
* **Backups** are vault files and contain passkeys like everything else.

### 7.3 Import

* **Hatchlock's own encrypted export:** passkeys come back (new entry, field and secret ids, the
  credential's own id, user handle and key unchanged).
* **Bitwarden JSON** (`login.fido2Credentials`): imported in phase 3, with the counter warning of
  5.3. Other formats (1Password 1PUX, Proton Pass) keep skipping passkeys until their formats are
  examined.
* **Credential Exchange (CXF/CXP).** CXF 1.0 is a FIDO Proposed Standard (August 2025, errata March
  2026) [14]; CXP, the protocol, is still a working draft [14]. Today CXF is exchanged only through
  the operating system: the provider APIs of iOS and macOS 26 and Android's Credential Manager hand
  CXF data from one provider app to another [3]. There is no desktop file container: no
  standardised encrypted file a desktop app could read. Hatchlock can use CXF only as a native
  provider app (section 9). Until then, Bitwarden's JSON is the practical exchange format.
* Importers never take `ext` from a file (F7 §12); the import builds `ext.passkey` from the
  imported credential and checks the key against the public key before saving.

## 8. Relation to the other concepts

* **Browser extension:** this concept removes "Passkeys (WebAuthn) for websites" from BE's
  non-goals once accepted, adds the opt-in setting, the content scripts, the chooser window and the
  bridge requests, and keeps every BE rule (origin from the browser, budgets, no secret in the
  extension).
* **Entry model 2:** supersedes the example of EM2 8.5.
* **Folder sync:** no change; passkeys are ordinary immutable fields (7.1).
* **Device slot:** Touch ID as user verification in the native apps (section 9).

## 9. The native path later

A native provider is the better architecture: the browser (or the OS) keeps computing the origin
and the client data, nothing is injected into pages, and Safari and apps are covered.

* **macOS and iOS:** an `ASCredentialProviderExtension` with passkey support (iOS 17, macOS 14 and
  later [12]) inside the native app, using the shared Rust core. The extension receives the request
  with the client data hash from the system, asks for Face ID or Touch ID (UV for every ceremony),
  and signs. The AutoFill credential provider capability needs a provisioning profile; whether a
  free Personal Team can use it, and with 7-day profiles on iOS (DS 13.3), is **(spike S6)**. This
  is the paid Apple Developer Program question of DS 18, question 1, again: a provider that stops
  working every seven days is not a usable sign-in method. Without the paid program the native path
  is the owner's own devices only.
* **CXF** import and export come with it (7.3).
* **Windows:** the plugin passkey manager interface of Windows 11 [11] would need a native Windows
  app, which is not planned.
* **Chrome on macOS** uses third-party providers through the system only where Chrome supports
  them; that is the browser's matter, not Hatchlock's **(spike S6)**.
* The vault storage of section 6 is the same for both paths; the Rust core implements 5.2 to 5.5
  and 6.5 against the same vectors.

## 10. Threat model

Assets: the private keys; the ability to sign in to RPs; the list of the user's accounts (RP IDs,
user names). Assumptions as DESIGN 1 and BE: the app and the relay are genuine; malware running as
the user while the app runs is out of scope; the browser is not compromised.

| # | Attacker | Has | Can, with this design |
|---|---|---|---|
| T1 | malicious web page (any origin), also as a frame inside another site or as a sandboxed document | script in its own documents | ask for a ceremony **for its own origin** only; cannot name another site's RP ID (4.4); cannot post requests into the embedding page's relay (4.3, H1); cannot use an opaque-origin document on the RP's host (4.3, H2); cannot click the chooser (4.6); can annoy within the limits of 4.6 |
| T2 | script injected into an RP's page (XSS, third-party script) | the RP's origin | what it can do with native WebAuthn: start a ceremony that the user may confirm [15]. Permissions policy honoured (4.5). Not worse than the browser alone |
| T3 | malicious RP | its own pages and server | crafted options (huge, nested, bidi text): bounded (5.6, 5.9); learns no provider identity (AAGUID 0, 5.4); cannot learn other RPs' credentials (index per RP ID) |
| T4 | phishing site on a lookalike domain | a page on `paypa1.com` | nothing: RP ID rule (4.4); a warning in the chooser (BE 6.4) |
| T5 | network attacker | `http:` pages | nothing: only `https:` origins (4.4) |
| T6 | compromised extension (or a stolen pairing key in a browser profile) | the bridge session | signatures for any origin it claims, within the budgets (20 per unlock, 60 per day), each one visible in the app; **never the private key** (5.1); no creation without `write` scope |
| T7 | compromised browser | everything the browser sees | as T6 (it is the client); out of scope, as for native WebAuthn |
| T8 | local malware | user's session | out of scope (DESIGN 1): could read keys from the unlocked app's memory (5.5), or the master |
| T9 | thief of a vault copy | the file | nothing without a slot secret; with the master, every passkey (as every password). Passkeys in Hatchlock are **exactly as strong as the vault**, not as a security key |
| T10 | replay of an assertion | a captured response | nothing new: the RP's challenge is single-use; the app signs only fresh requests and keeps no assertions |
| T11 | someone at the unlocked, unattended computer | the mouse | sign in with passkeys (UP) without UV unless a verification is made in the ceremony (5.7); visible in the app |
| T12 | another passkey extension | its own shim | breaks Hatchlock's or is broken by it (4.7); no secret crosses |

## 11. Attacker review

Severity as in BE 12: **critical** (keys or sign-ins at many sites without user action), **high**
(one site with little user action, or a cheap broad attack), **medium** (an unlikely precondition
or little gain), **low** (availability, information).

### 11.1 Self-review

An adversarial pass over sections 4 to 7 by the author, each answer folded into this revision.

| # | Finding | Sev. | Answer (section) | Residual |
|---|---|---|---|---|
| 1 | A shim that takes the origin from `location` or from the message lets a page claim any origin and get assertions for any RP | critical | origin only from the browser's `sender` in the background, re-checked in the app; the message carries none (4.3) | none |
| 2 | Keeping the key in the extension (as browser-only managers do) exposes every passkey to a compromised extension or renderer, and lets it clone them | critical | key only in the app; the bridge has no request that returns it (5.1) | a compromised extension can still sign within the budgets (T6) |
| 3 | A version that predates passkeys exports the field's secret as text into a **plain** export | high | the `0xFF` prefix makes the record invalid UTF-8; the export skips and names it; vector (6.5, 12) | the old export names "Passkey" as a value that could not be opened, which looks like damage; release notes say why |
| 4 | Ignoring the page's permissions policy re-enables WebAuthn on pages that forbade it (1Password, May 2026 [10]) | high | policy checked in the isolated world; no answer from Hatchlock where it cannot be read (4.5, spike S3) | browsers without a policy API get no Hatchlock passkeys |
| 5 | Taking calls in cross-origin iframes signs with `crossOrigin: false` for a frame the top page controls, or builds a `topOrigin` the browser would not | high | top-level documents only; frames go to the browser (4.5) | none |
| 6 | An in-page chooser can be covered, imitated or clickjacked into a sign-in | high | chooser in an extension window; 600 ms and focus rule (4.6) | a user who confirms a site they did not mean; the chooser names RP ID and host |
| 7 | A PSL snapshot older than the browser's accepts an RP ID the browser would refuse (a new public suffix) | medium | snapshot updated each release; the app shows the RP ID's registrable domain (4.4) | the window between a PSL change and the next release |
| 8 | An incremented counter in a synced vault goes backwards and locks the user out at RPs that enforce the clone check; each use writes the entry and causes sync conflicts | high | counter always 0 (5.3) | RPs that require a counter (rare; none known) refuse Hatchlock passkeys |
| 9 | UV = 1 for "the vault is unlocked" lets anyone at an unattended computer pass an RP's second factor | medium | UV only for a verification made in the ceremony; `required` asks for a re-entry (5.7) | open question 2 |
| 10 | `excludeCredentials` answered without consent lets a page probe which accounts the user has at the RP | medium | error only after the click (5.6) | none |
| 11 | `passkey.list` on every page load leaks to the app (and to a compromised extension) which sites the user visits and has passkeys for | low | own budget and cache (5.10); only for pages that call WebAuthn; the list stays in the extension's chooser | the app learns the RP IDs of pages that call WebAuthn, as it learns origins on fills |
| 12 | Page-supplied strings (RP name, user name) with bidi overrides or control characters disguise the RP ID in the chooser | medium | removed before display; the RP ID is shown from the checked value, not from `rp.name` (5.6) | none |
| 13 | A conflict copy duplicates a credential; two keys for one id could sign inconsistently | low | deduplicated by `(rpId, credentialId)`; differing keys refused (6.7) | none |
| 14 | A key moved to another field by a faulty writer signs for the wrong RP | medium | binding hash in the secret, public-key check on every use (6.5) | none |
| 15 | Unbounded request sizes from the page exhaust the Epsilon heap of the app (never freed) | medium | limits in the relay and the app, heap check, allocation budget (5.9, 5.5) | none beyond the bridge's existing limits |
| 16 | The P-256 scalar as `BigInteger` stays in the heap for the life of the process | medium | wipeable implementation or a recorded exception (5.5) | open question 5 |
| 17 | The all-sites host permission enlarges what a compromised extension can read in pages | medium | opt-in, given back when off; the content scripts hold no secret and talk only to the background (4.2, 4.3) | while on, as the inline menu (BE 7.1) |
| 18 | `crit` on the field would make every login with a passkey read-only in older versions during a sync between versions | low | no `crit`; the unknown field is kept whole by older versions (6.2) | an old version can delete the field on the user's request |
| 19 | A Hatchlock passkey for the app's own local UI or for the vault's own unlock creates a loop | low | IP addresses and `localhost` handed to the browser (4.4); stored passkeys are never slots (1) | none |
| 20 | An imported passkey continuing with counter 0 after a non-zero counter trips the RP's clone check at its first use; a strict RP refuses it for good | medium | warning at import; RP behaviour measured (spike S5); the user registers a new passkey at a strict RP (5.3) | RP-specific; no data lost, the old credential is still in the source manager |
| 21 | A conditional request held while the native one runs could answer twice | medium | the native request is aborted before Hatchlock answers; one settlement per promise (4.6) | spike S1 |
| 22 | The extension's chooser window and the native browser UI both open for the same call (race), and the user clicks the wrong one | low | the native function is called only on *Use another device* or when Hatchlock has nothing (4.6) | none |

The critical and high findings (#1–#6, #8) are closed by rules of this design; none is accepted.

### 11.2 Independent review

An independent adversarial review of revision 1 found nothing critical. It confirmed the core
trust model (origin from the browser, key only in the app, top-level documents only) and verified
the claims about F7 §19 and about the `0xFF` prefix against the code of the current exporter. Its
findings, each folded into revision 2:

| # | Finding | Sev. | Resolution (section) |
|---|---|---|---|
| H1 | The channel from the shim to the relay did not check the sender: a cross-origin iframe could `parent.postMessage` a forged request that the top document's relay accepted as a top-level call, bypassing the frame rule (D4) and the frame's permissions policy | high | the relay accepts only `event.source === window` and `event.origin === self.origin`, answers only into the same window with its own origin as target, never `"*"`; a phase 2 test posts forged requests from a cross-origin frame and expects nothing to happen (4.3, 12, 13.2) |
| H2 | Firefox has no `sender.origin`; the origin of `sender.url` is `https://rp.example` also for a CSP-sandboxed document with an opaque origin (an upload preview on the RP's host), so Hatchlock would sign where native WebAuthn refuses | high | the relay sends `self.origin`; the background requires it to equal the origin of `sender.url` (Firefox) and `sender.origin` to equal both (Chrome); `"null"` or a missing value goes to the browser; vector and end-to-end test with a sandboxed page (4.3, 12) |
| M1 | The planned PRF key contradicted the reader rule "`secrets` absent" and had no `0xFF` prefix | medium | storage fixed now: `secrets` allowed and ignored by version 1; every passkey record starts with `0xFF` and a type tag (`hpk`, `hpr`) (5.8, 6.2, 6.5) |
| M2 | UV = 1 within the vault-wide two-minute window means "recently verified", not "verified for this ceremony" | medium | UV only for a verification in this ceremony; `preferred` offers it in the chooser; a re-entry carries over only within two minutes and only for the same RP ID (5.7) |
| M3 | `get` and `abort` loops exhaust the lookup budget (and with it the user's fills) and spam choosers | medium | own budget for `passkey.list` with a 60-second cache per tab and origin; one chooser in the whole browser; 10-second cooldown per tab and origin after an abort or cancel; requests without transient activation go to the browser, except conditional mediation (4.6, 5.10) |
| M4 | Answers could reach another document of the tab (navigation, back/forward cache, prerender) | medium | one port per request, answers only on it; `pagehide` and disconnect cancel; `documentLifecycle` must be `"active"` (Chrome); the tab's current origin re-checked before signing and before answering (4.3) |
| M5 | With a stale PSL the chooser might offer a parent domain's passkey on a new public-suffix tenant without the user noticing | medium | the chooser's first line names the asking host and the RP ID whenever they differ; passkeys show their creation host; a host unrelated to the creation host needs a second click (4.4) |
| M6 | The behaviour for `silent` and `immediate` mediation, conditional `create`, the static capability methods and the L3 signal methods was not defined | medium | all handed to the browser; signals may later only mark a passkey, never delete it; Hatchlock never acts without UI (4.6) |
| M7 | A second `create` for the same RP ID and user handle was undefined; WebAuthn expects the authenticator to replace the credential | medium | replace, confirmed in the chooser: new field, the old one and its secret deleted in the same transaction (4.6) |
| L1 | "The page cannot tell the difference" was too strong: the shim is detectable, and chooser versus browser UI reveals whether a passkey exists for the page's own RP ID | low | text corrected, accepted as residual (4.3, 4.6) |
| L2 | The label "Passkey (`rpId`)" could exceed the label limit of 100 code units | low | truncated on a code point boundary (6.2) |
| L3 | Older versions let the user delete the field; users should be told | low | release-notes text (6.2) |
| L4 | BS from "a backup newer than the passkey" counted backups on the same disk | low | BS = 1 only with folder sync on (5.3) |
| L5 | Detecting another provider by checking only the functions misses a `Proxy` around `navigator.credentials` | low | the container object itself is checked as well (4.7) |
| L6 | The Bitwarden-shaped export did not say what happens with up to 8 passkeys per entry, as Bitwarden keeps one per login | low | one item per further passkey, joined back by Hatchlock's import (7.2) |
| N1 | Hedged ECDSA not considered | nit | considered and declined, with the reason (5.5) |
| N2 | The field example was not in canonical form | nit | marked as wrapped; the canonical form stated (6.2) |
| N3 | Behaviour with a locked vault undefined | nit | the chooser offers *Open Hatchlock* and waits (4.6) |
| S1 | Source [10] (Helme) does not mention Bitwarden | source | Bitwarden's override cited to its own documentation [8] and the working-group post [20]; the extension conflict to [21] (4.1, 4.7) |
| S2 | `webAuthenticationProxy` deserved a clearer verdict | source | stated as very likely negative: the extension builds the whole response and the browser's own WebAuthn is set aside (4.1) |

Separately, the reviewer's observation that today's exporter writes the values of unknown field
kinds into exports is being fixed in the app; the `0xFF` rule stays for released versions and is
proposed as a general rule (6.5, 6.8).

### 11.3 Re-check of revision 2

A re-check confirmed the resolutions of H1, H2 and M1–M7 and found no open critical or high
finding. Its findings, folded into revision 3:

| # | Finding | Sev. | Resolution (section) |
|---|---|---|---|
| N1 | The replacement of M7 deleted the old field and key in the create transaction; if the registration then fails (abort after signing, network error, tab closed) the user is locked out at the RP, and folder sync spreads it | medium | the old field is kept and marked superseded, hidden from the chooser except when the RP asks for it; removal is offered later; fallback to a new entry when the old entry is read-only, in the trash or protected (4.6) |
| N2 | The order of `excludeCredentials` and replacement was not stated | low | exclusion first, `InvalidStateError` after the click; replacement only when not excluded (4.6, 5.6) |
| N3 | Many tabs of one site could share out the `passkey.list` budget; a chooser waiting for an unlock depends on the MV3 service worker's lifetime; spike S3 did not name the opaque-origin check | low | per-origin share of 25; keep-alive and fail closed; S3 extended (4.6, 5.10, 13.2) |
| N4 | `authData` vectors lacked `0x1d` and `0x59`; the PRF key shared the private key's binding label; the export of PRF keys was undefined | nit | vectors added; own label `prf-bind`; PRF keys only in the Hatchlock part of the encrypted export (6.5, 7.2, 12) |

Still open for a later review, after the spikes of phase 0: whether the isolated-world policy check
(4.5) and the activation check (4.6) are sound in each browser, and whether the
conditional-mediation race (4.6) can leak an assertion to a document other than the caller.

## 12. Test vectors and tests

A new file `src/test/resources/vectors/passkey-vectors.json`, produced by the Java reference,
checked by `PasskeyVectorsTest`, and recomputed by `check_passkey_vectors.py`, which uses the
standard library and the pinned `cryptography` package already used by `check_crypto_vectors.py`
(P-256 and Ed25519). RFC 6979 is implemented in a few lines of Python with `hmac` and `hashlib`, so
that ES256 signatures are recomputed byte for byte, not only verified. As for the other files, a
mismatch is a finding, never a reason to rewrite the vectors.

| Key | Each item | Fixes |
|---|---|---|
| `originChecks` | `senderUrl`, `senderOrigin` (or absent, Firefox), `selfOrigin`, `result` | 4.3: agreement rules, `"null"` from a sandboxed document, missing values |
| `rpIdChecks` | `origin`, `rpId` (or absent), `result` (`ok` or `browser`) | 4.4: equal host; parent domain; port; public suffix (`com`, `co.uk`, `github.io` from `alice.github.io`); IP address; `localhost`; `http:`; trailing dot; upper case; A-label vs U-label; `xn--pypal-4ve.com` asking for `paypal.com`; 254 characters |
| `clientData` | `type`, `challenge` (hex), `origin`, `bytes` (hex), `sha256` | 5.2, with a 1-byte, a 32-byte and a 1 024-byte challenge and a non-default port |
| `cose` | `alg`, private key (hex), `coseKey` (hex) | ES256 `{1: 2, 3: -7, -1: 1, -2: x, -3: y}` and Ed25519 `{1: 1, 3: -8, -1: 6, -2: x}` in canonical CBOR |
| `authData` | `rpId`, flags, counter, attested data, `bytes` | 5.3: `0x09`, `0x0d`, `0x49`, `0x4d`, `0x19`, `0x1d`, `0x59`, `0x5d` |
| `registrations` | inputs, DRBG stream (as `format7-vectors.json`), `credentialId`, `attestationObject` (hex) | 5.4: `fmt` `none`, AAGUID 0 |
| `assertions` | private key, `authenticatorData`, `clientDataJSON`, `signature` (DER for ES256, 64 bytes for Ed25519) | 5.5; anchors: the P-256/SHA-256 vectors of RFC 6979 A.2.5 [17] and vectors 1–3 of RFC 8032 7.1 [18] |
| `secrets` | key, `rpId`, `credentialId`, plaintext (hex), for `hpk` and `hpr`; invalid ones (wrong prefix or tag, binding, range of `d`, `d = 0`, `d = n`) | 6.5 |
| `utf8Refusal` | the plaintexts of `secrets` | each is refused by a strict UTF-8 decoder (the reference's `Utf8.decode`) |
| `fields` | entries with passkey fields and `passkey` entries, canonical JSON, byte count | 6.2, 6.3, F7 §9.9 |

Other tests:

* **Interoperability:** every registration and assertion of the vectors and of random runs is
  verified by an independent RP library in test scope (Yubico `java-webauthn-server` or
  `webauthn4j`), including the RP's own check of `clientDataJSON`, flags and the counter.
* **Old reader:** the format 7 reader of the current release (a pinned build in a test fixture)
  opens a vault with passkey fields and entries, shows them as specified (6.6), exports plain and
  encrypted without any key byte in the output (scanned for the key and its base64 and hex
  forms), edits the login and re-keys the vault; the passkey-aware version then signs with the
  same passkey.
* **Extension:** end-to-end against `webauthn.io` and a local RP test page in Chrome and Firefox
  (Playwright): create, get (modal, with and without `allowCredentials`), conditional, abort,
  `excludeCredentials`, fallback to the browser, a policy-forbidden page, a cross-origin iframe
  (goes to the browser), two calls at once, navigation during a call; a cross-origin iframe that
  `parent.postMessage`s forged shim requests into the top document (nothing happens, H1); a
  document on the RP's host served with CSP `sandbox` (the browser's own answer, no chooser, H2); a
  back/forward-cached and a prerendered document (no answer reaches them, M4); a `get`/`abort` loop
  (cooldown, no second chooser, the fill lookup budget untouched, M3); a second `create` for the
  same user handle (replaced, M7).
* **Budgets:** the 21st assertion of an unlock answers `CONFIRM_IN_APP`; the notice appears.
* **Memory:** allocation per `passkey.get` and `passkey.create` within a pinned budget; the key
  arrays are wiped (a test reads them after the call).

## 13. Decision and phases

### 13.1 Implement or postpone?

**For implementing:** passkeys are where sign-in is going; users who move in lose them today; the
format needs no change and is ready (EM2 8); keeping the key in the app makes Hatchlock's design
*stronger* than extension-only providers (finding 2); the cost of the cryptography is small and
fully testable with vectors.

**Against, or for waiting:** the extension is not published yet, and its least-privilege design
(`activeTab`) is one of its strengths; the provider needs the all-sites permission and code in the
page's own world, which is the most fragile and most attacked part of every password manager
extension (4.7, [10], [21]); the native path (section 9), which avoids all of that, depends on the open
Apple program question; and passkeys in a file vault are only as strong as the vault (T9), which
the user must understand.

**Recommendation: implement, in phases, after the extension's MVP (BE phases 1 and 2) has
shipped and been used.** Phase 0 can start now: it is specification, vectors and spikes, it
changes nothing for users, and the spikes decide whether phase 2 is possible in Firefox at all.
If a spike fails (S1 or S3 in a browser), that browser gets no passkeys from the extension and the
rest goes on. The passkey provider stays an opt-in setting in every phase.

### 13.2 Phases

**Phase 0: specification, vectors, spikes.**

* Spikes: **S1** a Chrome and Firefox shim at `document_start` that is in place before the first
  page script, returns objects that pass `instanceof PublicKeyCredential` and `toJSON()`, and works
  on the test RPs; **S2** Firefox: registered content scripts in the main world, or
  `exportFunction` from the isolated world; **S3** whether `self.origin` in the isolated world reports `"null"` for an opaque-origin
  (CSP-sandboxed) document in Firefox and Chrome (4.3, H2); reading the permissions policy in the isolated
  world in Chrome and Firefox, and whether `navigator.userActivation` there reflects the page's
  activation (4.6); **S4** `webAuthenticationProxy`: confirm that it does not let the browser build
  the client data (expected negative, 4.1); **S5** RP behaviour with counter 0, AAGUID 0, empty
  transports, BE/BS, at five large RPs; **S6** the AutoFill credential provider capability without
  the paid program.
* F7 text of 6.8; `passkey-vectors.json`; `PasskeyVectorsTest`; `check_passkey_vectors.py`; README
  row.
* Acceptance: Java and Python agree on every vector; the RFC 6979 and RFC 8032 anchors pass in
  both; the UTF-8 refusal vector passes with the reference's decoder; each spike has a written
  result in this concept.

**Phase 1: the authenticator in the app (no browser yet).**

* Passkey codec and reader rules (6.2, 6.3, 6.5), signer (5.5), client data and authenticator
  data (5.2, 5.3), RP ID check (4.4), the lookup index (6.7), the entry UI (show, rename, delete;
  never the key), exports (7.2), the bridge requests behind a feature switch (5.1, 5.10).
* Acceptance: a passkey created through the bridge test client for `example.com` signs an assertion
  that `java-webauthn-server` accepts for origin `https://example.com` and refuses for
  `https://example.org`; `passkey.create` with `rpId: "com"` or from `https://192.0.2.1` is refused
  before any key is generated; the plain export of a vault with passkeys contains no key byte and
  names each passkey; the encrypted export round-trips them; the old-reader test of 12 passes;
  the 21st `passkey.get` of an unlock answers `CONFIRM_IN_APP`; `userVerification: "required"`
  returns no assertion until a re-entry is made for that ceremony (or one for the same RP ID within two minutes).

**Phase 2: the extension (Chrome, Edge, then Firefox).**

* The setting with its optional permission, shim and relay script (4.3), background checks,
  chooser window (4.6), fallback, abort, one request per tab, conflict detection (4.7),
  conditional mediation through the popup.
* Acceptance: the end-to-end tests of 12 pass in Chrome and Firefox; with the setting off no
  script is injected (checked by a page that compares `navigator.credentials.get` with the native
  function); a page with `Permissions-Policy: publickey-credentials-get=()` gets the browser's
  `NotAllowedError` and no chooser; a passkey of `example.com` is not offered on a lookalike test
  domain; a cross-origin iframe's call shows the browser's own UI; no message from the page can
  change the origin the app receives (a test page posts forged messages with another origin); a
  forged request posted by a cross-origin iframe into the top document opens no chooser and reaches
  neither the background nor the app; a CSP-sandboxed document on the RP's host gets the browser's
  own answer in Chrome and Firefox.

**Phase 3: exchange.** Bitwarden JSON import and the encrypted export in its shape (7.2, 7.3),
with round-trip tests against a Bitwarden export file; same-origin frames (4.5).

**Phase 4: later.** `prf` (5.8); the native provider and CXF (section 9), after the Apple program
decision.

## 14. Open questions for the owner

1. **Go ahead with phase 0 now**, and with phases 1 and 2 after the extension MVP? Recommendation:
   yes (13.1).
2. **User verification:** UV only for a verification made in the ceremony (recommended, 5.7; a
   re-entry carries over two minutes for the same RP ID only), or "unlocked counts as verified" like
   other managers (fewer prompts, weaker against an unattended computer)?
3. **AAGUID:** all zeros (recommended, privacy) or a registered Hatchlock AAGUID so that RPs can
   name the provider?
4. **BS flag:** 1 only with folder sync on (recommended, 5.3), or always 1 as other managers do?
5. **P-256 key memory:** implement ECDSA over wipeable arrays (more code to review), or accept the
   `BigInteger` copy and record it in DESIGN 7 (5.5)? Recommendation: wipeable, since phase 1 has
   vectors to check it against.
6. **Passkey-only accounts as entry kind `passkey`** (recommended, 6.3), read-only in older
   versions, or only passkeys on existing logins (simpler, but then a passkey-only account needs a
   dummy password)?
7. **Firefox:** if spike S3 fails (no way to read the permissions policy), ship passkeys for
   Chromium only, or take calls on Firefox anyway? Recommendation: Chromium only.
8. **Apple Developer Program:** the native provider (section 9) is the long-term answer; it reopens
   DS 18 question 1.

## 15. Sources

WebAuthn and FIDO

1. W3C, *Web Authentication: An API for accessing Public Key Credentials, Level 3*, W3C
   Recommendation, 25 August 2026: https://www.w3.org/TR/webauthn-3/ (sections cited: §4
   terminology, §5.1.3, §5.1.4.1, §5.2.1.1, §5.3, §5.4, §5.8.1.1, §5.8.1.2, §5.9, §5.11, §6.1,
   §6.1.1, §6.1.3, §6.2.3, §6.3.2, §6.3.3, §6.4.1, §7.1, §8.7)
2. FIDO Alliance, *Client to Authenticator Protocol (CTAP) 2.2*, canonical CBOR encoding:
   https://fidoalliance.org/specs/fido-v2.2-ps-20250714/fido-client-to-authenticator-protocol-v2.2-ps-20250714.html

Password managers

3. Bitwarden help, *Storing passkeys* (extension flow, one passkey per login, JSON export carries
   passkeys, CXP on iOS 26 and Android 14): https://bitwarden.com/help/storing-passkeys/
4. Chrome for Developers, `chrome.webAuthenticationProxy`:
   https://developer.chrome.com/docs/extensions/reference/api/webAuthenticationProxy
5. Chrome for Developers, manifest `content_scripts` (`world`, `run_at`, `all_frames`):
   https://developer.chrome.com/docs/extensions/reference/manifest/content-scripts
6. Mozilla Bugzilla 1736575, execution world `MAIN` in `scripting.executeScript()` and content
   scripts (Firefox 128): https://bugzilla.mozilla.org/show_bug.cgi?id=1736575
7. Mozilla Bugzilla 1956484, web extensions asserting RP IDs of domains they have host permission
   for: https://bugzilla.mozilla.org/show_bug.cgi?id=1956484
8. Bitwarden contributing docs, passkey provider in the browser extension (override of
   `navigator.credentials.create`/`get`, native functions kept for fallback, user presence, user
   verification not yet complete):
   https://contributing.bitwarden.com/architecture/deep-dives/passkeys/implementations/provider/browser-extension
9. Proton Pass, *How to use Proton Pass passkeys* (extension, Android, iOS): https://proton.me/support/pass-use-passkeys ;
   *Proton Pass spring and summer 2026 roadmap* (passkeys in Safari through the extension):
   https://proton.me/blog/pass-roadmap-spring-summer-2026
10. S. Helme, *Passkeys, Permissions Policy and bug hunting in 1Password's WebAuthn wrapper*, 21 May
    2026 (main-world wrapper ignores the permissions policy, unauthenticated bridge, proxy
    replacement):
    https://scotthelme.co.uk/passkeys-permissions-policy-and-bug-hunting-in-1passwords-webauthn-wrapper/

Platforms

11. Microsoft, *Windows 11 expands passkey manager support* (plugin passkey managers, November 2025):
    https://techcommunity.microsoft.com/blog/windows-itpro-blog/windows-11-expands-passkey-manager-support/4467572
12. Apple Developer, `ASPasskeyRegistrationCredential` (iOS 17, macOS 14) and
    `prepareInterface(forPasskeyRegistration:)`:
    https://developer.apple.com/documentation/authenticationservices/aspasskeyregistrationcredential ;
    https://developer.apple.com/documentation/authenticationservices/ascredentialproviderviewcontroller/prepareinterface(forpasskeyregistration:)
13. web.dev, *Determine the passkey provider with AAGUID* (all-zero AAGUID, community list, AAGUID
    without attestation is not trustworthy): https://web.dev/articles/webauthn-aaguid
14. FIDO Alliance, *Credential Exchange Format* 1.0, Proposed Standard (14 August 2025) and errata
    (9 March 2026); Credential Exchange Protocol, working draft:
    https://fidoalliance.org/specs/cx/cxf-v1.0-ps-20250814.html ;
    https://fidoalliance.org/specifications-credential-exchange-specifications/download-credential-exchange-specifications/

Research

15. A. Gautam, T. Yadav, G. Smith, K. Seamons, S. Ruoti, *Passwords and FIDO2 Are Meant To Be
    Secret: A Practical Secure Authentication Channel for Web Browsers*, ACM CCS 2025 (extended
    version): https://arxiv.org/abs/2509.02289 (local attacks on FIDO2 through XSS and malicious
    extensions)
16. Passkey developer community, *passkey-authenticator-aaguids*:
    https://github.com/passkeydeveloper/passkey-authenticator-aaguids

Algorithms

17. T. Pornin, RFC 6979, *Deterministic Usage of the Digital Signature Algorithm (DSA) and Elliptic
    Curve Digital Signature Algorithm (ECDSA)*, appendix A.2.5: https://www.rfc-editor.org/rfc/rfc6979
18. S. Josefsson, I. Liusvaara, RFC 8032, *Edwards-Curve Digital Signature Algorithm (EdDSA)*,
    section 7.1: https://www.rfc-editor.org/rfc/rfc8032
19. IETF, RFC 9053, *CBOR Object Signing and Encryption (COSE): Initial Algorithms* (ES256 `-7`,
    EdDSA `-8`): https://www.rfc-editor.org/rfc/rfc9053

Further sources on extension providers

20. W3C public-webauthn list, April 2025 (1Password and Bitwarden still patch
    `navigator.credentials`): https://lists.w3.org/Archives/Public/public-webauthn/2025Apr/0035.html
21. 1Password community, *1Password extension breaks Bitwarden passkey support* (two providers
    overriding the same functions):
    https://www.1password.community/1password-at-home-31/1password-extension-breaks-bitwarden-passkey-support-24740
