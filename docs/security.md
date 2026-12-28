# How it works and security

How Hatchlock derives and protects your passwords, what it protects against, and its limits.

## How it works

```
  master passphrase (+ key file)
          │
          ▼
  Argon2id (1 GiB memory, ~1.5 s)        ← makes every guess expensive
          │
          ▼
  unwraps the vault's random data key ──┬─→ HKDF-SHA-512 + token → uniform encoding → generated password
                                        └─→ record key → encrypted entries and saved passwords
```

- **Argon2id** (RFC 9106) turns the passphrase into a key. It is
  memory-hard: every guess costs 1 GiB of RAM, which makes attacks with GPUs
  and specialised hardware expensive.
- That key only **unwraps** a random 512-bit data key (from a "key slot"; the vault keeps
  nothing derived from the passphrase once it is open). Changing the master passphrase or the
  key file writes a new slot for the same data key, so no password changes. A **passkey** is another
  such slot: the 256-bit value it computes (WebAuthn PRF) unwraps the same data key. The file format is
  specified in [vault-format-7.md](vault-format-7.md).
- **HKDF-SHA-512** derives an independent password per token. Knowing one
  password reveals nothing about the others. **Rejection sampling** makes
  every generated password exactly uniformly random.
- Entries, saved passwords, hidden values and attachments are encrypted and authenticated
  (encrypt-then-MAC with HMAC-SHA-512). A manifest detects modified,
  rolled-back or deleted records.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../misc/architecture-dark.svg">
  <img src="../misc/architecture-light.svg" alt="Architecture: browser and terminal are clients of the vault service in a hardened JVM; the crypto core derives passwords and record keys; vault.db stores only encrypted records" width="100%">
</picture>

The reasoning behind every choice is in **[DESIGN.md](../DESIGN.md)**.

## What it protects against

| Threat | Protection |
|---|---|
| Someone steals the vault file | Everything is encrypted, saved passwords included. Each guess of the master passphrase costs one Argon2id run with 1 GiB of memory. With a key file, guessing is impossible without it. |
| Someone tampers with the vault file | Each record is authenticated, and a manifest detects modified, rolled-back or deleted records. |
| You forget the master passphrase | The recovery code (256 random bits, kept on paper offline) sets a new master. It opens nothing else, and the file holds only its salt; guessing it is out of reach. Whoever has the code and a copy of the file has the vault: keep the sheet like a house key. |
| Someone sees or records you typing the master passphrase | Unlock with a passkey instead: nothing is typed, and its secret stays in the device or security key. A vault can do without a master passphrase altogether; then a stolen vault file leaves nothing to guess. |
| A malicious website while the app runs | The app is served at `http://localhost` and listens only on the computer's own addresses, `127.0.0.1` and `::1`, both on the same port so that no other program can take one of them. It needs a secret session token, accepts only `Host: localhost:<port>` and its own `Origin`, and uses a strict CSP. |
| An unattended computer | The vault locks after 5 minutes without activity, and on wake from sleep. The session token is kept in a private local folder, never in the (possibly synced) vault folder. |
| Secrets lingering in memory | Secrets are never Java `String`s and are wiped after use. A non-moving garbage collector never copies them, and heap and core dumps are blocked: besides the JVM's own options, every process that may hold a key (the app, `hatch`, the browser relay) turns core dumps off for itself at start, on Linux (`prctl(PR_SET_DUMPABLE, 0)`, which also keeps other programs of your user from reading its memory through `ptrace` or `/proc`, and `RLIMIT_CORE` 0) and macOS (`RLIMIT_CORE` 0). Programs it starts inherit the limit: on Linux, a browser the app starts because none was running writes no core dumps either until you restart it. If that fails, it says so in one line on standard error and keeps running. Java option variables (`JAVA_TOOL_OPTIONS`, `_JAVA_OPTIONS`, `JDK_JAVA_OPTIONS`) cannot undo this: the app and `hatch` start their hardened JVM without them or check the options actually in effect, and refuse to start if attach, heap dumps, core dumps, an agent or other loaded code got through; the browser relay makes the same check on its own options and ends without connecting (see [the command line](cli.md#java-option-variables)). |
| Future quantum computers | The vault file contains no public-key cryptography, nothing that Shor's algorithm breaks (the device slot of the native apps uses a hybrid key agreement, P-256 and ML-KEM-768, on the device only, so its post-quantum strength rests on ML-KEM-768). Every random key of the vault keeps at least 128 bits against Grover's algorithm (an encrypted export's 128-bit file key keeps about 64, as in the age format); keys derived from the master passphrase keep about half of its bits against Grover, and each guess still costs a full Argon2id run (see [Post-quantum status](#post-quantum-status)). |

## Limits

Details are in [DESIGN.md](../DESIGN.md) and [SECURITY.md](../SECURITY.md).

- **A weak master passphrase falls** if someone steals the vault file and you
  use no key file. Argon2id only makes each guess expensive.
- **A passkey is as strong as the device that holds it.** Most devices accept their
  password or PIN instead of a fingerprint or face. Whoever can unlock the device (or
  has the security key and its PIN) and has a copy of your vault file can open the vault,
  and at an unlocked vault can also confirm an export or change how it opens. A synchronised passkey is as
  safe as the account that synchronises it; if the vault file lies in the same account, that
  account alone is enough. A passkey does not make a weak master passphrase safe: the vault is
  as strong as its weakest way in.
- **Every local web app can ask for passkeys of `localhost`.** The browser's prompt does not name
  the app. Hatchlock asks only after you click; cancel a prompt you did not expect. What another
  local app could learn opens nothing without the vault file.
- **An encrypted export is only as strong as its export passphrase:** whoever
  has the file can guess it offline (each guess costs scrypt with 1 GiB). A key
  file does not protect exports.
- **Changing the master passphrase does not protect old copies** of the vault
  file: they still open with the old passphrase. The same holds for a removed passkey. Delete old backups if the
  old passphrase may be known. A **re-key** (*Security → Something leaked?*)
  gives the vault a new key, so that old copies no longer open it; the copies
  themselves still open, and their passwords stay valid at the sites until you
  change them there (the rotation list guides you).
- **In the browser,** the master passphrase and shown passwords become
  JavaScript strings that cannot be wiped. The `hatch` commands avoid the
  browser entirely.
- **The vault locks on wake, not before sleep:** while the computer sleeps, its
  keys are still in memory (on disk during hibernation, where only full-disk
  encryption such as FileVault, BitLocker or LUKS protects them).
- **On Windows, other programs of your user can read the app's memory** while it
  runs, and crash dumps are up to Windows Error Reporting: Hatchlock turns off the
  JVM's own crash dump, but writes no lasting Windows setting to exclude itself
  from dumps an administrator has configured.
- **Safari with a proxy auto-configuration (PAC) file** may send the app's local
  traffic through the proxy: the macOS network stack, which Safari uses, applies
  the PAC script even to `localhost`. The proxy then sees the session token and
  everything the app sends to the browser, passwords included. Use no PAC file
  that sends local addresses to a proxy (its script returns `DIRECT` for them), or
  use Chrome or Firefox for the app.
- **Other programs on `localhost`.** Every local web app shares the name
  `localhost` (and so the passkeys' RP ID, above). Another program cannot read
  Hatchlock's tab or call its API (other origin, no token), but once Hatchlock has
  quit, a program could take its old address. An open tab therefore has the app
  prove that it knows the tab's session token before it sends the token or
  anything secret, and again whenever you return to the tab; a program that is not
  Hatchlock cannot, and the tab then sends it nothing, says that Hatchlock has
  stopped and empties itself. The old tab never reloads by itself either.
  Reloading by hand a tab that shows "Hatchlock has stopped" could show that
  program's page, so close it instead.
- **No program protects against malware** already running on your computer.
- **Not yet independently audited.** Besides the author's own, reviews so far
  were done by AI models during development; no human cryptographer or security firm has audited the
  code. The packages are not code-signed. Installers are built for macOS
  (Apple Silicon), Windows and Linux, and CI tests all three; day-to-day use so
  far has been on macOS.

## Post-quantum status

The vault, the passwords and the key file use no public-key cryptography (the device slot of
the native apps uses a hybrid post-quantum key agreement on the device only), so the move to
post-quantum cryptography requires no change to it: vaults, tokens, passwords and key files stay valid. The algorithms, their strength against quantum computers and the date of the last
review are in [SECURITY.md](../SECURITY.md#cryptography).
