<p align="center">
  <img src="packaging/icons/icon.svg" alt="Hatchlock" width="120">
</p>

<h1 align="center">Hatchlock</h1>

<p align="center">
  A local, hardened password manager.<br>
  One master passphrase. Strong random passwords. Nothing in the cloud.
</p>

<p align="center">
  <a href="https://github.com/src-dbgr/hatchlock/actions/workflows/build.yml"><img src="https://github.com/src-dbgr/hatchlock/actions/workflows/build.yml/badge.svg" alt="Build"></a>
  <img src="https://img.shields.io/badge/Java-25%20LTS-blue" alt="Java 25">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0-green" alt="GPL-3.0"></a>
</p>

<p align="center">
  <img src="misc/screenshot-vault.jpg" alt="The vault in the browser" width="760">
</p>

---

## What it is

Hatchlock keeps your logins in an encrypted **vault** on your computer. You
use it in the browser or on the command line, and nothing is ever sent
anywhere. An entry holds its password in one of two ways:

- **Generated:** the password is not stored at all. It is **derived** when you
  need it from the vault's key and a random, non-secret **token** (such as
  `spm1:AQAQAAAC…`; `spm1:` is the token format identifier from the original
  name and stays as it is). This is the default for new entries.
- **Saved:** an existing password you imported or typed in. It is stored
  encrypted in the vault, so you can move in from another password manager
  without changing every password first.

Your **master passphrase** (and, if you like, a **key file**) protects the
vault key. Without them the vault file is useless.

## Install

Download the file for your system from the
[latest release](https://github.com/src-dbgr/hatchlock/releases/latest).
Java is included, so nothing else is needed. Unlocking a vault needs about
1.5 GB of free memory.

**macOS** (Apple Silicon)

1. Open `hatchlock-…-macos-arm64.dmg` and drag **Hatchlock** into
   *Applications*.
2. The app is not signed by Apple, so macOS blocks the first start
   ("Apple could not verify …"):
   1. Click *Done*.
   2. Open *System Settings → Privacy & Security*, scroll down and click
      **Open Anyway** next to "Hatchlock".
   3. Confirm.

   This is needed only once.
3. Command line: `sudo ln -s "/Applications/Hatchlock.app/Contents/MacOS/hatch" /usr/local/bin/hatch`

**Windows** (64-bit)

1. Run `hatchlock-…-windows-x64.msi`. SmartScreen may warn because the
   installer is not signed. Click **More info → Run anyway**.
2. The installer works for your user only (no administrator rights) and
   installs to `%LOCALAPPDATA%\Hatchlock`.
3. Command line: `"%LOCALAPPDATA%\Hatchlock\hatch.exe"`. You can also add the
   folder to your `PATH`.

**Linux** (x64)

1. On Debian/Ubuntu: `sudo apt install ./hatchlock-…-linux-x64.deb`, then
   `sudo ln -s /opt/hatchlock/bin/hatch /usr/local/bin/hatch`.
2. On other distributions, unpack `hatchlock-…-linux-x64.tar.gz` and run
   `"Hatchlock/bin/hatch"`.

`SHA256SUMS.txt` in the release lets you verify the download, and each file has
a signed build provenance attestation
(`gh attestation verify <file> --repo src-dbgr/hatchlock`). Your vaults live
in `~/.hatchlock/` (Windows: `%USERPROFILE%\.hatchlock\`), so
updating or uninstalling the app never touches them. Vaults from before the
rename keep working from the old folder `~/.seed-perm-pw-mgr/`, which is used
as long as there is no folder `~/.hatchlock/`; to switch, quit the app and
rename the folder to `.hatchlock`. Once both exist, `hatch vaults` points to the
old one. The full instructions are
in [docs/RELEASING.md](docs/RELEASING.md#install-text-for-the-readme).

<details>
<summary><b>Build from source</b> (Java 25, Maven, Node via <a href="https://mise.jdx.dev">mise</a>)</summary>

```sh
git clone https://github.com/src-dbgr/hatchlock.git
cd hatchlock
mise install          # Java, Maven and Node as pinned in mise.toml
mvn clean verify      # build and test (without mise activated: mise x -- mvn clean verify)
./hatch               # opens the vault in your browser (Windows: hatch.cmd)
```

</details>

## How to use it

**1. Choose a strong master passphrase.** Everything depends on it. Take six
or more **randomly chosen** words, for example with dice and the
[EFF word list](https://www.eff.org/dice). Self-made sentences are much weaker
than they look. You can change it later, but **there is no recovery:** if you
forget it, the vault cannot be opened.

**2. Move your accounts in.**
- **From another password manager:** export a CSV there and choose
  *Import → Import from CSV…*. Bitwarden, 1Password, Chrome/Edge/Brave and
  Firefox exports are recognised; you see a preview before anything is saved.
  Afterwards delete the CSV, because it contains your passwords in plain text.
- **By hand:** *New entry*, either with a new generated password (then change
  it on the website) or with *Save an existing password*.

**3. Daily use.** Open the vault, search, click *Copy*, paste. While you use
the tab (scrolling, typing, moving the mouse) the vault stays unlocked; after
10 minutes without activity it locks itself. Closing the tab is safe: starting
Hatchlock again while it runs just opens the browser at the running app.

**4. Upgrade weak or old passwords** with *New password*. The entry then has a
generated password, also if it had a saved one before. The previous password
stays under *Previous passwords*, so you can still log in while you change it
on the website.

**Websites with password rules.** If a site limits the length or forbids
symbols, adjust *Length* and *Characters* (for example 20 characters without
symbols). The app shows the resulting strength and warns below 128 bits.

## The vault in the browser

| Action | What happens |
|---|---|
| **New entry** | Site, username, URL and notes. Either a generated password (length and character classes adjustable) or an existing one. |
| **Copy / Show** | Shown passwords hide again after 10 s, and the clipboard is cleared after 20 s. |
| **New password** | A new generated password; a saved password becomes a generated one. The last five previous passwords stay available. |
| **Change password** | For saved entries: type in a new existing password. |
| **Edit / Delete** | Changes site, username, URL and notes, or removes the entry. |
| **Import** | From a CSV export of another password manager, or an `spm1:` token. |
| **Security** | Change the master passphrase; add, replace or remove the key file (each asks for the master passphrase). No password changes. |
| **Vault ▾** | Switch vaults or create a new one. *Manage vaults…* renames, backs up or deletes (moves to the trash) a vault. |
| **Lock / Quit** | Lock wipes all keys from memory. Quit also stops the app. |

## The vault on the command line

The same vaults in the terminal. The command line never touches the browser,
so the master passphrase and passwords stay inside the hardened JVM:

```sh
hatch init                                  # create the vault (alternative to the browser)
hatch add github.com --user octo-dev        # new entry with a generated password
hatch add bank.example --user jane --stored # new entry with a saved password (one you type in)
hatch list git jane                         # list entries matching "git" and "jane"
hatch get github                            # show the password (masked; --show for plain text)
hatch get github --copy                     # copy it; the clipboard is cleared after 20 s
hatch rotate github                         # new password; the old one: hatch get github --previous 1
hatch import-csv export.csv --dry-run       # preview an import from another manager
hatch master                                # change the master passphrase
```

Every command asks for the master passphrase once and locks the vault when it
is done. `hatch --help` lists all commands, including key files (`hatch keyfile`),
several vaults (`hatch vaults`) and the export (`hatch export-csv`);
`hatch <command> --help` shows the details of one, `hatch --version` the version.
An option a command does not use is an error, not ignored.

- **Same account twice:** if the vault already has an entry with the same site
  and username, `hatch add` warns and asks; `--yes` adds it without asking.
- **Previous passwords** are numbered as in the browser: `--previous 1` is the
  most recent one.
- **`--copy`** uses the system's clipboard tool (`pbcopy` on macOS, `clip.exe`
  on Windows, `wl-copy`, `xclip` or `xsel` on Linux) and passes the password
  through its input, never on its command line. The command waits 20 s and
  then clears the clipboard, unless you copied something else meanwhile
  (Ctrl+C clears it right away). Clipboard managers and the clipboard history
  of your desktop (Windows: Win+V) may keep their own copy, which `hatch` cannot
  clear.
- **`hatch keyfile new <file>`** needs no vault, so you can create the key file
  before `hatch init --keyfile <file>`.

**One instance per vault:** while the browser app has a vault open, the `hatch`
commands cannot use *that* vault (other vaults work). A second instance
refuses to open the vault instead of risking damage.

## Optional: key file (second factor)

A key file is a second secret stored as a small file, for example on a USB
stick. **You decide** whether to use one:

| | Without key file | With key file |
|---|---|---|
| To open the vault | master passphrase | master passphrase **and** key file |
| Someone steals the vault file | can guess the master passphrase offline (each guess costs 1 GiB of memory) | **useless on its own:** without the key file not a single guess can be checked, regardless of the computing power (\*) |
| You lose the key file | – | the vault cannot be opened, so **keep a backup** |
| Your passwords | – | unchanged: turning the key file on or off never changes a password |

(\*) This holds for the vault file from the moment it is protected. Copies and
backups made *before* you added the key file still open with the master
passphrase alone, and the key inside them also opens the current vault. If
such a copy may be in the wrong hands, create a new vault with a key file and
move your entries there.

Turn it on when you create the vault, or later under **Security** in the
browser app (`hatch keyfile on <file>` on the command line). Adding, replacing or
removing the key file asks for the master passphrase, so nobody at an unlocked,
unattended screen can change how the vault is opened. Keep a backup: a
second USB stick, or print the key text (`spmk1:` and 48 characters). If the
app should find the key file by itself, start it with `--keyfile <file>`.

**One key file for several vaults** is fine; the vaults stay independent. The
browser app always creates a *new* key file. To reuse an existing one, use
`hatch init --vault work --keyfile <file>` or `hatch keyfile on <file> --vault work`.

## Several vaults

You can keep several vaults, for example one for private and one for work
accounts. Each has its own master passphrase and optional key file. Each is one
file `<name>.db` in `~/.hatchlock/`; the first one is called `vault`.

- **Browser:** the vault name at the top opens the switcher, where you switch
  vaults and create new ones. *Manage vaults…* in it renames, backs up and
  deletes vaults. Deleted vaults go to the `.trash` folder; to restore one,
  move it back.
- **Command line:** `hatch vaults` lists them, and `--vault <name>` selects one
  for any command (`hatch list --vault work`).

## Backup, new computer, export

- **Back up regularly:** *Vault ▾ → Manage vaults… → Back up* or `hatch vaults backup <name>`
  writes a consistent copy into `~/.hatchlock/backups/`. Copy the
  backups somewhere safe. They are encrypted, so a USB stick or a cloud folder
  is fine. Without a vault file its passwords cannot be restored.
- **With a key file, back it up too, but separately from the vault**
  (otherwise a thief gets both).
- **New computer:** install Hatchlock, copy the `.db` files into
  `~/.hatchlock/` and open them with their master passphrases.
- **Several computers:** copying the file works, but keep **one copy as the
  main one** and copy it only while the app is closed. Changes made on two
  computers cannot be merged; the copy you write last wins.
- **Leaving Hatchlock:** `hatch export-csv <file>` writes all entries with their
  passwords in plain text, in Bitwarden's CSV format. The file is readable only
  by you. Import it elsewhere, then delete it. It is meant for password
  managers, not for opening in a spreadsheet.

## Without a vault: `hatch token`

`hatch token` generates passwords as tokens you keep yourself, for example on
paper. Such a token plus the master passphrase gives the password on any
machine, and a stolen token gives no way to test guesses of the master
passphrase. The price: a mistyped master passphrase gives a different password
instead of an error. It also reads tokens of the very first version of this
project (password + PIN) for migration.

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
- That key only **unwraps** a random 512-bit data key. Changing the master
  passphrase or the key file re-wraps the data key, so no password changes.
- **HKDF-SHA-512** derives an independent password per token. Knowing one
  password reveals nothing about the others. **Rejection sampling** makes
  every generated password exactly uniformly random.
- Entries and saved passwords are encrypted and authenticated
  (encrypt-then-MAC with HMAC-SHA-512). A manifest detects modified,
  rolled-back or deleted records.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="misc/architecture-dark.svg">
  <img src="misc/architecture-light.svg" alt="Architecture: browser and terminal are clients of the vault service in a hardened JVM; the crypto core derives passwords and record keys; vault.db stores only encrypted records" width="100%">
</picture>

The reasoning behind every choice is in **[DESIGN.md](DESIGN.md)**.

## Security

| Threat | Protection |
|---|---|
| Someone steals the vault file | Everything is encrypted, saved passwords included. Each guess of the master passphrase costs one Argon2id run with 1 GiB of memory. With a key file, guessing is impossible without it. |
| Someone tampers with the vault file | Each record is authenticated, and a manifest detects modified, rolled-back or deleted records. |
| A malicious website while the app runs | The app listens only on `127.0.0.1`, needs a secret session token, checks `Host` and `Origin`, and uses a strict CSP. |
| Secrets lingering in memory | Secrets are never Java `String`s and are wiped after use. A non-moving garbage collector never copies them, and heap and core dumps are blocked. |
| Future quantum computers | There is no public-key cryptography, nothing that Shor's algorithm breaks. Every random key keeps at least 128 bits against Grover's algorithm; keys derived from the master passphrase are as strong as the passphrase (see [Post-quantum status](#post-quantum-status)). |

**Limits**, all documented in DESIGN.md:

- **A weak master passphrase falls** if someone steals the vault file and you
  use no key file. Argon2id only makes each guess expensive.
- **Changing the master passphrase does not protect old copies** of the vault
  file: they still open with the old passphrase. Delete old backups if the
  old passphrase may be known.
- **In the browser,** the master passphrase and shown passwords become
  JavaScript strings that cannot be wiped. The `hatch` commands avoid the
  browser entirely.
- **No program protects against malware** already running on your computer.
- **Not yet independently audited** by a third party. The packages are not
  code-signed. Installers are built for macOS (Apple Silicon), Windows and
  Linux, and CI tests all three; day-to-day use so far has been on macOS.

### Post-quantum status

In December 2026 the U.S. government and nine large technology companies called for
a fast move to post-quantum cryptography. That move replaces public-key cryptography
(RSA, Diffie-Hellman, elliptic curves), which a large quantum computer breaks.
Hatchlock uses none of it and needs no migration for it. Vaults, tokens, passwords and
key files stay valid. The vault relies only on symmetric primitives and hash functions,
and Hatchlock sends no secret over a network. The master passphrase stays the weakest
link, as before. The full assessment, with the list of algorithms, is in
[SECURITY.md](SECURITY.md#post-quantum-cryptography).

### Cryptographic status (5 December 2026)

On 5 December 2026, no practical attack had been published on any algorithm in
Hatchlock's code, as Hatchlock uses it:

- **Vault, passwords, key file:** Argon2id, HKDF-SHA-512, HMAC-SHA-512 and SHA-512.
- **Handover to a running app:** HMAC-SHA-256. **Randomness:** Hash_DRBG with SHA-256
  (NIST SP 800-90A), seeded by the operating system; it produces every key, salt, nonce
  and session token. Truncated SHA-256 checksums in tokens and key files only catch
  typos.
- **Only to read tokens of earlier versions:** PBKDF2-HMAC-SHA-256 (210 000 iterations)
  and AES-256-GCM, for decryption only. Such a token is only as strong as the password
  it was created with: unlike Argon2id, PBKDF2 is cheap to attack with graphics cards.
  The old format also uses SHA3-512 and Mersenne Twister, which is not a cryptographic
  generator, to undo an obfuscation step; neither protects anything.

None of these is public-key cryptography. Only the downloads rely on it: GitHub's HTTPS
and the Sigstore signatures of the release files (see
[SECURITY.md](SECURITY.md#post-quantum-cryptography)).

On the same day, Anthropic and OpenAI reported weaknesses in the mathematics of some of
the cryptography that protects the internet. Their statement names no algorithm, says
nothing either way about symmetric ciphers and hash functions, and gives no date for
details. That no attack has been published therefore does not show that these findings
leave Hatchlock's algorithms untouched. If details are published, this section will be
updated; if they affect an algorithm used here, we will publish an advisory and a fix.

Vault records are not encrypted with a standard scheme such as AES-GCM, but with a
construction of Hatchlock's own: a keystream from HKDF-SHA-512 and an HMAC-SHA-512 tag
(encrypt-then-MAC), with new keys for every record ([DESIGN.md](DESIGN.md), section 9.2).
Its security argument rests on standard results (HMAC as a pseudorandom function,
Bellare and Namprempre on encrypt-then-MAC), but no cryptographer has checked it.

This assessment is based on published research and on reviews of the source code by AI
models during development. No human cryptographer or security firm has reviewed the code
or this assessment. It does not cover a weak master passphrase, malware on the computer,
or the limits listed above.

## Development

```sh
mvn verify                    # Java + frontend, all tests
mvn verify -DskipFrontend     # Java only
npm --prefix web run dev      # frontend with a mock API → http://127.0.0.1:5173/#token=dev
java packaging/Package.java   # native installer for this OS → target/dist
python3 misc/architecture.py  # regenerate the architecture diagram
```

Pull request titles are Conventional Commits and are squash-merged; Release Please turns
them into versions, release notes and a release pull request, and merging that builds the
installers in CI. See [CONTRIBUTING.md](CONTRIBUTING.md) and
[docs/RELEASING.md](docs/RELEASING.md). Report vulnerabilities privately, see
[SECURITY.md](SECURITY.md). The tests include:
- the official vectors of RFC 9106 (Argon2id), RFC 5869 (HKDF) and RFC 4231
  (HMAC),
- known answers recomputed independently in Python,
- a chi-square test for uniformity,
- migration from older vault formats,
- tampering and rollback attacks on the vault,
- the web server's security rules,
- the CSV parsers,
- frontend unit tests.

```
src/main/java/app/hatchlock/
├── crypto/      Argon2id, HKDF, HMAC, key file, secret handling
├── password/    character classes, policy with exact entropy, uniform encoding
├── token/       token model and versioned text format
├── vault/       encrypted SQLite vault: data key, records, manifest, vaults, file lock
├── importer/    CSV import (Bitwarden, 1Password, Chrome, Firefox) and export
├── web/         local HTTP server: request guard, API, static files
├── cli/         hatch commands and token mode
└── legacy/      read-only support for the very first token format
web/             React + TypeScript frontend (Vite)
packaging/       native installers (jpackage) and app icons
docs/API.md      HTTP API between frontend and backend
DESIGN.md        security design and reasoning
```

## License

[GPL-3.0](LICENSE)
