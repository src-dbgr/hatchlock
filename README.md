<p align="center">
  <img src="misc/logo.jpg" alt="Seed Perm PW Mgr" width="120">
</p>

<h1 align="center">Seed Perm PW Mgr</h1>

<p align="center">
  A local password manager that does not store your passwords.<br>
  One master passphrase. Strong random passwords. Nothing in the cloud.
</p>

<p align="center">
  <a href="https://github.com/src-dbgr/seed-perm-pw-mgr/actions/workflows/build.yml"><img src="https://github.com/src-dbgr/seed-perm-pw-mgr/actions/workflows/build.yml/badge.svg" alt="Build"></a>
  <img src="https://img.shields.io/badge/Java-25%20LTS-blue" alt="Java 25">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0-green" alt="GPL-3.0"></a>
</p>

<p align="center">
  <img src="misc/screenshot-vault.jpg" alt="The vault in the browser" width="760">
</p>

---

## What it is

Most password managers encrypt your passwords and store them. Seed Perm stores
**no passwords at all**. Each password is **derived** when you need it, from:

1. your **master passphrase**, which only you know, and
2. a **token** per account: random, non-secret data such as `spm1:AQAQAAAC…`.

The tokens, together with site, username and notes, live in an encrypted
**vault file** on your computer. You use the vault in the browser or on the
command line. Nothing is sent anywhere.

## Quick start

**You need:** Java 25, Maven and Node, plus about 1.5 GB of free memory while
unlocking. The easiest way to get the exact versions is
[mise](https://mise.jdx.dev). Tested on macOS; Linux and Windows are expected
to work.

```sh
git clone https://github.com/src-dbgr/seed-perm-pw-mgr.git
cd seed-perm-pw-mgr
mise install          # Java, Maven and Node as pinned in mise.toml
mvn clean verify      # build and test (without mise activated: mise x -- mvn clean verify)
./spm                 # opens the vault in your browser (Windows: spm.cmd)
```

The first time, you choose your master passphrase and the vault is created. To
call `spm` from anywhere, add the project folder to your `PATH`.

## How to use it

**1. Choose a strong master passphrase.** Everything depends on it. Take six
or more **randomly chosen** words, for example with dice and the
[EFF word list](https://www.eff.org/dice). Self-made sentences are much weaker
than they look. **There is no recovery:** if you forget the passphrase, your
passwords are gone.

**2. Move your accounts in, one at a time.** Seed Perm cannot store an
existing password; it only knows passwords it generated. For each account:

1. create an entry in Seed Perm (*New entry*),
2. log in to the website and change your password to the generated one.

**3. Daily use.** Open the vault, search, click *Copy*, paste. The vault
locks itself after 10 minutes without activity.

**4. Change a password** with *New password*. The old one stays under
*Previous passwords*, so you can still log in while you change it on the
website.

**Websites with password rules.** If a site limits the length or forbids
symbols, adjust *Length* and *Characters* when creating the entry (for
example 20 characters without symbols). The app shows the resulting strength
and warns below 128 bits.

## Optional: key file (second factor)

A key file is a second secret stored as a small file, for example on a USB
stick. **You decide** whether to use one:

| | Without key file | With key file |
|---|---|---|
| To open the vault | master passphrase | master passphrase **and** key file |
| Someone steals `vault.db` | can guess the master passphrase offline (each guess costs 1 GiB of memory) | **useless on its own:** without the key file not a single guess can be checked, regardless of the computing power |
| You lose the key file | – | the vault cannot be opened, so **keep a backup** |
| Your passwords | – | unchanged: turning the key file on or off never changes a password |

Turn it on when you create the vault, or later under **Security** in the
browser app (`spm keyfile on <file>` on the command line). Keep a backup: a
second USB stick, or print the key text (`spmk1:` and 48 characters). If the
app should find the key file by itself, start it with `--keyfile <file>`.

## Several vaults

You can keep several vaults, for example one for private and one for work
accounts. Each has its own master passphrase and optional key file.

- **Browser:** the vault name at the top opens the switcher. It lists all
  vaults and has **New vault…** at the bottom. Switching locks the current
  vault first.
- **Command line:** `spm vaults` lists them. Add `--vault <name>` to any
  command, for example `spm list --vault work` or `spm init --vault work`.

Every vault is one file `<name>.db` in `~/.seed-perm-pw-mgr/`; the first one
is called `vault`. A vault can be open in only one instance at a time, but the
browser app and the command line can use *different* vaults at the same time.

**One key file for several vaults** is fine. The vaults stay independent,
because each record key also depends on that vault's own key. The browser app
always creates a *new* key file. To reuse an existing one, use the command
line: `spm init --vault work --keyfile <file>` for a new vault, or
`spm keyfile on <file> --vault work` for an existing one.

## The vault in the browser

| Action | What happens |
|---|---|
| **New entry** | Site, username, URL and notes, plus length and character classes. A random password is generated. |
| **Copy / Show** | The password is derived on demand. Shown passwords hide again after 10 s, and the clipboard is cleared after 20 s. |
| **New password** | Replaces the password. The last five previous passwords stay available. |
| **Edit / Delete** | Changes site, username, URL and notes, or removes the entry. |
| **Import token** | Adds an `spm1:` token created with `spm token`. |
| **Security** | Shows whether a key file protects the vault; add, replace or remove it. |
| **Lock / Quit** | Lock wipes all keys from memory. Quit also stops the app. |

## The vault on the command line

The same vault in the terminal. It never touches the browser, so the master
passphrase and passwords stay inside the hardened JVM:

```sh
spm init                                  # create the vault (alternative to the browser)
spm add github.com --user octo-dev        # new entry with a generated password
spm list git                              # list entries matching "git"
spm get github                            # show the password (masked; --show for plain text)
spm rotate github                         # new password; the old one: spm get github --previous 0
spm rm github                             # delete the entry
```

`spm add` and `spm rotate` accept `--length <n>` and `--classes <luds>`
(**l**ower, **u**pper, **d**igits, **s**ymbols). Every command asks for the
master passphrase and locks the vault when it is done. `spm --help` lists all
commands and options.

With a key file:

```sh
spm keyfile new /Volumes/USB/vault.key     # create a key file (never overwrites)
spm keyfile on /Volumes/USB/vault.key      # protect the vault with it
spm get github --keyfile /Volumes/USB/vault.key
spm keyfile off --keyfile /Volumes/USB/vault.key
```

**One instance per vault:** while the browser app has a vault open, the `spm`
commands cannot use *that* vault (other vaults work). A second instance
refuses to open the vault instead of risking damage.

## Backup, new computer, sync

- **Back up `~/.seed-perm-pw-mgr/`** (one `.db` file per vault). Without a
  vault file its passwords cannot be restored, even with the master passphrase. The file is encrypted,
  so a backup on a USB stick or in the cloud is fine.
- **With a key file, back it up too, but separately from the vault**
  (otherwise a thief gets both).
- **New computer:** install Seed Perm, copy the `.db` files into
  `~/.seed-perm-pw-mgr/` (or start with `--vault <file>`) and open them with
  their master passphrases.
- **Several computers:** copying the file is fine, but use **one copy as the
  master** and copy it only while the app is closed. Changes made on two
  computers cannot be merged; the copy you write last wins.

## Without a vault: `spm token`

`spm token` generates passwords as tokens that you keep yourself, for example
on paper or in a text file. It shows the password of such a token, and it reads
tokens of the old version of this project. A stolen token gives no way to test
guesses of the master passphrase. The price: a mistyped master passphrase gives
a different password instead of an error.

**Old version (password + PIN):** read the old token with `spm token`, option
3. Then log in with the shown password, change it to a new one, and add the
account to the vault.

## How it works

```
              master passphrase
                     │
                     ▼
     Argon2id  (1 GiB memory, ~1.5 s)   ← makes every guess expensive
                     │
                     ▼
                 512-bit key ───────────┐
                                        ▼
  token (salt, seed, length, classes) → HKDF-SHA-512 → uniform encoding → password
```

- **Argon2id** (RFC 9106) turns the passphrase into a key. It is
  memory-hard: every guess costs 1 GiB of RAM, which makes attacks with GPUs
  and specialised hardware expensive.
- **HKDF-SHA-512** derives an independent password per token. Knowing one
  password reveals nothing about the others.
- **Rejection sampling** makes every password exactly uniformly random, and
  the strength shown in bits is exact.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="misc/architecture-dark.svg">
  <img src="misc/architecture-light.svg" alt="Architecture: browser and terminal are clients of the vault service in a hardened JVM; the crypto core derives passwords and record keys; vault.db stores only encrypted records" width="100%">
</picture>

Browser and terminal are two clients of the same vault service. Keys exist
only inside a hardened JVM, and the vault file holds nothing but encrypted
records, a tamper-evident manifest and public parameters. The reasoning behind
every choice is in **[DESIGN.md](DESIGN.md)**.

## Security

| Threat | Protection |
|---|---|
| Someone steals the vault file | Everything is encrypted. Each guess of the master passphrase costs one Argon2id run with 1 GiB of memory. With a key file, guessing is impossible without it. |
| Someone tampers with the vault file | Each entry is authenticated, and a manifest detects modified, rolled-back or deleted entries. |
| A malicious website while the app runs | The app listens only on `127.0.0.1`, needs a secret session token, checks `Host` and `Origin`, and uses a strict CSP. |
| Secrets lingering in memory | Secrets are never Java `String`s and are wiped after use. A non-moving garbage collector never copies them, and heap and core dumps are blocked. |
| Future quantum computers | There is no public-key cryptography; keys keep 256-bit security against Grover's algorithm. |

**Limits**, all documented in DESIGN.md:

- **A weak master passphrase falls** if someone steals the vault file and you
  use no key file. Argon2id only makes each guess expensive.
- **In the browser,** the master passphrase and shown passwords become
  JavaScript strings that cannot be wiped. The `spm` commands avoid the
  browser entirely.
- **No program protects against malware** already running on your computer.

## Development

```sh
mvn verify                    # Java + frontend, all tests
mvn verify -DskipFrontend     # Java only
npm --prefix web run dev      # frontend with a mock API → http://127.0.0.1:5173/#token=dev
python3 misc/architecture.py  # regenerate the architecture diagram
```

The tests include:
- the official vectors of RFC 9106 (Argon2id), RFC 5869 (HKDF) and RFC 4231
  (HMAC),
- known answers recomputed independently in Python,
- a chi-square test for uniformity,
- tampering and rollback attacks on the vault,
- the web server's security rules,
- frontend unit tests.

```
src/main/java/com/sam/key/
├── crypto/      Argon2id, HKDF, HMAC, secret handling
├── password/    character classes, policy with exact entropy, uniform encoding
├── token/       token model and versioned text format
├── vault/       encrypted SQLite vault, record encryption, manifest, file lock
├── web/         local HTTP server: request guard, API, static files
├── cli/         spm commands and token mode
└── legacy/      read-only support for the old token format
web/             React + TypeScript frontend (Vite)
docs/API.md      HTTP API between frontend and backend
DESIGN.md        security design and reasoning
```

## License

[GPL-3.0](LICENSE)
