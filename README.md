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

## Why

Most password managers encrypt your passwords and store them somewhere. Seed
Perm stores **no passwords at all**. Every password is **derived** when you
need it, from two things:

1. your **master passphrase**, which only you know, and
2. a **token** per website: random, public data such as
   `spm1:AQAQAAAC…`.

Without the master passphrase, a token is worthless. Without the token, the
master passphrase alone gives no website password. There is nothing to sync,
no server to trust, and no password database that could leak.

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
  memory-hard: each guess costs 1 GiB of RAM, which makes attacks with GPUs
  and specialised hardware expensive.
- **HKDF-SHA-512** derives an independent password per token. Knowing one
  password reveals nothing about the others.
- **Rejection sampling** makes every password exactly uniformly random. The
  strength shown in bits is computed exactly, not estimated.

The full construction, with the reasoning behind every choice, is in
**[DESIGN.md](DESIGN.md)**.

## Features

- **Vault in the browser:** entries with site, username, URL and notes;
  search; copy or show passwords; rotate passwords with history; import
  tokens. Light and dark theme.
- **Encrypted vault file** (SQLite). Every entry is authenticated and
  encrypted, and a manifest detects tampering such as rolled-back or deleted
  entries.
- **Command line tool** for generating and restoring passwords without a
  vault.
- **Post-quantum:** no public-key cryptography. 512-bit keys keep 256 bits of
  security against Grover's algorithm.
- **Hardened memory handling:**
  - secrets are never Java `String`s,
  - they are wiped after use,
  - a non-moving garbage collector means they are never copied,
  - no heap dumps or core dumps.
- **Local only:** the app listens on `127.0.0.1` and is protected against
  CSRF, DNS rebinding, cross-origin access and clickjacking.
- **Auto-lock** after 10 minutes. Shown passwords hide after 10 s, and the
  clipboard is cleared after 20 s.

## Quick start

Requirements: Java 25, Maven and Node. The easiest way is
[mise](https://mise.jdx.dev), which installs the exact versions from
`mise.toml`:

```sh
git clone https://github.com/src-dbgr/seed-perm-pw-mgr.git
cd seed-perm-pw-mgr
mise install
mvn clean verify      # builds backend + frontend and runs all tests
./run.sh              # Windows: run.bat
```

Your browser opens. The first time, choose a master passphrase and create the
vault. That's it.

## Using the vault

| Action | What happens |
|---|---|
| **New entry** | Enter site, username, URL and notes, and choose length and character classes. A random password is generated. |
| **Copy / Show** | The password is derived on demand. Shown passwords hide again after 10 s, and the clipboard is cleared after 20 s. |
| **New password** | Replaces the password. The previous five stay available while you change it on the website. |
| **Import token** | Takes over an `spm1:` token created with the command line tool. |
| **Lock / Quit** | Wipes all keys from memory. Quit also stops the app. |

The vault is stored in `~/.seed-perm-pw-mgr/vault.db`. **Back this file up.**
Without it (or the tokens it contains), the passwords cannot be restored.

Options: `--vault <file>` uses another vault file, `--no-browser` prints the
address instead of opening the browser, and `--help` lists all options.

## Command line tool

Without a vault, entirely in the terminal:

```sh
java -jar target/seed-perm-pw-mgr.jar --cli
```

```
1  Generate new passwords
2  Show the password of a token
3  Show the password of a legacy token (old format, for migration)
```

You get a token and a password. Keep the token anywhere: it is not secret.
Token plus master passphrase give the password back, on any machine.

## Security at a glance

| Protected against | How |
|---|---|
| Someone steals your tokens | Tokens contain no secret, and every guess of the master passphrase looks equally valid, so there is no way to check guesses offline. |
| Someone steals your vault file | The contents are encrypted, and every guess costs one Argon2id run with 1 GiB of memory. |
| Someone tampers with the vault file | Records are authenticated and bound to their entry, and a manifest detects rolled-back or deleted entries. |
| Malicious websites while the app runs | Session token in a header (not a cookie), strict `Host`/`Origin` checks, no CORS, strict CSP. |
| Secrets lingering in memory | No `String`s, wiped buffers, a non-moving GC, no heap dumps. |
| Future quantum computers | No public-key cryptography; 256-bit security remains for keys. |

**Know the limits.** These are documented honestly in DESIGN.md:

- **The master passphrase is everything.** Use six or more randomly chosen
  words, for example picked with dice from the
  [EFF word list](https://www.eff.org/dice).
- **A stolen vault file allows offline guessing** of the master passphrase.
  Each guess is expensive, but a weak passphrase will fall. Tokens kept
  outside the vault do not have this weakness.
- **In the browser,** the passphrase and shown passwords become JavaScript
  strings that cannot be wiped. For the fully hardened path use `--cli`.
- **Nothing protects against malware** already running on your computer.

## Migrating from the old version

Tokens created by earlier versions (password + PIN) can still be read with
`--cli`, option 3. Log in with the shown password, change it to a newly
generated one, and keep the new token.

## Development

```sh
mvn verify                    # everything: Java + frontend, all tests
mvn verify -DskipFrontend     # Java only
npm --prefix web run dev      # frontend with a mock API → http://127.0.0.1:5173/#token=dev
```

Tests include:
- the official test vectors of RFC 9106 (Argon2id), RFC 5869 (HKDF) and
  RFC 4231 (HMAC),
- known answers recomputed independently in Python,
- a chi-square test for uniformity,
- tampering and rollback attacks on the vault,
- the security rules of the local web server (DNS rebinding, CSRF, path
  traversal, slow clients),
- frontend unit tests (vitest).

```
src/main/java/com/sam/key/
├── crypto/      Argon2id, HKDF, HMAC, secret handling
├── password/    character classes, policy with exact entropy, uniform encoding
├── token/       token model and versioned text format
├── vault/       encrypted SQLite vault, record encryption, manifest
├── web/         local HTTP server: request guard, API, static files
├── cli/         command line dialogs
└── legacy/      read-only support for the old token format
web/             React + TypeScript frontend (Vite)
docs/API.md      HTTP API between frontend and backend
DESIGN.md        security design and reasoning
```

## License

[GPL-3.0](LICENSE)
