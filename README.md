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

Hatchlock keeps your logins in an encrypted **vault** on your computer. You use it in the
browser or on the command line, and nothing is ever sent anywhere. A login holds its password
in one of two ways:

- **Generated:** the password is not stored at all. It is **derived** when you need it from the
  vault's key and a random, non-secret **token** (such as `spm1:AQAQAAAC…`; `spm1:` is the
  token format identifier from the original name and stays as it is). This is the default for
  new entries.
- **Saved:** an existing password you imported or typed in, stored encrypted in the vault, so
  you can move in from another password manager without changing every password first.

Your **master passphrase** (and, if you like, a **key file**) protects the vault key. Without
them the vault file is useless.

## Features

- **Browser and command line:** the vault in a local browser app, or `hatch` in the terminal.
- **More than logins:** notes, cards, identities and other entries with their fields, one-time codes (TOTP), small attachments, tags, favourites and expiry dates.
- **Import** from Bitwarden (JSON, also encrypted), Proton Pass (ZIP, also PGP-encrypted), 1Password (1PUX, with attachments), KeePass and KeePassXC (the .kdbx database itself, KDBX 4, with a password and/or key file and attachments), Apple Passwords/Safari, Chrome/Edge/Brave and Firefox.
- **Password health:** weak, shared and year-old passwords, possible duplicate logins, and an offline check against the Pwned Passwords list.
- **Recovery code** on paper for a forgotten master passphrase, and an optional **key file** as a second factor.
- **Re-key** when something leaked: a new vault key in one step, every password unchanged, then a checklist of the passwords to change at their sites.
- **Several vaults**, each with its own master passphrase; backups and encrypted exports.
- **No network:** no account, no cloud, no update checks; the app listens only on `127.0.0.1`.

## Install

Download the file for your system from the [latest release](https://github.com/src-dbgr/hatchlock/releases/latest) (under *Assets*). Java is included, so nothing else is needed.

| System | File |
|---|---|
| macOS, Apple Silicon (M1 or newer) | `hatchlock-<version>-macos-arm64.dmg` |
| Windows, 64-bit | `hatchlock-<version>-windows-x64.msi` (installer) or `hatchlock-<version>-windows-x64.zip` (no installation) |
| Linux x64, Debian/Ubuntu | `hatchlock-<version>-linux-x64.deb` |
| Linux x64, other distributions | `hatchlock-<version>-linux-x64.tar.gz` |
| Any system with Java 25 | `hatchlock-<version>.jar` (start it with `java -jar`) |

Hatchlock is **not code-signed**, so macOS and Windows warn the first time you start it. This is expected; the [install guide](docs/install.md) shows the steps for each system:

- **macOS:** drag the app to *Applications*, then *System Settings → Privacy & Security → Open Anyway* ([steps](docs/install.md#macos)).
- **Windows:** run the `.msi`; at "Windows protected your PC" choose *More info → Run anyway* ([steps](docs/install.md#windows)).
- **Linux:** `sudo apt install ./hatchlock-<version>-linux-x64.deb`, or unpack the `.tar.gz` ([steps](docs/install.md#linux)).

To check a download, see [Verify the download](docs/install.md#verify-the-download-optional); to update, see [Update](docs/install.md#update).

## Quick start

1. **Start Hatchlock.** It opens your vault in the browser.
2. **Create the vault** with a strong master passphrase (*Suggest a passphrase* gives six random words) and **write the recovery code on paper**; it is the only way back in if you forget the master passphrase.
3. **Move your accounts in:** *Import / Export → Import from a file…* with an export of your old password manager, then delete that export.
4. **Daily use:** search, click *Copy*, paste. The vault locks itself after 5 minutes without activity.
5. **Back up** now and then: *Vault ▾ → Manage vaults… → Back up*.

The [user guide](docs/user-guide.md) explains every step in detail.

## Documentation

- [Install and update](docs/install.md): per system, verifying a download, building from source and updating.
- [User guide](docs/user-guide.md): master passphrase, recovery code, import, the vault in the browser, leaked-password check, key file, several vaults.
- [Command line](docs/cli.md): the `hatch` commands, exit codes and `hatch token`.
- [Backup, new computer, export](docs/backup.md).
- [How it works and security](docs/security.md): the construction, threats, limits and post-quantum status.
- [DESIGN.md](DESIGN.md): the security design and the reasoning behind every choice.
- [SECURITY.md](SECURITY.md): reporting vulnerabilities, the cryptography and its review.
- [Accessibility](docs/accessibility.md): the WCAG 2.2 AA audit of the web app and how the tests keep it.
- [Vault file format](docs/vault-format-7.md), [HTTP API](docs/API.md), [Releasing](docs/RELEASING.md), [Contributing](CONTRIBUTING.md), [Changelog](CHANGELOG.md).

## Security in brief

- **Argon2id** with 1 GiB of memory makes every guess of the master passphrase expensive; with a key file a stolen vault file alone is useless.
- Everything in the vault is encrypted and authenticated; a manifest detects modified, rolled-back or deleted records.
- The browser app listens only on `127.0.0.1`, needs a secret session token and uses a strict CSP. Secrets are wiped from memory after use.
- No public-key cryptography, so nothing that a quantum computer's Shor's algorithm breaks.
- **Not yet independently audited.** No program protects against malware already running on your computer.

Details and all limits: [How it works and security](docs/security.md). Report vulnerabilities privately, see [SECURITY.md](SECURITY.md).

## Development

```sh
mvn verify                    # Java + frontend, all tests
mvn verify -DskipFrontend     # Java only
npm --prefix web run dev      # frontend with a mock API → http://127.0.0.1:5173/#token=dev
java packaging/Package.java   # native app image for this OS → target/jpackage/image (installers: CI only)
```

Tool versions are pinned in `mise.toml`. Conventions, the test suite and the source layout are in [CONTRIBUTING.md](CONTRIBUTING.md), the security design in [DESIGN.md](DESIGN.md).

## License

[GPL-3.0](LICENSE). Third-party material is listed in [NOTICE](NOTICE), with
the full license texts in [THIRD-PARTY-LICENSES](THIRD-PARTY-LICENSES); both
ship in the jar (`META-INF/hatchlock/`) and next to it in the installed app.
The EFF Large Wordlist is © Electronic Frontier Foundation, used under
[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/), as EFF's
[copyright policy](https://www.eff.org/copyright) offers its original material
(in 2016 the site named CC BY 3.0 US); source:
<https://www.eff.org/files/2016/07/18/eff_large_wordlist.txt>; changes: dice
numbers removed, words and order unchanged. zxcvbn-ts and its dictionaries are
MIT licensed.
