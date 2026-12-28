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
- **Import** from Bitwarden (JSON, also encrypted), Proton Pass (ZIP, also PGP-encrypted), 1Password (1PUX, with attachments), Apple Passwords/Safari, Chrome/Edge/Brave and Firefox.
- **Password health:** weak, shared and year-old passwords, possible duplicate logins, and an offline check against the Pwned Passwords list, which also refuses a leaked new master or export passphrase.
- **Passkeys:** unlock with a fingerprint, your face, a PIN or a security key; the master passphrase becomes optional.
- **Recovery code** on paper for a forgotten master passphrase, and an optional **key file** as a second factor.
- **Re-key** when something leaked: a new vault key in one step, every password unchanged, then a checklist of the passwords to change at their sites.
- **Several vaults**, each with its own master passphrase; backups and encrypted exports.
- **No network:** no account, no cloud, no update checks; the app is reachable only from this computer, at `http://localhost`.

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
- The browser app listens only on the computer's own addresses (`127.0.0.1` and `::1`, both, so no other program can take one of them), needs a secret session token and uses a strict CSP. Secrets are wiped from memory after use.
- No public-key cryptography, so nothing that a quantum computer's Shor's algorithm breaks.
- **Not yet independently audited.** No program protects against malware already running on your computer.

Details and all limits: [How it works and security](docs/security.md). Report vulnerabilities privately, see [SECURITY.md](SECURITY.md).

## Troubleshooting

When the browser app cannot start safely, Hatchlock opens a page that explains why and links here. The `hatch` commands keep working in every case.

### Hatchlock has stopped

The tab shows this when the app is no longer running (you quit it, or the computer restarted), or when something other than Hatchlock now answers at the tab's address; the tab then sent it nothing. Start Hatchlock again from your applications; it opens a new tab. The old tab does not reload by itself, so that no other program that might now use the same address can show a page there; after Quit, or when something else answers, it also empties itself after a few seconds. Close it rather than reloading it.

### Could not find a free address

The browser app runs at `http://localhost:<port>` and holds that port on both of the computer's own addresses, `127.0.0.1` and `::1`. After ten ports that were taken on one of them, it gives up rather than run on one address only. Try again in a moment. If it keeps happening, another program on this computer may be holding many ports; restarting the computer usually helps.

### IPv4-only Java setting

The Java option `java.net.preferIPv4Stack=true` keeps Hatchlock from holding `::1`, which another program could then take. Hatchlock's own launcher overrides it from `JAVA_TOOL_OPTIONS` and `JDK_JAVA_OPTIONS`, but not from `_JAVA_OPTIONS`. Remove it from `_JAVA_OPTIONS` or wherever else it is set, and start again.

### IPv6 loopback missing

Linux only: the system has IPv6, but its loopback interface has no `::1` (usually `net.ipv6.conf.lo.disable_ipv6=1`). That address could appear while Hatchlock runs and be taken by another program, so the browser app does not start. Turn it back on with `sudo sysctl net.ipv6.conf.lo.disable_ipv6=0`, and make it permanent in your system's sysctl configuration (for example a file in `/etc/sysctl.d/`). A system without any IPv6 (booted with `ipv6.disable=1`) is fine.

### localhost is not set up as expected

Before it opens the browser, Hatchlock checks that the name `localhost` means only this computer: `127.0.0.1` and `::1`. Something else in the system's name resolution (for example an extra `localhost` line in the hosts file, such as `fe80::1%lo0` from older macOS versions, or a network setting) makes it refuse. Ask whoever manages the computer to restore the default `localhost` entries.

### Another program is listening on this app's address

A second start found Hatchlock running, but the program at its address could not prove that it is that Hatchlock, or did not answer in time. Nothing was opened. If Hatchlock is just busy, try again in a moment; if it persists, quit Hatchlock (or restart the computer) and start it again.

### A newer Hatchlock is running

A newer version is running for the same vault folder. Update this one, or quit the running one.

### Hatchlock is running but cannot be reached safely

The running instance's file, or the folder that holds it, is not private to your user account, or this start could not check it. Nothing in it is used. Quit Hatchlock and start it again.

### Hatchlock must be restarted

Linux only: the running Hatchlock holds `127.0.0.1` only, but this system now has the IPv6 address `::1` that another program could take. Quit Hatchlock and start it again; it then holds both.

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
