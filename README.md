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
anywhere. Besides logins it keeps notes, cards, identities and other entries with their
fields, one-time codes (TOTP) and small attachments. A login holds its password in one of two
ways:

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
[latest release](https://github.com/src-dbgr/hatchlock/releases/latest)
(under *Assets*). The files are named `hatchlock-<version>-<system>.<type>`,
for example `hatchlock-1.4.0-macos-arm64.dmg`. Java is included, so nothing
else is needed. Unlocking a vault needs about 1.5 GB of free memory.

| System | File |
|---|---|
| macOS, Apple Silicon (M1 or newer) | `hatchlock-<version>-macos-arm64.dmg` |
| Windows, 64-bit | `hatchlock-<version>-windows-x64.msi` (installer) or `hatchlock-<version>-windows-x64.zip` (no installation) |
| Linux x64, Debian/Ubuntu | `hatchlock-<version>-linux-x64.deb` |
| Linux x64, other distributions | `hatchlock-<version>-linux-x64.tar.gz` |
| Any system with Java 25 | `hatchlock-<version>.jar` (start it with `java -jar`) |

Hatchlock is **not code-signed** (see
[Why is Hatchlock not signed?](#why-is-hatchlock-not-signed)), so macOS and
Windows warn the first time you start it. The steps below show how to get past
that warning. It is expected and does not mean that something is wrong with
your download; if you want to be sure, check the download first
([Verify the download](#verify-the-download-optional)).

### macOS

1. Open the downloaded `hatchlock-<version>-macos-arm64.dmg` (double-click).
2. In the window that opens, drag **Hatchlock** onto the *Applications*
   folder. Then eject the disk image (the eject button next to "Hatchlock" in
   the Finder sidebar).
3. Open **Hatchlock** from *Applications* (not from the disk image). macOS
   refuses to open it: *"Hatchlock" Not Opened*, "Apple could not verify
   "Hatchlock" is free of malware …". Click **Done** (not *Move to Trash*).
4. Open *System Settings* (Apple menu → *System Settings…*) and click
   **Privacy & Security** in the sidebar.
5. Scroll down to the *Security* section. It says that "Hatchlock" was
   blocked. Click **Open Anyway** next to it. The button is shown only for
   about an hour after step 3; if it is missing, repeat step 3.
6. macOS asks you to confirm: click **Open Anyway** and enter your login
   password (or use Touch ID; on a standard account, an administrator's name
   and password). Hatchlock starts and opens your vault in the
   browser.

From then on this version starts normally. On current macOS (15 and later)
right-click → *Open* no longer gets past the warning; use *Open Anyway* as
above.

**With the Terminal instead of steps 3 to 6** (if you prefer): remove the
download mark from the app, then start it as usual.

```sh
xattr -dr com.apple.quarantine "/Applications/Hatchlock.app"
```

If it says "Operation not permitted", give Terminal the *App Management*
permission (*System Settings → Privacy & Security → App Management*). Up to
version 1.2.0 it also prints "Permission denied" for the license files of the
bundled Java runtime; that is harmless, the app itself is no longer
quarantined.

**Command line** (optional): the `hatch` command is inside the app. To call it
as `hatch`:

```sh
sudo mkdir -p /usr/local/bin
sudo ln -s "/Applications/Hatchlock.app/Contents/MacOS/hatch" /usr/local/bin/hatch
```

### Windows

1. Your browser may warn that the file "isn't commonly downloaded". In Edge,
   click **…** next to the download (Ctrl+J opens the downloads list),
   choose **Keep**, then **Show more** → **Keep anyway**.
2. Run the downloaded `hatchlock-<version>-windows-x64.msi` (double-click).
3. Windows may show "Windows protected your PC". Click **More info**, check that
   the app is `hatchlock-<version>-windows-x64.msi`, then click
   **Run anyway**. The publisher shows as "Unknown publisher" because the
   installer is not signed.
4. Follow the installer. It installs for your user only (no administrator
   rights), by default to `%LOCALAPPDATA%\Hatchlock`, lets you choose whether
   to add a desktop shortcut and adds **Hatchlock** to the Start menu.
5. Start **Hatchlock** from the Start menu. It opens your vault in the browser.

**Without installing:** extract `hatchlock-<version>-windows-x64.zip`
(right-click → **Extract All…**) and start `Hatchlock.exe` in the extracted
`Hatchlock` folder. SmartScreen may show the same warning as in step 3:
**More info** → **Run anyway**.

**Command line** (optional): use `hatch.exe` in the installation folder, e.g.
`"%LOCALAPPDATA%\Hatchlock\hatch.exe" list`, or add that folder to your `PATH`
(*Settings → System → About → Advanced system settings → Environment
Variables*). `Hatchlock.exe` itself prints nothing to a terminal.

### Linux

**Debian, Ubuntu and derivatives** (`.deb`): in a terminal, in the folder with
the download (usually `cd ~/Downloads`):

```sh
sudo apt install ./hatchlock-<version>-linux-x64.deb
```

The `./` matters: it tells apt to install this file. A note that the
"Download is performed unsandboxed as root" is harmless for a local file.
Hatchlock is installed to
`/opt/hatchlock` and appears in the application menu. For the command line:
`sudo ln -s /opt/hatchlock/bin/hatch /usr/local/bin/hatch`, then
`hatch --help`.

**Other distributions** (`.tar.gz`): unpack it into a folder of your choice,
for example:

```sh
mkdir -p ~/Apps && tar -xzf hatchlock-<version>-linux-x64.tar.gz -C ~/Apps
```

This creates the folder `~/Apps/Hatchlock`. Start the app with
`~/Apps/Hatchlock/bin/Hatchlock`; the command line is
`~/Apps/Hatchlock/bin/hatch`.

### Verify the download (optional)

Since the files are not signed, there are two checks instead. The checksum
shows that a download is complete and intact; the attestation shows that it
was built by this repository's release workflow.

Each release has a file `SHA256SUMS.txt` with the SHA-256 checksum of every
file. It comes from the same release page as the files, so it does not prove
their origin on its own. Download it into the same folder as your file and
run, in that folder:

```sh
shasum -a 256 -c SHA256SUMS.txt --ignore-missing   # macOS
sha256sum -c SHA256SUMS.txt --ignore-missing       # Linux
```

Your file must be reported as `OK`. On Windows, open PowerShell, go to the
folder with the download (usually `cd $HOME\Downloads`), run
`Get-FileHash .\hatchlock-<version>-windows-x64.msi` and compare
the hash with the line for that file in `SHA256SUMS.txt` (upper or lower case
does not matter).

Every file also has a signed build provenance attestation that ties it to this
repository, the release workflow and the commit it was built from. With the
[GitHub CLI](https://cli.github.com):

```sh
gh attestation verify hatchlock-<version>-macos-arm64.dmg -R src-dbgr/hatchlock \
  --signer-workflow src-dbgr/hatchlock/.github/workflows/release.yml
```

It must report that the verification succeeded. `--signer-workflow` makes
sure the file was built by the release workflow, not by any other workflow of
the repository. Details are in
[docs/RELEASING.md](docs/RELEASING.md#what-the-workflow-produces).

### Why is Hatchlock not signed?

Code signing costs a yearly fee (the Apple Developer Program for macOS, a
code-signing certificate for Windows), and Hatchlock does not pay for it for
now. Instead, the attestations above show where a file comes from, and the
checksums show that it arrived intact.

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

## Update

Hatchlock never checks for updates on its own; it makes no network requests.
To look for a new version, click *Check for updates* in the footer of the
vault (or *Security → About*). It opens the latest release on GitHub; read its
release notes, then:

1. **Back up your vaults before a major update** (the first number of the
   version changes, e.g. from 1.x to 2.0); it does no harm before any other
   update either. While the app runs: *Vault ▾ → Manage vaults… → Back up*.
   After quitting it: `hatch vaults backup <name>` (it refuses while the app
   has that vault open). Either way the copy goes to
   `~/.hatchlock/backups/` (see
   [Backup, new computer, export](#backup-new-computer-export)).
2. **Quit Hatchlock:** *Quit* at the top of the vault, or *Quit the app* on
   the unlock screen. Closing the browser tab is not enough, the app keeps
   running.
3. **Install the new version** the same way as the first time:
   - **macOS:** open the new `.dmg` and drag **Hatchlock** onto *Applications*
     again; choose **Replace** when asked. The new version is unsigned too, so
     repeat steps 3 to 6 of [macOS](#macos) (or the `xattr` command) once for
     it.
   - **Windows:** run the new `.msi`, with the same SmartScreen steps as
     above. It replaces the installed version; you do not need to uninstall
     the old one first. If you chose another folder than the suggested one at
     the first installation, choose the same folder again. With the zip:
     delete the old `Hatchlock` folder and extract the new zip in its place.
     An older `.msi` is expected to replace a newer one the same way, without
     asking (going back to an earlier version; your vaults are not affected).
     This was read from the sources of jpackage, which builds the installer,
     and has not yet been confirmed by an install test on Windows.
   - **Linux (.deb):** `sudo apt install ./hatchlock-<version>-linux-x64.deb`
     with the new file; apt replaces the old version.
   - **Linux (.tar.gz):** delete the `Hatchlock` folder where you unpacked
     the old version (e.g. `~/Apps/Hatchlock`; your vaults are not in it),
     then unpack the new archive in the same place with the `tar` command
     above. Do not unpack over the old folder: files that the new version no
     longer has would stay behind and mix with it.

   A `hatch` link or `PATH` entry you set up keeps working, because the app
   is in the same place as before.
4. Start Hatchlock. The footer shows the new version.

**The vault format of version 2.0.** Version 2.0 stores vaults in a new format (format 6, with
"key slots" for the ways to open a vault). The first time you unlock a vault with 2.0 in the
browser app, or with `hatch` in a terminal, it is updated, after a copy of the old file has been
saved and checked next to it, in `backups/<vault>-before-format-6-….db`; the app tells you
where. No password changes. Versions 1.x cannot open an updated vault (1.5 says that a newer
version is needed, older ones do not start on it), so **update Hatchlock on every computer that
uses the vault**. The saved copy opens with the master passphrase of its time: with 2.0 by
`--vault <file>` (read-only); with 1.x only under a vault name, so take it in with
`hatch vaults restore <file> <name>` (1.5) or copy it to a short name such as `old.db` (1.0 to
1.4 accept names of up to 40 characters, a-z, 0-9, - and _). A vault is not updated, and stays **read-only** in its old format (reading,
copying and exporting work, changes are refused) when:

- `hatch` runs without a terminal (a script or a scheduled job): writing commands stop with
  "This vault must be updated first" and exit code 4 before they ask for anything; open the
  vault once in the app or run any `hatch` command in a terminal;
- the file is a copy in `backups/` or `.trash/`, or lies on a read-only medium or folder;
- the copy cannot be saved (for example the disk is full): the app says why and tries again at
  the next unlock, and offers to save the copy to another folder (`hatch … --backup-to
  <folder>` on the command line).

A saved copy, like every backup, opens with the master passphrase (and key file) of its time.
After you change the master or the key file, the app (*Security*) and `hatch master` /
`hatch keyfile on|off` list such copies and offer to move them to the trash folder
(`--trash-backups`: without asking). If you changed the master because it may have leaked,
that is not enough: other copies (sync history, other backups) may exist.

Any backup opens with `--vault <file>` on the command line, also when its name is no vault name
(`hatch list --vault ~/.hatchlock/backups/vault-20261206T101500Z.db`). A file with the name of a
backup or of a copy saved before an update, wherever it lies, and every file in `.trash/`, opens
read-only and is never updated. To use one in the browser app, take it in under a name with
`hatch vaults restore <file> <name>`. On Windows, `hatch` in Git Bash or another mintty terminal
has no console and counts as a script: use Windows Terminal, PowerShell or cmd, or `winpty`.

**Your vaults are not part of the app.** They are in your home folder, in
`~/.hatchlock/` (macOS and Linux) or `%USERPROFILE%\.hatchlock\` (Windows), so
updating, replacing or uninstalling the app never touches them. Vaults from
before the rename keep working from the old folder `~/.seed-perm-pw-mgr/`,
which is used as long as there is no folder `~/.hatchlock/`; to switch, quit
the app and rename the folder to `.hatchlock`. Once both exist, `hatch vaults`
tells you where the old one is.

**The vault format of version 2.1.** Version 2.1 stores vaults in format 7 (entries with kinds,
fields, one-time codes, a trash and attachments). A vault of format 6 (or older) is updated the
same way as above: at the first unlock in the browser app or with `hatch` in a terminal, after a
checked copy in `backups/<vault>-before-format-7-….db`, in one step that either completes or
leaves the old file as it was; no password changes, and in the same cases as above the vault
stays read-only in its old format instead. Notes too long to leave room for later changes are
moved into a hidden field "Notes" (the app names the entries; `hatch notes` shows them). Versions
2.0 and older cannot open an updated vault (2.0 and 1.5 say that a newer version is needed,
older ones do not start on it), so again **update Hatchlock on every computer that uses the
vault**.

## How to use it

**1. Choose a strong master passphrase.** Everything depends on it. Take six
or more **randomly chosen** words, for example with dice and the
[EFF word list](https://www.eff.org/dice). Self-made sentences are much weaker
than they look. You can change it later. If you forget it, only the **recovery
code** brings you back in (step 2); there is no reset by e-mail.

- **Let the app suggest one:** *Suggest a passphrase* on the create screen
  (and in *Security → Change master passphrase*), or `hatch passphrase` in the
  terminal. You get six random words from the EFF Large Wordlist
  (© Electronic Frontier Foundation, CC BY 4.0, see NOTICE), such as
  `cradle-unpaved-sulfur-thimble-reborn-glider`, made on your computer with
  its secure random generator. Their strength is exact: 77.5 bits
  (`hatch passphrase --words 8` gives 8 words, 103.4 bits). Change a word or
  ask for another one if you like; then **write it down** and keep the paper
  somewhere safe until you know it by heart.
- **Or type your own:** the browser rates it while you type (*Too weak*,
  *Fair*, *Strong*, *Very strong*), with hints, for the attack that matters:
  someone with a copy of your vault file trying guesses, each one costing a
  full Argon2id run. The estimate is computed in the page; nothing is sent
  anywhere. The app does not accept
  *Too weak* passphrases (fewer than about 10^8 guesses) and warns at *Fair*
  (up to 10^12); *Strong* (from 10^12) and *Very strong* (from 10^16) pass
  without a warning. A suggested passphrase is *Very strong*. The command line
  only requires the minimum of 12 characters (and so does the web app in the
  rare case that the strength checker cannot be loaded).
- **With a key file** (see below) a stolen vault file alone is useless, so
  the passphrase matters less; it still protects the vault if someone gets
  both.

**2. Keep the recovery code safe.** Every vault has a recovery code: 55 characters in 11
groups, such as `spmr1:B5KBH-M7QDP-G6JRH-…-S6QB1`, shown once when you create the vault. It is
the only way back into the vault if you forget the master passphrase; without it, a forgotten
master means every password in the vault is lost. **Write it on paper by hand** (with the
vault name, the date and the code's number, which the sheet shows) and keep it somewhere safe
and offline, like a spare house key: with your important documents, for example, but not next
to your computer or in your laptop bag; not in a photo, a note app, a cloud document or an
e-mail. Anyone with the code and a copy of your vault file can open the vault. Printing is
possible but leaves copies outside Hatchlock (the print queue, the printer's memory; a network or
cloud printer passes it on): if you print it, use a printer connected directly to the computer,
and never "Save as PDF". To be sure you have it,
the app asks you to type two of its groups before it saves anything.

- **Forgot the master passphrase?** On the unlock screen choose *Forgot your master
  passphrase?* (or run `hatch recover`), type the recovery code (case, spaces and hyphens do
  not matter; `O` counts as `0`, `I` and `L` as `1`; a typo is pointed out by its group), choose
  a new master passphrase and write down the **new** recovery code you get. Both are saved
  together at the end; until then nothing changes and the old code keeps working. No password
  changes. Afterwards the old master and the old code no longer open the vault; copies of the
  file made before still do, and the app offers to move the ones it knows to the trash.
- **A new code** (the sheet is lost, or someone may have seen it): *Security → Create a new
  recovery code*, or `hatch recovery-code new`; it asks for the master passphrase. The old code
  works until the new one is confirmed. `hatch recovery-code` shows the number and date of the
  current code (never the code).
- **Vaults from before version 2.0** have no recovery code yet. The first unlock in the app asks
  you to create it before the vault opens (*Cancel* locks it again; it takes about two minutes,
  and you need only paper and a pen; if the vault was unlocked more than 5 minutes ago, it asks for
  the master passphrase first).
  `hatch` in a terminal asks right after the unlock and stops if you decline. Scripts (no
  terminal) keep working for 14 days after the update, with a note on standard error, then stop
  with exit code 5 until you run `hatch recovery-code new` in a terminal or open the vault in the
  app. A vault that is open read-only (a copy, a read-only medium) is never held up by this.

**3. Move your accounts in.**
- **From another password manager:** export there and choose
  *Import / Export → Import from a file…*. From **Bitwarden**, export *.json* (or
  *.json (Encrypted)* with *Password protected*; the app asks for that password): every item
  comes over, logins, secure notes, cards, identities, SSH keys, bank accounts, driver's licences and
  passports, with custom fields, one-time
  codes, folders (as tags), favourites, re-prompt and password history. Attachments and passkeys
  are not part of an export file (the preview names them); an "account restricted" encrypted
  export can only be opened by Bitwarden, so export again. CSV exports of Bitwarden, 1Password,
  Apple Passwords/Safari, Proton Pass, Chrome/Edge/Brave and Firefox are recognised too (logins
  only; one-time codes in a CSV are not taken over, the preview names them). You see a preview before
  anything is saved. Afterwards delete an unencrypted export, because it contains your passwords
  in plain text.
- **By hand:** *New entry*, either with a new generated password (then change
  it on the website) or with *Save an existing password*.

**4. Daily use.** Open the vault, search, click *Copy*, paste. While you use
the tab (scrolling, typing, moving the mouse) the vault stays unlocked; after
5 minutes without activity it locks itself, and it is locked when the computer
wakes from sleep. Closing the tab is safe: starting Hatchlock again while it
runs just opens the browser at the running app.

**5. Upgrade weak or old passwords** with *New password*. The entry then has a
generated password, also if it had a saved one before. The previous password
stays under *Previous passwords*, so you can still log in while you change it
on the website.

**6. Version and updates.** The footer of every screen (and *Security → About*)
shows the version, e.g. *Hatchlock 1.1.0* (`hatch --version` in the terminal),
with links to its *Release notes* and to *Check for updates* (the latest
release on GitHub). By design the app never checks for updates on its own;
it makes no network requests, so only your click opens that page.

**Websites with password rules.** If a site limits the length or forbids
symbols, adjust *Length* and *Characters* (for example 20 characters without
symbols). The app shows the resulting strength and warns below 128 bits.

## The vault in the browser

| Action | What happens |
|---|---|
| **New entry** | A login: site, username, URL and notes, with a generated password (length and character classes adjustable) or an existing one. Or a secure note, payment card, identity or other entry with the built-in fields of its kind. |
| **Copy / Show** | Shown passwords hide again after 10 s, and the clipboard is cleared after 20 s. |
| **New password** | A new generated password; a saved password becomes a generated one. The last five previous passwords stay available. |
| **Change password** | For saved entries: type in a new existing password. |
| **Edit / Delete** | Changes title, username, websites (the first is the main one), notes, tags, favourite, expiry date and re-prompt. *Delete* moves the entry to the trash (*Undo* in the message); *Trash* restores it or deletes it for good, and an unlock deletes it 30 days later. |
| **Fields** | Your own text, hidden, date and one-time code (TOTP) fields: add, change, reorder, remove. Hidden values show only on *Show* (hidden again after 10 s) or *Copy*; a card shows only the last four digits of its number. A one-time code shows while the entry is open, with the seconds left; add one by pasting its key or `otpauth://` address, or, in browsers that can read QR codes themselves (no library, nothing leaves the page), from a screenshot of the QR code. |
| **Attachments** | Small files on an entry (at most 1 MiB each, 10 per entry), kept encrypted in the vault; downloaded as a file, never opened in the page. |
| **Tags, favourites, expiry** | Filter the list by a tag (instead of folders), by favourites (always listed first) or by what has expired or expires within 30 days. |
| **Import / Export** | Import a CSV export of another password manager (logins), an encrypted Hatchlock export (`.age`) or an `spm1:` token. *Export…* downloads all entries (not those in the trash) with their passwords and fields, encrypted with a passphrase (recommended) or as plain CSV; it asks for the master passphrase again. A damaged value never stops an export: it is left out and named. |
| **Security** | Change the master passphrase; add, replace or remove the key file; create a new recovery code (each asks for the master passphrase). Shows whether the vault has a recovery code and when it was created. No password changes. |
| **Vault ▾** | Switch vaults or create a new one. *Manage vaults…* renames, backs up or deletes (moves to the trash) a vault. |
| **Lock / Quit** | Lock wipes all keys from memory. Quit also stops the app. |

## The vault on the command line

The same vaults in the terminal. The command line never touches the browser,
so the master passphrase and passwords stay inside the hardened JVM:

```sh
hatch init                                  # create the vault and its recovery code (alternative to the browser)
hatch add github.com --user octo-dev        # new entry with a generated password
hatch add bank.example --user jane --stored # new entry with a saved password (one you type in)
hatch list git jane                         # list entries matching "git" and "jane"
hatch tag add github --tag work,code         # tags (hatch tags lists them; hatch tag rename work job)
hatch favorite github on                    # favourites come first in hatch list
hatch expires Visa 2029-03                  # an expiry date; hatch list --expiring: expired or within 30 days
hatch list --tag work                       # only entries with a tag (also --favorites)
hatch health                                # weak, shared and year-old passwords
hatch health --breached pwnedpasswords.txt  # ... and passwords known from leaks (see below)
hatch get github                            # show the password (masked; --show for plain text)
hatch get github --copy                     # copy it; the clipboard is cleared after 20 s
hatch notes github                          # the notes, also those the update to format 7 moved
hatch new --kind card Visa                  # an entry without password: note, card, identity or other
hatch field add Visa --label Number --kind hidden --role card.number   # asks for the value, not echoed
hatch fields Visa                           # its fields; hidden values closed as ••••, codes not computed
hatch fields Visa --show                    # ... with the hidden values in plain text and the current codes
hatch reprompt Visa on                      # ask for the master again before its passwords, hidden values, codes
hatch field add github --label 2FA --kind totp   # a one-time code: paste the otpauth:// URI or its key
hatch totp github                           # the current code (--copy: clipboard, cleared after 20 s)
hatch attach github recovery-codes.pdf      # attach a file (at most 1 MiB); hatch attachments github lists them
hatch save github recovery-codes.pdf ~/codes.pdf   # save it to exactly that path (never overwrites; mode 600)
hatch detach github recovery-codes.pdf      # remove it for good (asks first; --yes does not)
hatch rotate github                         # new password; the old one: hatch get github --previous 1
hatch import bitwarden_export.json --dry-run   # preview an import (JSON, CSV, encrypted exports)
hatch export backup.json.age                # all entries, complete, encrypted with a passphrase you choose
hatch master                                # change the master passphrase
hatch recover                               # forgot the master: new master and new code with the recovery code
hatch recovery-code new                     # a new recovery code (the old one works until you confirm it)
hatch passphrase                            # suggest a master passphrase (6 random words; --words 5 to 10)
```

Every command asks for the master passphrase once and locks the vault when it
is done. An entry with re-prompt (`hatch reprompt <entry> on`) asks for it once
more before its passwords, hidden values or one-time codes are shown, copied or
exported, before an attachment of it is saved, and before re-prompt is turned off; in the browser one such confirmation
opens every re-prompt entry for two minutes, until the vault locks. Re-prompt guards
against someone at an unattended session; it is not encryption: the vault is open.
`hatch --help` lists all commands, including key files (`hatch keyfile`),
several vaults (`hatch vaults`) and the export (`hatch export`, `hatch export --plain`);
`hatch <command> --help` shows the details of one, `hatch --version` the version.
An option a command does not use is an error, not ignored.

- **Same account twice:** if the vault already has an entry with the same site
  and username, `hatch add` warns and asks; `--yes` adds it without asking.
- **Fields** (`hatch field add|set|rm`) are text, hidden, one-time codes (`totp`) or dates.
  Hidden values and one-time code keys are always asked for without echo, never taken from the
  command line. A one-time code in the same vault as its password turns two factors into one for
  anyone who opens the vault; to keep them apart, keep the codes in a second vault with its own
  master passphrase (`hatch init --vault codes`, then `--vault codes` on every command).
- **Attachments** are small files kept encrypted in the vault: at most 1 MiB each, 10 per entry and
  32 MiB per vault, entries in the trash included. A file is checked completely (every piece and its
  SHA-512) before `hatch save` writes anything; a damaged one is refused on its own and the rest of
  the vault stays usable.
- **Previous passwords** are numbered as in the browser: `--previous 1` is the
  most recent one.
- **`--copy`** uses the system's clipboard tool (`pbcopy` on macOS, `clip.exe`
  on Windows, `wl-copy`, `xclip` or `xsel` on Linux) and passes the password
  through its input, never on its command line. The command waits 20 s and
  then clears the clipboard, unless you copied something else meanwhile
  (Ctrl+C clears it right away). Clipboard managers and the clipboard history
  of your desktop (Windows: Win+V) may keep their own copy, which `hatch` cannot
  clear.
- **The recovery code** is shown by `hatch init`, `hatch recover` and `hatch recovery-code new`,
  which ask for two of its groups (not echoed) before anything is saved, so they need a
  terminal. Without one, `hatch init` refuses (exit code 2), because the code would end up wherever
  the output goes (a log); `hatch init --print-recovery-code` prints it anyway: the code alone on
  standard output, everything else on standard error. Write it down by hand; if you print the
  sheet, use a printer connected directly to the computer ("Save as PDF" would put the code on the disk).
- **`hatch keyfile new <file>`** needs no vault, so you can create the key file
  before `hatch init --keyfile <file>`.
- **`hatch passphrase`** needs no vault either: it prints one suggested master
  passphrase with its strength (classical and against a quantum computer) for
  `hatch init` or `hatch master`. Run it again for another one.

**A vault of a newer version:** a vault that a newer Hatchlock created or
updated (a newer vault format) is left exactly as it is. The browser app shows
which version opens it, `hatch` prints the same and stops with exit code 3.
Install that version, or open a copy that the newer version saved before the
update (`hatch vaults restore`, see *Backup, new computer, export*).

**Exit codes** of `hatch`: `0` done, `1` failed (the message says why), `2`
wrong usage (an unknown command or option, or the wrong number of arguments
for `hatch vaults`), `3` the vault has a newer format than this version reads
(nothing was changed), `4` a writing command on a vault that is open read-only: an older
format that only an interactive run updates ("must be updated first"), a copy in `backups/`
or `.trash/`, a read-only medium, or a failed update (nothing was changed), `5` the vault has no
recovery code yet: a run without a terminal more than 14 days after the vault was updated, or
you declined to create the code in a terminal (nothing was changed; run
`hatch recovery-code new` in a terminal).

**One instance per vault:** while the browser app has a vault open, the `hatch`
commands cannot use *that* vault (other vaults work). A second instance
refuses to open the vault instead of risking damage.

**Finding the running app:** the browser app notes its address in a private
folder of your user account that is never synced
(`~/Library/Application Support/Hatchlock/instances` on macOS,
`%LOCALAPPDATA%\Hatchlock\instances` on Windows,
`~/.local/state/hatchlock/instances` on Linux), not in the vault folder. If
Hatchlock reports that this folder "is not private", one of its folders is a
symbolic link (for example into a synced dotfiles folder), belongs to another
user, or others may write to it; the browser app does not start until that is
fixed, the `hatch` commands work. "A newer Hatchlock is running" means that a newer version has the vault
folder open: update this one, or quit the running one.

## Optional: check for leaked passwords, offline

The password report can also look up every password in Have I Been Pwned's
[Pwned Passwords](https://haveibeenpwned.com/Passwords), the list of passwords seen in data leaks.
Hatchlock never asks an online service: you download the list once, and the report searches the file
on your computer, a few hundred bytes per password, without loading it.

1. Install the official downloader (needs the [.NET SDK](https://dotnet.microsoft.com/download)):

   ```bash
   dotnet tool install --global haveibeenpwned-downloader
   ```

2. Download the SHA-1 version into one file, `pwnedpasswords.txt` (tens of gigabytes; it takes a while):

   ```bash
   haveibeenpwned-downloader pwnedpasswords --single
   ```

3. Check: `hatch health --breached /path/to/pwnedpasswords.txt`, or in the browser under
   *Check passwords*, field *Pwned Passwords file* (the path is remembered in this browser).

Leaked passwords come first in the report, with how often they were seen. The NTLM version of the
list (`-n`) does not work here; Hatchlock names it if you pick it. Download the file again now and
then to include newer leaks.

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
removing the key file asks for the master passphrase (and the current key file), so nobody at
an unlocked, unattended screen can change how the vault is opened. When you change the master
passphrase of a vault with a key file, the key file stays unless you tick *Remove the key file
from this vault*. On a vault with a key file, an export asks for the key file too, unless the
app was started with `--keyfile`. Keep a backup: a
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
- **Restore a copy:** `hatch vaults restore <file> [<name>]` takes a vault file
  (a backup, a file from `.trash`, a sync conflict copy) in as a new vault of
  the folder. It copies the file, checks the copy and never overwrites a vault;
  the file itself stays as it is. The copy opens with the master passphrase
  (and key file) the vault had when the file was made. Without a name, a backup
  (`vault-20261206T101500Z.db`) or a copy saved before an update is restored as
  `vault`, or you are asked for a name if that exists.
- **Sync conflict copies:** if the vault folder is synced (Dropbox, iCloud
  Drive, OneDrive, Syncthing) and the vault changed on two computers at the
  same time, the sync service may leave a copy such as
  `vault (conflicted copy 2026-12-24).db`. Changes made in it are not in the
  vault. *Manage vaults…* and `hatch vaults` list such files as "Possible sync
  conflict copies"; Hatchlock never changes them. Restore one under a new name
  to look at it, and delete it yourself when you no longer need it.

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
- **Export:** *Import / Export → Export…* in the browser, or `hatch export <file>`,
  writes all entries with their current passwords (generated ones included). It asks for
  the master passphrase again. Two contents:
  - **Complete (JSON, recommended, the default):** every entry of every kind with all its
    fields (hidden values and one-time code keys included), websites, notes, tags, favourite,
    re-prompt, expiry and previous passwords, in Bitwarden's JSON format. Importing it into a
    new vault gives the same entries; Bitwarden imports it too (the first tag becomes the
    folder; what Bitwarden has no place for is kept in custom fields named `hatchlock-…`;
    values longer than Bitwarden takes are split into several fields, which Hatchlock joins
    again). A password Bitwarden cannot take is named when you export. Hatchlock imports its
    own complete export up to 16 MiB (about 25 000 logins); every other file up to 5 MiB.
  - **CSV** (`--format csv`, or a file named `.csv`/`.csv.age`): logins and notes in
    Bitwarden's CSV format for managers that read only CSV; cards and identities become
    logins with their fields as text, previous passwords and tags are left out.

  Neither contains attachments or entries in the trash: only a backup of the vault file has
  attachments. Each can be
  - **Encrypted (default, recommended):** encrypted with an export
    passphrase you choose (at least 12 characters; the browser applies the same
    strength check as for the master passphrase), in the open
    [age](https://age-encryption.org) file format (`.json.age`, `.csv.age`). Better use a
    passphrase other than your master passphrase, since you may have to share it
    or keep it with the file. Import it again with *Import from a file…* or
    `hatch import <file>`, or decrypt it anywhere with the official `age`
    tool, without Hatchlock:

    ```sh
    age -d hatchlock-vault-2026-12-05.json.age > export.json   # asks for the export passphrase
    ```

    Files that you encrypt yourself with `age -p` import as well (up to age's
    work factor 2^20; age uses 2^18 by default).
  - **Unencrypted** (`hatch export <file> --plain`; `hatch export-csv <file>` is the CSV): for
    leaving Hatchlock. Bitwarden imports the JSON; 1Password, Proton Pass and others the CSV.
    Anyone who gets the file sees all passwords, so you type the vault name to confirm; import
    it where you need it, then delete it. It is meant for password managers, not for opening in
    a spreadsheet.

  Files are written readable only by you and never overwrite an existing file.
  A generated entry carries its token in a Bitwarden custom field
  (`hatchlock-token`). On import, such an entry becomes a generated entry again
  only if the vault has the token's key (the vault that exported it derives it
  from its own data key; another vault has it only in its keyring, from an
  earlier import of a token with the same salt and parameters) and the token
  derives exactly the exported password; otherwise its
  password is kept as a saved password. In practice: generated again in the
  same vault (for example after deleting entries), saved in any other vault.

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
- That key only **unwraps** a random 512-bit data key (from a "key slot"; the vault keeps
  nothing derived from the passphrase once it is open). Changing the master passphrase or the
  key file writes a new slot for the same data key, so no password changes. The file format is
  specified in [docs/vault-format-7.md](docs/vault-format-7.md).
- **HKDF-SHA-512** derives an independent password per token. Knowing one
  password reveals nothing about the others. **Rejection sampling** makes
  every generated password exactly uniformly random.
- Entries, saved passwords, hidden values and attachments are encrypted and authenticated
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
| You forget the master passphrase | The recovery code (256 random bits, kept on paper offline) sets a new master. It opens nothing else, and the file holds only its salt; guessing it is out of reach. Whoever has the code and a copy of the file has the vault: keep the sheet like a house key. |
| A malicious website while the app runs | The app listens only on `127.0.0.1`, needs a secret session token, checks `Host` and `Origin`, and uses a strict CSP. |
| An unattended computer | The vault locks after 5 minutes without activity, and on wake from sleep. The session token is kept in a private local folder, never in the (possibly synced) vault folder. |
| Secrets lingering in memory | Secrets are never Java `String`s and are wiped after use. A non-moving garbage collector never copies them, and heap and core dumps are blocked. |
| Future quantum computers | There is no public-key cryptography, nothing that Shor's algorithm breaks. Every random key of the vault keeps at least 128 bits against Grover's algorithm (an encrypted export's 128-bit file key keeps about 64, as in the age format); keys derived from the master passphrase keep about half of its bits against Grover, and each guess still costs a full Argon2id run (see [Post-quantum status](#post-quantum-status)). |

**Limits** (details in DESIGN.md and SECURITY.md):

- **A weak master passphrase falls** if someone steals the vault file and you
  use no key file. Argon2id only makes each guess expensive.
- **An encrypted export is only as strong as its export passphrase:** whoever
  has the file can guess it offline (each guess costs scrypt with 1 GiB). A key
  file does not protect exports.
- **Changing the master passphrase does not protect old copies** of the vault
  file: they still open with the old passphrase. Delete old backups if the
  old passphrase may be known.
- **In the browser,** the master passphrase and shown passwords become
  JavaScript strings that cannot be wiped. The `hatch` commands avoid the
  browser entirely.
- **The vault locks on wake, not before sleep:** while the computer sleeps, its
  keys are still in memory (on disk during hibernation, where only full-disk
  encryption such as FileVault, BitLocker or LUKS protects them).
- **No program protects against malware** already running on your computer.
- **Not yet independently audited.** Besides the author's own, reviews so far
  were done by AI models during development; no human cryptographer or security firm has audited the
  code. The packages are not code-signed. Installers are built for macOS
  (Apple Silicon), Windows and Linux, and CI tests all three; day-to-day use so
  far has been on macOS.

### Post-quantum status

Hatchlock uses no public-key cryptography, so the move to post-quantum cryptography
requires no change to it: vaults, tokens, passwords and key files stay valid. The algorithms, their strength against quantum computers and the date of the last
review are in [SECURITY.md](SECURITY.md#cryptography).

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
├── crypto/      Argon2id, scrypt, HKDF, HMAC, key file, secret handling
├── password/    character classes, policy with exact entropy, uniform encoding
├── token/       token model and versioned text format
├── vault/       encrypted SQLite vault: data key, records, manifest, vaults, file lock
├── importer/    CSV import (Bitwarden, 1Password, Apple, Proton Pass, Chrome, Firefox) and export
├── age/         age v1 file format (passphrase/scrypt only) for encrypted exports
├── web/         local HTTP server: request guard, API, static files
├── cli/         hatch commands and token mode
└── legacy/      read-only support for the very first token format
web/             React + TypeScript frontend (Vite)
packaging/       native installers (jpackage) and app icons
docs/API.md      HTTP API between frontend and backend
DESIGN.md        security design and reasoning
```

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
