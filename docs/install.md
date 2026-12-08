# Install and update

How to install Hatchlock on macOS, Windows and Linux, check the download, build it from source and update it.

## Download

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

## macOS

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

## Windows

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

## Linux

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

## Verify the download (optional)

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
[RELEASING.md](RELEASING.md#what-the-workflow-produces).

## Why is Hatchlock not signed?

Code signing costs a yearly fee (the Apple Developer Program for macOS, a
code-signing certificate for Windows), and Hatchlock does not pay for it for
now. Instead, the attestations above show where a file comes from, and the
checksums show that it arrived intact.

## Build from source

You need Java 25, Maven and Node; [mise](https://mise.jdx.dev) installs the pinned versions.

```sh
git clone https://github.com/src-dbgr/hatchlock.git
cd hatchlock
mise install          # Java, Maven and Node as pinned in mise.toml
mvn clean verify      # build and test (without mise activated: mise x -- mvn clean verify)
./hatch               # opens the vault in your browser (Windows: hatch.cmd)
```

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
   [Backup, new computer, export](backup.md)).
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

### The vault format of version 2.0

Version 2.0 stores vaults in a new format (format 6, with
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

### Where your vaults are

Your vaults are not part of the app. They are in your home folder, in
`~/.hatchlock/` (macOS and Linux) or `%USERPROFILE%\.hatchlock\` (Windows), so
updating, replacing or uninstalling the app never touches them. Vaults from
before the rename keep working from the old folder `~/.seed-perm-pw-mgr/`,
which is used as long as there is no folder `~/.hatchlock/`; to switch, quit
the app and rename the folder to `.hatchlock`. Once both exist, `hatch vaults`
tells you where the old one is.

### The vault format of version 2.1

Version 2.1 stores vaults in format 7 (entries with kinds,
fields, one-time codes, a trash and attachments). A vault of format 6 (or older) is updated the
same way as above: at the first unlock in the browser app or with `hatch` in a terminal, after a
checked copy in `backups/<vault>-before-format-7-….db`, in one step that either completes or
leaves the old file as it was; no password changes, and in the same cases as above the vault
stays read-only in its old format instead. Notes too long to leave room for later changes are
moved into a hidden field "Notes" (the app names the entries; `hatch notes` shows them). Versions
2.0 and older cannot open an updated vault (2.0 and 1.5 say that a newer version is needed,
older ones do not start on it), so again **update Hatchlock on every computer that uses the
vault**.
