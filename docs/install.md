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
permission (*System Settings → Privacy & Security → App Management*).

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

1. **Back up your vaults** before you update. While the app runs: *Vault ▾ → Manage vaults… → Back up*.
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

### Where your vaults are

Your vaults are not part of the app. They are in your home folder, in
`~/.hatchlock/` (macOS and Linux) or `%USERPROFILE%\.hatchlock\` (Windows), so
updating, replacing or uninstalling the app never touches them.
