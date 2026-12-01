# Releasing

A release is a Git tag `vX.Y.Z`. Pushing it runs `.github/workflows/release.yml`, which
builds and tests on Linux, macOS and Windows (`mvn -B verify`, all tests), packages the
tested jar with `jpackage` (`Package.java --no-build`, with its own Java runtime, so users
need neither Java nor Maven nor Node), attests the build provenance of every file and
publishes everything as a GitHub Release.

The workflow uses no caches, does not keep Git credentials after checkout, pins every
action to a commit SHA and grants write access only where needed: `id-token` and
`attestations` to the job that attests, `contents` to the job that creates the release.

## Cut a release

1. **Version.** Set the release version in `pom.xml` (remove `-SNAPSHOT`), e.g. `1.2.0`.
   The tag must be exactly `v` + this version, or the workflow stops. A version with a
   suffix such as `1.2.0-rc1` (tag `v1.2.0-rc1`) becomes a *pre-release*; the installers
   then carry the numeric part `1.2.0` (jpackage accepts only numbers).
2. **Changelog.** Add a section to `CHANGELOG.md`; it becomes the release notes:

   ```markdown
   ## [1.2.0] - 2027-01-15
   ### Added
   - ...
   ```

   Headings `## [1.2.0]`, `## 1.2.0` and `## v1.2.0` are recognised; the section ends at
   the next `## `. Without a matching section GitHub generates the notes from the commits.
3. **Check locally** (optional), the same steps as the workflow: `mvn clean verify`, then
   `java packaging/Package.java --no-build` (see below) and start the package once.
4. **Commit, tag, push:**

   ```sh
   git commit -am "Release 1.2.0"
   git tag -a v1.2.0 -m "Hatchlock 1.2.0"
   git push origin main v1.2.0
   ```

5. **Watch** the *Release* workflow in the Actions tab. When it is green, the release is
   published under *Releases*. If a job fails, fix the problem, delete the tag
   (`git push --delete origin v1.2.0 && git tag -d v1.2.0`) and tag again.
6. **Next version:** set `pom.xml` to the next snapshot, e.g. `1.3.0-SNAPSHOT`, and commit.

## What the workflow produces

| File | Built on | Content |
|---|---|---|
| `hatchlock-X.Y.Z-macos-arm64.dmg` | `macos-latest` (Apple Silicon) | `Hatchlock.app` to drag into Applications |
| `hatchlock-X.Y.Z-windows-x64.msi` | `windows-latest` | per-user installer with Start menu entry (needs WiX, preinstalled on the runner; the job fails without it) |
| `hatchlock-X.Y.Z-windows-x64.zip` | `windows-latest` | the same app as a folder, no installation |
| `hatchlock-X.Y.Z-linux-x64.deb` | `ubuntu-latest` | Debian/Ubuntu package, installs to `/opt/hatchlock` |
| `hatchlock-X.Y.Z-linux-x64.tar.gz` | `ubuntu-latest` | the same app as a folder |
| `hatchlock-X.Y.Z.jar` | `ubuntu-latest` | the shaded jar for `java -jar` (needs Java 25) |
| `SHA256SUMS.txt` | | SHA-256 of all files above |

Each file except `SHA256SUMS.txt` has a signed build provenance attestation that ties it
to this repository, the tag and the workflow run. Check a download with the GitHub CLI:
`gh attestation verify hatchlock-1.2.0-linux-x64.deb --repo src-dbgr/hatchlock`.

Every package contains two launchers that run the same program: **Hatchlock** (starts
the vault in the browser) and **hatch** (the command line, `hatch --help`; on Windows a
console program). The memory-hardening JVM options from `HardenedJvm.FLAGS` are built
into both launchers, so the app starts hardened directly and never relaunches itself.
The runtime contains only the modules the app needs (`java.base`, `java.management`,
`java.net.http`, `java.sql`, `jdk.httpserver`, `jdk.charsets`); `Package.java` checks this list against
`jdeps` on every build.

The packages are **not code-signed** (no Apple Developer ID, no Windows certificate), so
macOS Gatekeeper and Windows SmartScreen warn on the first start. The install text below
explains how to proceed.

## Build a package locally

On the OS you want a package for (jpackage cannot cross-build), with the tools from
`mise.toml`:

```sh
java packaging/Package.java               # mvn package -DskipTests, then the packages
java packaging/Package.java --no-build    # reuse target/hatchlock.jar (what the workflow does after mvn verify)
java packaging/Package.java --image-only  # only the app image, fastest check
java packaging/Package.java --help        # all options
```

Without `--no-build` the script builds the jar itself **without running the tests**, for a
quick local package. Releases never take that path: the workflow runs `mvn -B verify` first
and packages that tested jar with `--no-build`.

Without mise activated, prefix each command with `mise x --`. The output is in
`target/dist`, the app image in `target/jpackage/image`. Quick check of a macOS image:

```sh
app="target/jpackage/image/Hatchlock.app/Contents/MacOS"
"$app/hatch" --help
"$app/hatch" vaults --vault /tmp/try/x.db
"$app/hatch" --no-browser --vault /tmp/try/x.db  # prints the address; Ctrl+C stops it
```

Linux needs `fakeroot` and `dpkg-deb` for the .deb; Windows needs the
[WiX Toolset](https://wixtoolset.org) for the .msi (without it only the zip is built, with a
warning; `--require-msi`, which the release workflow uses, makes that an error).

## Install (text for the README)

> Download the file for your system from the
> [latest release](https://github.com/src-dbgr/hatchlock/releases/latest). Java is
> included; nothing else is needed. Unlocking a vault needs about 1.5 GB of free memory.
>
> **macOS** (Apple Silicon)
> 1. Open `hatchlock-…-macos-arm64.dmg` and drag **Hatchlock** into *Applications*.
> 2. The app is not signed by Apple, so the first start is blocked ("Apple could not
>    verify …"). Click *Done*, open *System Settings → Privacy & Security*, scroll down
>    and click **Open Anyway** next to "Hatchlock", then confirm. This is needed only once.
>    (Alternatively in the Terminal: `xattr -dr com.apple.quarantine "/Applications/Hatchlock.app"`.)
> 3. Command line: the `hatch` command is
>    `/Applications/Hatchlock.app/Contents/MacOS/hatch`. To call it as `hatch`:
>    `sudo ln -s "/Applications/Hatchlock.app/Contents/MacOS/hatch" /usr/local/bin/hatch`
>
> **Windows** (64-bit)
> 1. Run `hatchlock-…-windows-x64.msi`. The installer is not signed, so SmartScreen may
>    show "Windows protected your PC": click **More info → Run anyway**.
> 2. It installs for your user only (no administrator rights), by default to
>    `%LOCALAPPDATA%\Hatchlock`, and adds **Hatchlock** to the Start menu.
> 3. Command line: use `hatch.exe` in that folder, e.g.
>    `"%LOCALAPPDATA%\Hatchlock\hatch.exe" list`, or add the folder to your `PATH`
>    (*Settings → System → About → Advanced system settings → Environment Variables*).
>    `Hatchlock.exe` itself prints nothing to a terminal.
> 4. Without installing: unzip `hatchlock-…-windows-x64.zip` and start `Hatchlock.exe`
>    (or `hatch.exe`) in the extracted folder.
>
> **Linux** (x64, Debian/Ubuntu)
> 1. `sudo apt install ./hatchlock-…-linux-x64.deb` installs to `/opt/hatchlock` and adds
>    **Hatchlock** to the application menu.
> 2. Command line: `sudo ln -s /opt/hatchlock/bin/hatch /usr/local/bin/hatch`, then `hatch --help`.
> 3. Other distributions: unpack `hatchlock-…-linux-x64.tar.gz` and run
>    `"Hatchlock/bin/hatch"` (or `"Hatchlock/bin/Hatchlock"`).
>
> **Check the download** (optional): compare with `SHA256SUMS.txt` from the release:
> `shasum -a 256 -c SHA256SUMS.txt --ignore-missing` (macOS),
> `sha256sum -c SHA256SUMS.txt --ignore-missing` (Linux),
> `Get-FileHash .\hatchlock-…-windows-x64.msi` (Windows PowerShell).
>
> Your vaults stay in `~/.hatchlock/` (Windows: `%USERPROFILE%\.hatchlock\`),
> so updating or uninstalling the app never touches them. Vaults from before the
> rename keep working from the old folder `~/.seed-perm-pw-mgr/` as long as there is
> no folder `~/.hatchlock/`; to switch, quit the app and rename the folder.
