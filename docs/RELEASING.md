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
   git tag -a v1.2.0 -m "Seed Perm 1.2.0"
   git push origin main v1.2.0
   ```

5. **Watch** the *Release* workflow in the Actions tab. When it is green, the release is
   published under *Releases*. If a job fails, fix the problem, delete the tag
   (`git push --delete origin v1.2.0 && git tag -d v1.2.0`) and tag again.
6. **Next version:** set `pom.xml` to the next snapshot, e.g. `1.3.0-SNAPSHOT`, and commit.

## What the workflow produces

| File | Built on | Content |
|---|---|---|
| `seed-perm-X.Y.Z-macos-arm64.dmg` | `macos-latest` (Apple Silicon) | `Seed Perm.app` to drag into Applications |
| `seed-perm-X.Y.Z-windows-x64.msi` | `windows-latest` | per-user installer with Start menu entry (needs WiX, preinstalled on the runner; the job fails without it) |
| `seed-perm-X.Y.Z-windows-x64.zip` | `windows-latest` | the same app as a folder, no installation |
| `seed-perm-X.Y.Z-linux-x64.deb` | `ubuntu-latest` | Debian/Ubuntu package, installs to `/opt/seed-perm` |
| `seed-perm-X.Y.Z-linux-x64.tar.gz` | `ubuntu-latest` | the same app as a folder |
| `seed-perm-X.Y.Z.jar` | `ubuntu-latest` | the shaded jar for `java -jar` (needs Java 25) |
| `SHA256SUMS.txt` | | SHA-256 of all files above |

Each file except `SHA256SUMS.txt` has a signed build provenance attestation that ties it
to this repository, the tag and the workflow run. Check a download with the GitHub CLI:
`gh attestation verify seed-perm-1.2.0-linux-x64.deb --repo src-dbgr/seed-perm-pw-mgr`.

Every package contains two launchers that run the same program: **Seed Perm** (starts
the vault in the browser) and **spm** (the command line, `spm --help`; on Windows a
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
java packaging/Package.java --no-build    # reuse target/seed-perm-pw-mgr.jar (what the workflow does after mvn verify)
java packaging/Package.java --image-only  # only the app image, fastest check
java packaging/Package.java --help        # all options
```

Without `--no-build` the script builds the jar itself **without running the tests**, for a
quick local package. Releases never take that path: the workflow runs `mvn -B verify` first
and packages that tested jar with `--no-build`.

Without mise activated, prefix each command with `mise x --`. The output is in
`target/dist`, the app image in `target/jpackage/image`. Quick check of a macOS image:

```sh
app="target/jpackage/image/Seed Perm.app/Contents/MacOS"
"$app/spm" --help
"$app/spm" vaults --vault /tmp/try/x.db
"$app/spm" --no-browser --vault /tmp/try/x.db   # prints the address; Ctrl+C stops it
```

Linux needs `fakeroot` and `dpkg-deb` for the .deb; Windows needs the
[WiX Toolset](https://wixtoolset.org) for the .msi (without it only the zip is built, with a
warning; `--require-msi`, which the release workflow uses, makes that an error).

## Install (text for the README)

> Download the file for your system from the
> [latest release](https://github.com/src-dbgr/seed-perm-pw-mgr/releases/latest). Java is
> included; nothing else is needed. Unlocking a vault needs about 1.5 GB of free memory.
>
> **macOS** (Apple Silicon)
> 1. Open `seed-perm-…-macos-arm64.dmg` and drag **Seed Perm** into *Applications*.
> 2. The app is not signed by Apple, so the first start is blocked ("Apple could not
>    verify …"). Click *Done*, open *System Settings → Privacy & Security*, scroll down
>    and click **Open Anyway** next to "Seed Perm", then confirm. This is needed only once.
>    (Alternatively in the Terminal: `xattr -dr com.apple.quarantine "/Applications/Seed Perm.app"`.)
> 3. Command line: the `spm` command is
>    `/Applications/Seed Perm.app/Contents/MacOS/spm`. To call it as `spm`:
>    `sudo ln -s "/Applications/Seed Perm.app/Contents/MacOS/spm" /usr/local/bin/spm`
>
> **Windows** (64-bit)
> 1. Run `seed-perm-…-windows-x64.msi`. The installer is not signed, so SmartScreen may
>    show "Windows protected your PC": click **More info → Run anyway**.
> 2. It installs for your user only (no administrator rights), by default to
>    `%LOCALAPPDATA%\Seed Perm`, and adds **Seed Perm** to the Start menu.
> 3. Command line: use `spm.exe` in that folder, e.g.
>    `"%LOCALAPPDATA%\Seed Perm\spm.exe" list`, or add the folder to your `PATH`
>    (*Settings → System → About → Advanced system settings → Environment Variables*).
>    `Seed Perm.exe` itself prints nothing to a terminal.
> 4. Without installing: unzip `seed-perm-…-windows-x64.zip` and start `Seed Perm.exe`
>    (or `spm.exe`) in the extracted folder.
>
> **Linux** (x64, Debian/Ubuntu)
> 1. `sudo apt install ./seed-perm-…-linux-x64.deb` installs to `/opt/seed-perm` and adds
>    **Seed Perm** to the application menu.
> 2. Command line: `sudo ln -s /opt/seed-perm/bin/spm /usr/local/bin/spm`, then `spm --help`.
> 3. Other distributions: unpack `seed-perm-…-linux-x64.tar.gz` and run
>    `"Seed Perm/bin/spm"` (or `"Seed Perm/bin/Seed Perm"`).
>
> **Check the download** (optional): compare with `SHA256SUMS.txt` from the release:
> `shasum -a 256 -c SHA256SUMS.txt --ignore-missing` (macOS),
> `sha256sum -c SHA256SUMS.txt --ignore-missing` (Linux),
> `Get-FileHash .\seed-perm-…-windows-x64.msi` (Windows PowerShell).
>
> Your vaults stay in `~/.seed-perm-pw-mgr/` (Windows: `%USERPROFILE%\.seed-perm-pw-mgr\`),
> so updating or uninstalling the app never touches them.
