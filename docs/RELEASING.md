# Releasing

Releases are automated with [Release Please](https://github.com/googleapis/release-please)
and `.github/workflows/release.yml`. Nobody edits version numbers, writes the changelog or
pushes tags by hand: the version and the release notes come from the commit messages on
`main`, which are [Conventional Commits](https://www.conventionalcommits.org/) (see
[CONTRIBUTING.md](../CONTRIBUTING.md)).

On every push to `main` the *Release* workflow runs Release Please. It keeps one open
**release pull request** ("chore(main): release X.Y.Z") up to date: the next version in
`pom.xml` (the line marked `x-release-please-version`), `web/package.json` and
`.release-please-manifest.json`, and a new section at the top of `CHANGELOG.md`. Merging
that pull request makes Release Please tag `vX.Y.Z` and publish the GitHub Release with
the notes. The same workflow run then builds and tests on Linux, macOS and Windows
(`mvn -B verify`, all tests), packages the tested jar with `jpackage`
(`Package.java --no-build`, with its own Java runtime, so users need neither Java nor
Maven nor Node), attests the build provenance of every file and uploads the files and
`SHA256SUMS.txt` to the release.

The packaging runs in the same workflow because a tag or release created with the
workflow's `GITHUB_TOKEN` starts no other workflow. There is no tag-push trigger, so a
release is never built twice.

The workflow uses no caches, does not keep Git credentials after checkout, pins every
action to a commit SHA and grants write access only where needed: `contents`,
`pull-requests` and `issues` (labels) to Release Please, `id-token` and `attestations` to
the job that attests, `contents` to the job that uploads the files.

## Cut a release

1. **Merge pull requests** into `main` with *Squash and merge*. The pull request title
   becomes the commit message, so it must be a Conventional Commit (the *PR title* check
   enforces this), e.g. `feat: import KeePass CSV` or `fix: keep the clipboard timer after
   a reload`. `feat` raises the minor version, `fix`, `security` and `perf` the patch
   version, a `!` after the type (`feat!: ...`) or a `BREAKING CHANGE:` footer the major
   version.
2. **Release pull request.** Release Please opens or updates the release pull request
   after each push. A release pull request appears only once there is at least one commit
   that shows up in the notes (`feat`, `fix`, `security`, `perf`, `revert`, `docs`,
   `build`; `chore`, `ci`, `refactor`, `test` and `style` are hidden). Check the proposed
   version and `CHANGELOG.md` in it. Release Please regenerates the pull request on every
   push, so do not edit it by hand; to reword an entry, add a block
   `BEGIN_COMMIT_OVERRIDE` … `END_COMMIT_OVERRIDE` with the corrected message to the
   description of the merged pull request it came from, then push anything to `main`.
3. **Check locally** (optional), the same steps as the workflow on the release branch:
   `mvn clean verify`, then `java packaging/Package.java --no-build` (see below) and start
   the package once.
4. **Merge the release pull request** (squash). Release Please creates the tag `vX.Y.Z`
   and the GitHub Release with the notes; the packages follow in the same workflow run.
5. **Watch** the *Release* workflow in the Actions tab. The release is visible right
   away; installers, jar, `SHA256SUMS.txt` and attestations appear when the packaging,
   attest and upload jobs are green (about 15 to 20 minutes).

Between releases `pom.xml` keeps the version of the last release; there are no
`-SNAPSHOT` versions any more. The workflow checks that the tag is exactly `v` + the pom
version (`Package.java --print-version`) before it builds. The version field at the top of
`web/package-lock.json` is not updated by Release Please (its JSON path cannot address the
root package safely); `npm ci` ignores it, and the next `npm install` brings it in line.

### Choosing a version yourself

Normally Release Please derives the next version from the commits. To choose it yourself
(as for the first release, 1.0.0), add `"release-as": "X.Y.Z"` to the `"."` package in
`release-please-config.json`, merge the release pull request, and **remove the line again
in a `chore:` pull request right after that release**, otherwise Release Please keeps
proposing the same version.

### Pre-releases

Pre-releases are cut on purpose, not by default: set `"release-as": "1.1.0-rc1"` in
`release-please-config.json` and merge the release pull request; for the next candidate
change it to `1.1.0-rc2`. **For the final release set `"release-as": "1.1.0"`** and remove
the line only after that stable release is out: Release Please keeps the suffix of the last
version when it computes the next one, so without the line a `feat` after `1.1.0-rc1`
would propose `1.2.0-rc1` and the stable `1.1.0` would never come. Because of
`"prerelease": true` in the config, a version with a suffix is published as a GitHub
*pre-release* (versions without a suffix stay normal releases). The installers carry the
numeric part `1.1.0` (jpackage accepts only numbers).

### Package an existing release again

If a packaging job could not run (e.g. no macOS runner was available) or failed for a
reason outside the code, repeat only packaging, attestation and upload: *Actions →
Release → Run workflow*, enter the tag (e.g. `v1.0.0`) and run it on `main`. The workflow
accepts only a tag of the form `vX.Y.Z` or `vX.Y.Z-suffix` that has a GitHub Release,
checks out that tag, rebuilds and tests everything, and replaces the release files
(`gh release upload --clobber`) and checksums. A run started on another branch stops
right away. Equivalent with the GitHub CLI:
`gh workflow run release.yml -f tag=v1.0.0`.

If the code itself is broken, do not move the tag: fix it with a `fix:` pull request and
release the next patch version. Delete or edit the broken release on GitHub if it has no
usable files.

### When the files appear

Release Please publishes the release as soon as the release pull request is merged; the
installers, checksums and attestations follow when packaging is done (about 15–20
minutes, longer if GitHub has no macOS runner free). Until then the release page has no
files; if packaging fails, package it again as described above.

### Repository settings this relies on

- *Settings → General → Pull Requests*: allow only *squash merging*, default commit message
  *Pull request title* (or *Pull request title and description*).
- *Settings → Actions → General → Workflow permissions*: *Read repository contents and
  packages permissions* as the default (every workflow declares what it needs), and *Allow
  GitHub Actions to create and approve pull requests* (Release Please opens the release
  pull request).
- *Settings → Advanced Security → Private vulnerability reporting*: enabled, so the
  *Report a vulnerability* button that [SECURITY.md](../SECURITY.md) refers to exists.
- *Settings → Rules → Rulesets → Protect main*: changes to `main` only through pull
  requests (squash), required checks *Build and test (ubuntu-latest)*, *Build and test
  (windows-latest)* and *Conventional Commit title*, no force pushes, no deletion. macOS is
  not required because GitHub's macOS runners are sometimes not available for a long time;
  it still runs on every pull request and before every release. Repository admins may
  bypass the rules, but only through a pull request.
- A release pull request opened with the `GITHUB_TOKEN` does not start the required checks
  (GitHub does not start workflows for events caused by that token). It only changes the
  version and the changelog, so merge it either after closing and reopening it (that starts
  the checks) or as an admin with *Merge without waiting for requirements to be met*
  (`gh pr merge <number> --squash --admin`).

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
to this repository, the release workflow, the commit it was built from and the workflow
run. Check a download with the GitHub CLI:

```sh
gh attestation verify hatchlock-1.2.0-linux-x64.deb --repo src-dbgr/hatchlock \
  --signer-workflow src-dbgr/hatchlock/.github/workflows/release.yml
```

A release packaged again by hand (see above) gets new files and new attestations; the
checksums in `SHA256SUMS.txt` always belong to the files currently on the release.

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

The app icons in `packaging/icons` (`icon.png`, `icon.icns`, `icon.ico`) are committed
renders of `packaging/icons/icon.svg`; after changing the SVG, re-render them on a Mac with
Google Chrome via `node packaging/icons/render-icons.mjs`.

## Install (text for the README)

> Download the file for your system from the
> [latest release](https://github.com/src-dbgr/hatchlock/releases/latest). Java is
> included; nothing else is needed. Unlocking a vault needs about 1.5 GB of free memory.
>
> **macOS** (Apple Silicon)
> 1. Open `hatchlock-…-macos-arm64.dmg` and drag **Hatchlock** into *Applications*.
> 2. The app is not signed by Apple, so the first start is blocked ("Apple could not
>    verify …"). Click *Done*, open *System Settings → Privacy & Security*, scroll down
>    and click **Open Anyway** next to "Hatchlock", then confirm. This is needed once for each
>    new version. (Alternatively in the Terminal: `xattr -dr com.apple.quarantine
>    "/Applications/Hatchlock.app"`; if it says "Operation not permitted", give Terminal the
>    *App Management* permission (*System Settings → Privacy & Security → App Management*).
>    Up to version 1.2.0 it also prints "Permission denied" for the license files of the
>    bundled Java runtime, which is harmless.)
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
