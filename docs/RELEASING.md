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
that pull request makes Release Please tag `vX.Y.Z` and create the GitHub Release with
the notes **as a draft**. The same workflow run then builds and tests on Linux, macOS and
Windows (`mvn -B verify`, all tests), packages the tested jar with `jpackage`
(`Package.java --no-build --installers`, with its own Java runtime, so users need neither Java nor
Maven nor Node), attests the build provenance of every file, uploads the files and
`SHA256SUMS.txt` to the draft, checks that every file is there and only then
**publishes** the release. So a published release (and the *latest* release the README
links to) always has its files; if anything fails, the release stays a draft that only
maintainers see.

Drafts are set in `release-please-config.json`: `"draft": true` and
`"force-tag-creation": true`. GitHub creates the tag of a draft release only when it is
published; without the tag, Release Please would not find the draft as the latest
release (it reads releases through their tags) and would compute the next version and
changelog from the release before it. With `force-tag-creation` Release Please creates
the tag `vX.Y.Z` itself, at the release commit, together with the draft, so the version
history, the packaging jobs (which check out `refs/tags/vX.Y.Z`) and the published release
all use the same tag. Both options exist since release-please 17 (the pinned
`release-please-action` v5.0.0 bundles 17.6.0).

The packaging runs in the same workflow because a tag or release created with the
workflow's `GITHUB_TOKEN` starts no other workflow. There is no tag-push trigger, so a
release is never built twice.

The workflow uses no caches, does not keep Git credentials after checkout, pins every
action to a commit SHA and grants write access only where needed: `contents`,
`pull-requests` and `issues` (labels) to Release Please, `id-token` and `attestations` to
the job that attests, `contents` to the job that uploads the files and publishes the release.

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
3. **Refresh the Public Suffix List** in a pull request of its own before the release pull
   request is merged (see [below](#refresh-the-public-suffix-list)).
4. **Check locally** (optional), the same steps as the workflow on the release branch:
   `mvn clean verify`, then `java packaging/Package.java --no-build` (see below) and start
   the app image once. The installers themselves are built only by the workflow.
5. **Merge the release pull request** (squash). Release Please creates the tag `vX.Y.Z`
   and the GitHub Release with the notes as a draft; the packages follow in the same
   workflow run.
6. **Watch** the *Release* workflow in the Actions tab. The draft is visible to
   maintainers right away; installers, jar, `SHA256SUMS.txt` and attestations appear on
   it as the packaging, attest and upload jobs finish, and the last step publishes it
   (about 15 to 20 minutes in all).

Between releases `pom.xml` keeps the version of the last release; there are no
`-SNAPSHOT` versions any more. The workflow checks that the tag is exactly `v` + the pom
version (`Package.java --print-version`) before it builds. The version field at the top of
`web/package-lock.json` is not updated by Release Please (its JSON path cannot address the
root package safely); `npm ci` ignores it, and the next `npm install` brings it in line.

### Refresh the Public Suffix List

Matching logins to web pages uses a snapshot of the [Public Suffix List](https://publicsuffix.org/list/)
in the jar (`src/main/resources/app/hatchlock/vault/public_suffix_list.dat`, DESIGN.md 9.17); the app
never fetches it. The list changes several times a week, and a suffix added after the snapshot makes
two sites look like one until the next release, so every release ships a fresh copy:

```sh
curl -fsSL -o src/main/resources/app/hatchlock/vault/public_suffix_list.dat \
  https://publicsuffix.org/list/public_suffix_list.dat
grep -m2 -E '^// (VERSION|COMMIT):' src/main/resources/app/hatchlock/vault/public_suffix_list.dat
```

Take it only from that address (the list asks for it), keep the file unchanged, put the new
`VERSION`, `COMMIT` and date into the *Public Suffix List* entry of `NOTICE`, read the diff of the
list (a wrong rule merges or splits sites), run `mvn verify` and merge it as
`build: refresh the Public Suffix List`.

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
(`gh release upload --clobber`) and checksums; a release that is still a draft is
published at the end, one that is published already stays as it is (so a repeated run for
an older release never makes it the latest). A run started on another branch stops
right away. Equivalent with the GitHub CLI:
`gh workflow run release.yml -f tag=v1.0.0`.

If the code itself is broken, do not move the tag: fix it with a `fix:` pull request and
release the next patch version. Delete or edit the broken release on GitHub if it has no
usable files.

### When the release appears

Release Please creates the release as a draft as soon as the release pull request is
merged; the workflow publishes it when the installers, checksums and attestations are
uploaded (about 15–20 minutes, longer if GitHub has no macOS runner free). Until then
users see the previous release as the latest one, with its files. If packaging fails, the
draft stays a draft: package it again as described above, which publishes it at the end.
Do not publish a draft by hand before its files are there.

A pre-release (a version with a suffix) is published as a pre-release, as before, and is
never marked *latest*. A normal release is marked *latest* only if its version is above
every published release; a draft of an older version published later (for example
`v1.5.0` packaged again after `v1.5.1` is out) is published without taking that mark, so
the *latest release* link of the README and the app always points to the newest version.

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
`java.net.http`, `java.sql`, `jdk.httpserver`, `jdk.management`, `jdk.net`, `jdk.charsets`); `Package.java` checks this list against
`jdeps` on every build.

The packages are **not code-signed** (no Apple Developer ID, no Windows certificate), so
macOS Gatekeeper and Windows SmartScreen warn on the first start of every new version. The
[install guide](install.md) ([Install](install.md#download) and [Update](install.md#update))
explains how to proceed and how to verify a download.

## Build a package locally

On the OS you want a package for (jpackage cannot cross-build), with the tools from
`mise.toml`:

```sh
java packaging/Package.java               # mvn package -DskipTests, then the app image
java packaging/Package.java --no-build    # reuse target/hatchlock.jar (after mvn verify)
java packaging/Package.java --image-only  # the same as no option (kept for scripts)
java packaging/Package.java --help        # all options
```

Without `--no-build` the script builds the jar itself **without running the tests**, for a
quick local check. Releases never take that path: the workflow runs `mvn -B verify` first
and packages that tested jar with `--no-build --installers`.

**Locally the script builds only the app image** (`target/jpackage/image`), the same
jpackage step and module check as a release. The installers (`.dmg`; `.msi` and `.zip`;
`.deb` and `.tar.gz`, in `target/dist`) are built only with `--installers`, and only in CI
(`CI=true` or `GITHUB_ACTIONS=true`); elsewhere `--installers` stops with an error unless
`--allow-local-installers` is added too, which prints a warning. Build installers in CI,
not on your machine. The reason is the macOS `.dmg` step: jpackage creates a read-write disk
image of the app, mounts it below `target/jpackage`, and runs an AppleScript with `osascript`
that makes Finder open the volume in a window (Hatchlock.app next to a link to
`/Applications`, the usual drag-to-install layout), arranges it, and creates that link with
`ln -s`. A local run of this step on a developer Mac has ended with a development build in
`/Applications/Hatchlock.app`, replacing the installed app. jpackage's own code (JDK 25,
`MacDmgPackager` and `DMGsetup.scpt`) copies nothing into the install location; the only
thing it writes there is the link, and with a plain `ln -s` an `Applications` link that
already exists in the folder makes `ln` put the new link *into* `/Applications`. How the
whole app got there is not known; the likeliest explanations are the Finder window that
pops up mid-build looking exactly like an installer (a drag or a Finder action on it
installs the build) or a stray mount. Hence: no installers on a machine with a real
installation. For the `.dmg`, `Package.java` passes `--resource-dir packaging/macos`, so
jpackage uses `packaging/macos/Hatchlock-dmg-setup.scpt` instead of its own script: the
same layout, but the link is only created inside the mounted image (the folder must be a
mount point, the link must not exist yet, and `ln -n` never follows an existing link).
When jpackage is updated, compare this file with the new `DMGsetup.scpt`
(`jimage extract --include 'regex:.*DMGsetup.*' "$JAVA_HOME/lib/modules"`).

Without mise activated, prefix each command with `mise x --`. The app image is in
`target/jpackage/image`, the installers of a CI run in `target/dist`. Quick check of a macOS
image:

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
