# Changelog

## [1.0.0-rc3] - 2026-12-01

First release candidate of Hatchlock (formerly Seed Perm) with native
installers. Please report problems with the packages before 1.0.0.

### Added
- Encrypted vault with a random data key, protected by the master passphrase and
  an optional key file (Argon2id). Older vaults are re-keyed once on unlock.
- Generated passwords, derived from the vault key and a per-entry token, and
  saved passwords for existing logins, with a history of previous passwords.
- CSV import (Bitwarden, 1Password, Chrome/Edge/Brave, Firefox, generic CSV) with
  duplicate detection, in one transaction.
- Several vaults: create, switch, rename, back up, delete; change the master
  passphrase; turn the key file on or off.
- Local web app (only reachable from this computer) and the `hatch` command line,
  including `hatch get --copy` with automatic clipboard clearing.
- Native packages with their own Java runtime: macOS (.dmg), Windows (.msi, .zip),
  Linux (.deb, .tar.gz), plus the jar, SHA-256 checksums and build provenance
  attestations.

### Changed
- Renamed from Seed Perm to Hatchlock: the command line is now `hatch`, the
  packages are `hatchlock-…` with the app Hatchlock, and the default vault folder
  is `~/.hatchlock`. As long as there is no folder `~/.hatchlock`, the old folder
  `~/.seed-perm-pw-mgr` is still used as it is (nothing is moved; to switch, quit
  the app and rename it). Once both exist, `hatch vaults` points to the old one.
  `spm1:` tokens, `spmk1:` key files and existing vaults are unchanged.

### Known limitations
- The packages are not code-signed; macOS and Windows warn on the first start.
- A local program can flood the web app until it locks the vault and stops
  (no data loss); see DESIGN.md.
