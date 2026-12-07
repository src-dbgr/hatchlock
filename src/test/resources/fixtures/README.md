# Vault fixtures

Throwaway vaults for the update and downgrade tests (docs/concepts/unlock-and-recovery.md,
section 15.11). They hold no real data: every passphrase and key file here is published
on purpose. Never put a real vault into this folder.

## `format6/`: vaults of format 6, made by this version

`vault.db` and `keyed.db` (with `keyed.key`) hold the same entries as the released fixtures
below, made by the jar of 2.0 with `format6/make-format6-fixture.sh` (input piped in,
`user.home` a fresh folder, every vault given with `--vault`), so they are written in vault
format 6 (docs/vault-format-6.md): one master slot (with the key file in `keyed.db`) and the
state record of a vault created as format 6. Master passphrase: `fixture master passphrase`.
`expected.tsv` as below. `Format6FixtureTest` opens both with real Argon2id and compares every
value; a second implementation of format 6 must do the same. From format 7 on it opens them
read-only without a terminal (nothing written), then updates them to format 7 with an interactive
unlock and compares every value again. Together with the known-answer
vectors in `../vectors/` (`format6-vectors.json`) they pin the format.

```sh
mvn -DskipTests package
src/test/resources/fixtures/format6/make-format6-fixture.sh /tmp/hatchlock-fixtures target/hatchlock.jar
```

## `format7/`: vaults of format 7, made by this version

`vault.db` is a vault of format 7 (docs/vault-format-7.md) with every entry kind and field kind,
a trashed entry, a tombstone, an attachment, notes moved by the update and an entry of a later
version; `format6.db` is the format 6 vault it was updated from. Master passphrase:
`fixture master passphrase`; the recovery code, also published, is in `format7/README.md`.
`expected.json` holds every value the app shows of both, and of `format6.db` after the update.
`Format7FixtureTest` opens both with real Argon2id, compares every value and updates
`format6.db`; it also made them (`-Dhatchlock.writeFixtures=<folder>`, see `format7/README.md`).
Together with `../vectors/format7-vectors.json` they pin format 7.

## `newer/`: stand-ins for vaults of a newer format

`format8.db` and `format9.db` stand in for vaults written by a newer Hatchlock. Formats 8 and 9
do not exist: these are not real vaults, but the table layout of format 6 with fixed
pseudo-random bytes in every record and `PRAGMA user_version` 8 and 9. That is all this version
can see of a newer vault: it reads the version, shows the state `TOO_NEW` and writes nothing
(DESIGN.md, section 9.11). (Before format 6 existed, they were `format6.db` and `format7.db`;
before format 7 existed, `format7.db` and `format8.db`. The results of the downgrade check below
are from that time.)

Made by `python3 newer/make-newer-fixtures.py` (Python's own `sqlite3` module, no other
input). Tests: `TooNewVaultTest`, `TooNewCliTest`, `WebServerTest`, all of which assert
that the file stays byte-identical.

**Downgrade check with the released jars.** `newer/check-old-versions.sh` runs released
jars (and, given its path, the jar of this checkout) against copies of the real format 6
fixture (`format6/vault.db`), the real format 7 fixture (`format7/vault.db`) and of
`format8.db` and `format9.db`: `list`, `get`, `add`,
`init`, `master`, `keyfile`, `export` with the master passphrase piped in, and the web start
(`--no-browser`, stopped after 10 seconds), each in a fresh home folder, and compares the file
before and after:

```sh
src/test/resources/fixtures/newer/check-old-versions.sh /tmp/hatchlock-fixtures 1.0.0 1.5.0 target/hatchlock.jar
```

Result of the last run (format 7 work, before its release; macOS, Java 25), 160 runs of the
releases 1.0.0, 1.4.0, 1.5.0, 2.0.0 and 2.0.1 against the real format 6 and format 7 fixtures and
the stand-ins of formats 8 and 9, jars downloaded from the GitHub releases and checked against
`SHA256SUMS.txt` and their build provenance attestation:

| Versions | What happens | File unchanged |
|---|---|---|
| 1.0.0 and 1.4.0, formats 6 to 9, every command and the web start | exit code 1, `Unsupported vault schema version 6` (7, 8, 9); the web app does not start; 1.0.0 `export`: exit code 2, `Unknown command "export"` | yes, every run, no journal left |
| 1.5.0, formats 6 to 9 | every command: exit code 3 and the `TOO_NEW` message ("created or updated by a newer Hatchlock (vault format 7)"); the web start runs and shows the `TOO_NEW` page (stopped after 10 s) | yes, every run |
| 2.0.0 and 2.0.1, format 7 (the real fixture), 8 and 9 | every command: exit code 3 and the `TOO_NEW` message; the web start runs and shows the `TOO_NEW` page | yes, every run, no journal left |
| 2.0.0 and 2.0.1, format 6 | their own format: `list`, `get`, `export` and `keyfile` work (exit code 0; the first line is the note that the vault has no recovery code yet), `init` and `master` fail (exit code 1), the web start runs; `add` writes the vault | yes, except `add` |

Earlier result (for the compatibility release 1.5, with the stand-ins of formats 6 and 7
of that time; macOS, Java 25), 176 runs of the eleven releases 1.0.0 to 1.4.0 and 16 of the 1.5
build:

| Versions | What happens | File unchanged |
|---|---|---|
| 1.0.0 to 1.4.0, every command and the web start | exit code 1, `Exception in thread "main" app.hatchlock.vault.VaultStorageException: Unsupported vault schema version 6` (or 7); the web app does not start | yes, every run, no journal left |
| 1.0.0 to 1.0.3, `export` | exit code 2, `Unknown command "export"` (added in 1.1.0) | yes |
| 1.5 (the compatibility release) | every command: exit code 3 and the `TOO_NEW` message; the web start runs and shows the `TOO_NEW` page | yes, every run |

Run against the real format 6 fixture and the stand-ins of 7 and 8 (format 6 work, macOS,
Java 25; releases 1.0.0, 1.4.0, 1.5.0 and this build, 96 runs):

| Versions | What happens | File unchanged |
|---|---|---|
| 1.0.0 and 1.4.0, formats 6, 7 and 8, every command and the web start | exit code 1, `Unsupported vault schema version 6` (7, 8); the web app does not start | yes, every run |
| 1.5.0, formats 6, 7 and 8 | every command: exit code 3 and the `TOO_NEW` message (format 6: "Install Hatchlock 2.0 or newer"); the web start runs and shows the `TOO_NEW` page | yes, every run |
| this build, format 6 | reads, exports, refuses `init` and a mistyped new master; `add` writes the vault (format 6 is its own format) | yes, except `add` |
| this build, formats 7 and 8 | exit code 3 and the `TOO_NEW` message | yes, every run |

## `released/<version>/`: vaults made by each released version

One folder per release from 1.0.0 on, made by that release's own jar
(`hatchlock-<version>.jar` from the GitHub release; it must be listed in the release's
`SHA256SUMS.txt` with the right checksum and carry the release workflow's build
provenance attestation, `gh attestation verify --signer-workflow …/release.yml`) through `hatch` with the input piped in (the path without a console), by
`released/make-released-fixtures.sh`:

```sh
src/test/resources/fixtures/released/make-released-fixtures.sh /tmp/hatchlock-fixtures 1.0.0 1.5.0 2.0.0
```

The script runs each jar with `user.home` set to a fresh folder below the work folder and
gives every vault with `--vault`, so it never touches a real home folder or vault. Master
passphrase of every vault: `fixture master passphrase`.

From 2.0 on a vault has a mandatory recovery code, and `hatch init` without a terminal refuses
unless it is given `--print-recovery-code`, which prints the code alone on standard output
(everything else goes to standard error). For these versions the script runs `hatch init
--print-recovery-code` and keeps the code as `vault.recovery` and `keyed.recovery`. Like the
master passphrase and the key file, these recovery codes are published test secrets of throwaway
vaults. The entries and `expected.tsv` are the same as for 1.x.

| File | Content |
|---|---|
| `vault.db` | `github.com` (generated, rotated once: one previous password), `bank.example` (generated, 20 characters, lower case, upper case, digits), `library.example` (saved password, replaced once: one previous saved password), `imported.example` (the token of `keyed.db`'s entry, imported: another salt, so its key is derived into the keyring with the master passphrase) |
| `keyed.db` | with the key file `keyed.key`: `mail.example` (generated) |
| `expected.tsv` | what the jar itself showed afterwards (`hatch get --show`, `--previous 1`, the tokens printed by `hatch add`): vault, site, `password` / `previous1` / `token`, base64 of the UTF-8 value |
| `vault.recovery`, `keyed.recovery` | 2.0 and later only: the recovery code of each vault, as `hatch init --print-recovery-code` printed it |

The releases 1.x write vault format 5, 2.0 format 6, and 2.1 and later format 7. `ReleasedFixturesTest`
opens the vaults with the current code (real Argon2id, the 1 GiB the vaults were made with) and
compares every value. Format 5 vaults are updated to format 7 (through 6) after a verified backup;
those of the newest 1.x release (1.5.0) also get their recovery code in the mandatory step and are
opened again after the update. Format 6 vaults open read-only without a terminal (nothing written),
and an interactive unlock updates them to format 7 after a verified backup; they must have their
master and recovery slot and no recovery code due, and the stored recovery code must open the
recover flow (which the test then abandons). In every build the test opens those of 1.0.0, the last release of each minor version and the
newest one; with `-Dhatchlock.allFixtures=true` those of every release. It also fails if
the newest release in `CHANGELOG.md` before the current version has no folder here. A new release gets its folder by running the script for its version and adding the
version to `ReleasedFixturesTest.RELEASES`.
