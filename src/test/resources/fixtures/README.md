# Vault fixtures

Throwaway vaults for the update and downgrade tests (docs/concepts/unlock-and-recovery.md,
section 15.11). They hold no real data: every passphrase and key file here is published
on purpose. Never put a real vault into this folder.

## `newer/`: vaults of a newer format

`format6.db` and `format7.db` stand in for vaults written by a newer Hatchlock. Format 6
does not exist yet, so these are not real vaults: they have the table layout planned for
format 6 (concept, section 4.1), fixed pseudo-random bytes in every record, and
`PRAGMA user_version` 6 and 7. That is all this version can see of a newer vault: it
reads the version, shows the state `TOO_NEW` and writes nothing (DESIGN.md, section 9.11).

Made by `python3 newer/make-newer-fixtures.py` (Python's own `sqlite3` module, no other
input). Tests: `TooNewVaultTest`, `TooNewCliTest`, `WebServerTest`, all of which assert
that the file stays byte-identical.

**Downgrade check with the released jars.** `newer/check-old-versions.sh` runs released
jars (and, given its path, the jar of this checkout) against copies of `format6.db` and
`format7.db`: `list`, `get`, `add`, `init`, `master`, `keyfile`, `export` with the master
passphrase piped in, and the web start (`--no-browser`, stopped after 10 seconds), each in
a fresh home folder, and compares the file before and after:

```sh
src/test/resources/fixtures/newer/check-old-versions.sh /tmp/hatchlock-fixtures 1.0.0 1.4.0 target/hatchlock.jar
```

Result of the run for this change (macOS, Java 25), 176 runs of the eleven releases and 16
of this build:

| Versions | What happens | File unchanged |
|---|---|---|
| 1.0.0 to 1.4.0, every command and the web start | exit code 1, `Exception in thread "main" app.hatchlock.vault.VaultStorageException: Unsupported vault schema version 6` (or 7); the web app does not start | yes, every run, no journal left |
| 1.0.0 to 1.0.3, `export` | exit code 2, `Unknown command "export"` (added in 1.1.0) | yes |
| this build (the compatibility release) | every command: exit code 3 and the `TOO_NEW` message; the web start runs and shows the `TOO_NEW` page | yes, every run |

## `released/<version>/`: vaults made by each released version

One folder per release from 1.0.0 to 1.4.0, made by that release's own jar
(`hatchlock-<version>.jar` from the GitHub release; it must be listed in the release's
`SHA256SUMS.txt` with the right checksum and carry the release workflow's build
provenance attestation, `gh attestation verify --signer-workflow …/release.yml`) through `hatch` with the input piped in (the path without a console), by
`released/make-released-fixtures.sh`:

```sh
src/test/resources/fixtures/released/make-released-fixtures.sh /tmp/hatchlock-fixtures 1.0.0 1.4.0
```

The script runs each jar with `user.home` set to a fresh folder below the work folder and
gives every vault with `--vault`, so it never touches a real home folder or vault. Master
passphrase of every vault: `fixture master passphrase`.

| File | Content |
|---|---|
| `vault.db` | `github.com` (generated, rotated once: one previous password), `bank.example` (generated, 20 characters, lower case, upper case, digits), `library.example` (saved password, replaced once: one previous saved password), `imported.example` (the token of `keyed.db`'s entry, imported: another salt, so its key is derived into the keyring with the master passphrase) |
| `keyed.db` | with the key file `keyed.key`: `mail.example` (generated) |
| `expected.tsv` | what the jar itself showed afterwards (`hatch get --show`, `--previous 1`, the tokens printed by `hatch add`): vault, site, `password` / `previous1` / `token`, base64 of the UTF-8 value |

All of these releases write vault format 5. `ReleasedFixturesTest` opens the vaults with
the current code (real Argon2id, the 1 GiB the vaults were made with) and compares every
value: in every build those of 1.0.0, the last release of each minor version and the
newest one; with `-Dhatchlock.allFixtures=true` those of every release. It also fails if
the newest release in `CHANGELOG.md` before the current version has no folder here. A new release gets its folder by running the script for its version and adding the
version to `ReleasedFixturesTest.RELEASES`.
