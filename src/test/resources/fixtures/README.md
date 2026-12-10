# Vault fixtures

Throwaway vaults for the format tests and the downgrade check. They hold no real data: every
passphrase and recovery code here is published on purpose. Never put a real vault into this
folder.

## `format7/`: a vault of format 7

`vault.db` is a vault of format 7 (docs/vault-format-7.md) with every entry kind and field kind,
a trashed entry, a tombstone, an attachment, reserved and unknown keys in the state record and an
entry of a later version. Master passphrase: `fixture master passphrase`; the recovery code, also
published, is in `format7/README.md`. `expected.json` holds every value the app shows of it.
`Format7FixtureTest` opens it with real Argon2id and compares every value. Together with
`../vectors/format7-vectors.json` it pins format 7.

This version reads format 7 only. Files of earlier formats are refused without being changed
(`ReviewFindingsTest`, with stand-ins of those formats).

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
jars (and, given its path, the jar of this checkout) against copies of the real format 7
fixture (`format7/vault.db`) and of `format8.db` and `format9.db`: `list`, `get`, `add`,
`init`, `master`, `keyfile`, `export` with the master passphrase piped in, and the web start
(`--no-browser`, stopped after 10 seconds), each in a fresh home folder, and compares the file
before and after:

```sh
src/test/resources/fixtures/newer/check-old-versions.sh /tmp/hatchlock-fixtures 1.0.0 1.5.0 target/hatchlock.jar
```

The results below are from earlier runs, which also used a real format 6 fixture that is no
longer kept here.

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
