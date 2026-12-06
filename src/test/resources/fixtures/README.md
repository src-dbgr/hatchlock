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
