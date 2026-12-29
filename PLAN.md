# Plan: the local sync files follow a renamed vault

## Task
docs/concepts/folder-sync.md 3.3 ("The `sync/` files follow the vault"): renaming a vault in Hatchlock takes
`sync/<sha256>.json` and `sync/<sha256>.hw` along. Today the renamed vault finds none and takes a new device id
(and would forget its folder).

## Class
risky - a device counter used twice loses an edit in a later merge.

## Baseline
`test-compile` exit 0; `verify` exit 1: only the 8 tests that need IPv6, which this machine lacks (CI has it).

## Assumptions
- Vault names are lower case (`VaultDirectory.NAME`), so the key that `VaultLock` found before the rename is also
  the key after it where the file system ignores case. Refuted if the new test fails on macOS or Windows.
- The sync index (5.5) does not exist yet; whoever adds it adds it to the one method here.

## Rules
1. The files move after the vault did, under both locks: a rename of the vault that fails changes none of them.
2. Order: delete what an earlier vault left under the new name (`.hw`, then `.json`), move the configuration, move `.hw`.
   A crash or an error at any point stops there and leaves one of: no configuration; a configuration with folder
   sync but no `.hw`; a `.hw` without a configuration; old files of the new name, which the check at the next unlock
   compares with the vault. Each gives a new id or an id whose counters the vault holds exactly, never a counter twice.
3. An error there does not fail the rename, which is done: it costs an id, never data.
4. A vault without local files still has none after the rename: files left under the new name are not taken over.

## Slices
1. `DeviceIdentity.follow(from, to)`, called by `VaultDirectory.renameLocked` (for the closed and the open vault).
   Check: `mvn -B -q test -Dtest=DeviceIdentityTest,VaultManagementTest,MergeCopyTest`
2. Concept 3.3 and DESIGN 9.21 say what happens. Check: `mvn -B -q test-compile`

## Rollback
Revert the commit: a renamed vault takes a new device id again.
