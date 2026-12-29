Approved: 2026-12-29 (reviewer)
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
2. A `.hw` may be the only proof that the configuration beside it is an old one (concept 3.3), so none is ever
   removed first. Order: (a) neither name has files: done; (b) an invalid `.hw` under the new name, written as
   `spoil` does but without its fallback; (c) the configuration moves over the one there, or that one is deleted if
   there is none to move; (d) the `.hw` moves over the invalid one, or, if there certainly is none, the invalid one is
   deleted. Every stop after (b) leaves an invalid `.hw`: a new id, and the folder is kept once (c) is done. A stop
   before (b) leaves files of the new name as they were, which the next unlock checks as today.
   Moves are `ATOMIC_MOVE` only, no copying.
3. No exception leaves this step (the vault has its new name): an error costs an id, never data.
4. A vault without local files still has none after the rename: files left under the new name are not taken over.

## Tests
Both files follow; stale files of the new name are not taken over; a stop before (d) gives a new id and keeps the
folder; an old configuration without a folder beside a `.hw` never becomes valid, neither when (d) fails nor, stale
under the new name, when (c) fails; a rename of the open vault keeps the id; a rename that fails moves nothing.

## Slices
1. `DeviceIdentity.follow(from, to)`, called by `VaultDirectory.renameLocked` (for the closed and the open vault).
   Check: `mvn -B -q test -Dtest=DeviceIdentityTest,VaultManagementTest,MergeCopyTest`
2. Concept 3.3 and DESIGN 9.21 say what happens. Check: `mvn -B -q test-compile`

## Rollback
Revert the commit: a renamed vault takes a new device id again.
