Approved: 2026-12-31 (reviewer)

# Plan: a computer joins a synced vault

## Task
Build the engine for *Add this computer to a synced vault* (concept `folder-sync.md` 8.2): from the exchange folder, the
typed master passphrase and a name, make a new local vault that syncs through that folder. Like the rest of folder sync
this has no API, page or command yet.

## Class
risky — security (untrusted files, key derivation), stored user data, concurrency.

## Baseline
`mvn -B -q test-compile`: exit 0. `full-verify` on this machine: only the 8 IPv6 tests fail (`InstanceFileTest`,
`LocalhostServerTest`); the CI decides.

## How it works
1. **Before anything costs:** label, name and the folder checks of 3.1; the lock of the new name is taken and held to the end. A
   fresh app already holds the lock of its current, not yet created vault: a join under that name takes this lock over, and
   until the join ends that vault can be neither created nor renamed. If the join fails, the lock goes back. One join at a time.
2. **`SyncJoin`** (no monitor held; writes only a private temporary copy) reads the *headers*, 64 at most, canonical names
   before the cut, a named file by its name. At most 3 master slots (`UnlockCandidates`, sync-1 14.5) cost one Argon2id run each; a run is
   tried on every distinct wrap that files carry for that slot, so a planted copy of a real id with a broken wrap hides
   nothing. No candidate: a slot whose key file was not given or is another one; a slot that needs more memory than new vaults
   use, unless the user named its file. The memory check is made inside the `KdfMemory` lock.
3. **Files of an opened slot** are copied and their tag checked, in order, 512 MiB read at most in all. The first with a right tag is
   taken; its authenticated header must still carry that very slot.
4. **All checks on the private copy, before the vault gets its name:** format, schema, integrity, `verify7` as an unlock does,
   the header against the content (unlock block, ident, publisher, epoch), and every attachment against its digest, after a heap check.
5. **More than one epoch in the folder:** nothing is created. `JoinChoiceException` lists each opened epoch with file, device label, time,
   slots (master with or without key file, recovery code number and date, passkeys, devices) and how its chain relates to the other
   opened ones (sync-1 13.3), and the files of epochs that did not open, with whether an opened chain names them as former. The
   caller calls again with the **epoch** the user chose; a file name is only a hint. What opens under another epoch than the
   chosen one leads to a new choice, never to a join. So an old passphrase does not join a leaked epoch, and does not publish under it,
   without a question. This is stricter than 8.2, which ignores former epochs: a chain is what its writer claims. A planted header costs one question.
6. **Into place:** `VACUUM INTO` a temporary file in the vault folder, `requireIntact`, the same manifest record, a move that never
   replaces, as *Restore* does. Local sync files that an earlier vault of this name left (`.json`, `.hw`, `.idx`) go first, as in a rename.
7. **`SqliteVault.openJoined`** installs what step 4 verified and calls `setUpSync` through the same folder: new device id,
   registry, local files. The slots are those of the opened snapshot (8.2).
8. **A device has seen nothing yet:** `setUpSync` resets a publisher block of another device in the same commit (own id, number 0, empty
   `seen`). Otherwise this device would skip files whose slot changes the opened snapshot does not carry (they wait only in the other
   device's local index), or, with a planted high number, every file of a device.
9. **The rest is the ordinary first cycle**, started explicitly after the vault became the current one: it merges the others (slot changes
   are held for the user, 5.8) and publishes. The concept says the merge comes before the vault exists; here the vault is
   a complete copy of one snapshot first. Simpler, loses nothing, and works while a file is not downloaded yet. The text of 8.2 is changed.
10. **If anything fails after step 6**, keys are wiped, and the vault file and local sync files that this join made are removed under the lock
   (a copy of the snapshot). A crash in between leaves a fully verified ordinary vault that can be set up through the folder (8.1).
11. **Lock or quit during a join:** a counter of locks and a closed flag are checked under the monitor: after a lock the new vault becomes
   current but locked; after a close it is locked and its file lock released.

## Assumptions
- `purgeTrash` waits for the next unlock; refuted if a purge must come before the first cycle.

## Changes at a glance
- New: `vault/SyncJoin.java`, `vault/JoinChoiceException.java`, `SyncJoinTest.java`
- `SwitchableVault.join(name, exchangeFolder, file, epoch, label, master, keyFile) → Joined(label, publishedAt, locked)` of the opened snapshot,
  so that the user sees how old the start is
- `VaultDirectory`: `restore` split so that a copy can be put in place under a lock the caller keeps
- `ExchangeFolder`: header only; a listing with canonical names first. `KeyDerivationFunction.requireMemory` (default: nothing)
- `SqliteVault`: reading and verifying a snapshot with a given key, shared with `verifySnapshot`; `openJoined`; `setUpSync` resets a foreign publisher block
- `SyncSetupException.Problem`: `NO_SNAPSHOT`, `NOT_DOWNLOADED`, `DAMAGED_SNAPSHOT`, `NAME_A_FILE` (too many files, budget, unusual slot)
- Docs: `folder-sync.md` 8.1, 8.2, `sync-1.md` 14.5

## Slices
Check command: `mvn -B -q test-compile surefire:test@default-test -Dexec.skip=true -Dtest='<class>'`; each test is red first.

| # | Slice | Test | expected |
|---|-------|------|----------|
| 1 | join with the passphrase, edits go both ways; attachments, key file; `seen` starts empty: a slot change that the opened snapshot's device only holds arrives; a planted high `seen` hides no file | `SyncJoinTest$Joins` | exit 0 |
| 2 | hostile and broken folders: planted slots, broken wraps, wrong tag, replaced file, header not of the payload, damaged attachment, not downloaded, none, 64 planted names, budget, an unusual slot; at most 3 runs; no file left behind | `SyncJoinTest$Untrusted` | exit 0 |
| 3 | epochs: choice with slots and relation, join by epoch, file swapped between the calls, old passphrase beside a newer epoch asks first | `SyncJoinTest$Epochs` | exit 0 |
| 4 | `SwitchableVault.join`: name taken, in use, that of the uncreated current vault; lock and close during the join; failure keeps the current vault open and leaves no sync files; the schedule runs without an edit | `SyncJoinTest$InTheApp` | exit 0 |

Then `ar verify`, an attacker review, CI on three systems.

## Way back
Door: two-way — nothing calls it yet; revert the commit. No format changes.

## Cleanup
`SyncedDevices.join` (tests) stays: it copies a vault file, which is another case.

## Risks
- Planted Argon2id parameters: 3 runs, none above the usual memory unless the user names the file. The
  passphrase never leaves the computer, and an answer never tells the folder anything.
- A hanging folder holds the calling thread and the new name's lock, not the app: no monitor is held. The later API runs it
  on a thread of its own.
- Memory is never freed: heap checks before the vault is read and before attachments are read.
