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
1. **Before anything costs:** name, label and the folder checks of 3.1; the lock of the new name is taken and held to the end.
2. **`SyncJoin.find`** (no monitor held, nothing written but a private temporary copy): reads the *headers* of the files
   (64 at most), chooses at most 3 master slots (`UnlockCandidates`, sync-1 14.5) and runs Argon2id once per slot. One run is
   tried on every distinct wrap that files carry for this slot, so a planted copy of a real id with a broken wrap hides
   nothing. A slot that needs a key file that was not given or is another one is no candidate. A run the memory has no room
   for is not started. With the epoch's key the tag of the whole file is checked while it is copied; the first file with the
   opened slot whose tag is right is taken, and its authenticated header must still carry that very slot.
3. **More than one epoch opens:** nothing is chosen; `JoinChoice` lists per epoch the file, the device's label and the time
   of its snapshot (from the authenticated file), and the caller calls again with that file's name. A caller may name a file
   from the start (three planted files come first, or the first file is damaged inside).
4. **Into place:** format, schema and integrity checks, then `VACUUM INTO` a temporary file in the vault folder and a move that
   never replaces, as *Restore* does, under the lock from step 1.
5. **`SqliteVault.openJoined`:** verified exactly as an unlock (`verify7`), compared with its header (unlock block, ident,
   publisher, epoch), and every attachment against its digest, since this vault had none of them. Only then `setUpSync` through
   the same folder: new device id, registry, local files. The slots are those of the opened snapshot (8.2).
6. **The rest is the ordinary first cycle**, which `SyncSchedule` starts at once: it merges the other snapshots (slot changes
   are held for the user, 5.8) and publishes. The concept says the merge comes before the vault exists; here the vault is a
   complete copy of one snapshot first. That is simpler, loses nothing, and also works when a file is not downloaded yet.
   The concept text is changed to this.
7. **If anything fails after step 4**, keys are wiped and the file made in step 4 is removed under its lock (it is only a copy of
   the snapshot). A crash in between leaves an ordinary vault that opens with the typed passphrase and can be set up through
   the folder (8.1).

## Assumptions
- Files of an epoch that the passphrase does not open are left alone and reported (`otherEpochs`); refuted if 7.2 needs them here.
- `purgeTrash` waits for the next unlock; refuted if a purge must come before the first cycle.

## Changes at a glance
- New: `vault/SyncJoin.java`, `vault/JoinChoiceException.java`, `SyncJoinTest.java`
- `SwitchableVault.join(name, exchangeFolder, file, label, master, keyFile) → Joined(otherEpochs)`: works without the monitor,
  then makes the vault the current one under it. If the user locked meanwhile (a counter of locks), the new vault is current but
  locked.
- `VaultDirectory`: `restore` split so that the copy can be put in place under a lock the caller keeps.
- `ExchangeFolder.header(name)`: header only. `KeyDerivationFunction.requireMemory` (default: nothing) for Argon2id.
- `SqliteVault.openJoined`; the header comparison of `verifySnapshot` becomes one shared method.
- `SyncSetupException.Problem`: `NO_SNAPSHOT`, `NOT_DOWNLOADED`, `DAMAGED_SNAPSHOT`.
- Docs: `folder-sync.md` 8.2, `sync-1.md` 14.5 (key files; one run, all wraps).

## Slices
Check command: `mvn -B -q test-compile surefire:test@default-test -Dexec.skip=true -Dtest='<class>'`; each test is red first.

| # | Slice | Test | expected |
|---|-------|------|----------|
| 1 | one device publishes, another joins with the passphrase, both exchange edits; attachments, key file | `SyncJoinTest$Joins` | exit 0 |
| 2 | hostile and broken folders: planted slots, broken wraps, wrong tag, replaced file, header not of the payload, damaged attachment, not downloaded, no snapshot, too much Argon2 memory; at most 3 runs; nothing is left behind | `SyncJoinTest$Untrusted` | exit 0 |
| 3 | two epochs: choice, then join by file; another epoch reported | `SyncJoinTest$Epochs` | exit 0 |
| 4 | `SwitchableVault.join`: name taken or in use, lock during the join, failure keeps the current vault open, the schedule merges the rest and holds slot changes | `SyncJoinTest$InTheApp` | exit 0 |

Then `ar verify`, an attacker review, CI on three systems.

## Way back
Door: two-way — nothing calls it yet; revert the commit. No format changes.

## Cleanup
`SyncedDevices.join` (tests) stays: it copies a vault file, which is another case.

## Risks
- A typed passphrase meets planted Argon2id parameters: bounded by the envelope grammar, 3 runs and the memory check. The
  passphrase never leaves the computer, and an answer never tells the folder anything.
- A hanging folder holds the calling thread and the new name's lock, not the app: no monitor is held. The later API runs it
  on a thread of its own.
- Memory is never freed: heap checks before the vault is read and before attachments are read.
