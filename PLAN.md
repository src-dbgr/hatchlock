# Plan: stop syncing on this computer

## Task
Next step of folder sync (concept `docs/concepts/folder-sync.md` 8.3): the user stops syncing a vault on this
computer. The other devices learn it from a last snapshot, this computer forgets the set-up, and the vault stays.
As with the rest of folder sync: the engine only, no API, page or command yet.

## Class
risky — stored user data, local identity files, concurrency with running cycles.

## Assumptions
- The vault keeps its device registry (own id as a removed stub). Set up again through the same folder then works and
  merges without loss. Refuted if some check takes a registry for "syncs here": the re-key refusal does, but only
  when the local configuration cannot be read; it will count only devices that are not marked as removed.
- A device marked as removed in its own last snapshot is still merged by a peer whose registry does not have the mark
  yet (sync-1 5.2 looks at the live registry only). Refuted by a red test in slice 1.

## Design
1. `LocalMerge`: `left(state, device, now)` puts the removed stub of this device; `published` accepts a removed device
   only for a last snapshot.
2. `SqliteVault`: `makeLastSnapshot()` = `makeSnapshot` with the mark in the same commit as the publisher block (heap is
   asked for before it). `syncView` and `mergeSnapshots` get a variant for leaving that goes on although this id is
   marked: after a crash or a failed publish the last snapshot is made again, with all edits up to then.
3. `SyncCycle.leave()`: one cycle that takes in what is there, then publishes the last snapshot in the place of the
   normal one, always. It starts with fresh back-off for publishing, since the user asked. All rules for the own file
   hold: nothing over a clone's file (`SPLIT`), nothing over an unread one. Returns the report; only `published` means
   that the others can know.
4. `SqliteVault.forgetSync()` / `DeviceIdentity.withoutFolder`: a configuration with a new id, no counters and no folder
   is written first, then `.hw` and `.idx` are deleted. A crash in between leaves a `.hw` beside a configuration without a
   set-up, which already gives a new id at the next unlock. If the files cannot be written, the error is reported, the
   old set-up stays, and leaving can be repeated.
5. `SyncSchedule.leave(longest)` runs 3 then 4 on the schedule's thread (a dead folder must not hang the caller) and
   waits a limited time; result DONE, NOT_OUT (reason in the status), RUNNING, LOCKED. An announced lock that does not
   follow repeats it. `leaveAnyway()` runs only 4 at once, for a folder that is gone or a clone: the vault is not
   marked, the others keep a stale line in the list. A cycle still running then puts nothing more into the folder,
   since the id changed.

What is lost: held changes of unlock methods from others that wait for confirmation (the vault keeps its own); said in
the concept.

## Slices
| # | Slice (runs on its own) | Check command | expected |
|---|-------------------------|---------------|----------|
| 1 | 1 to 4: leaving in the engine, crash, failure, clone, set up again | `mvn -B -q test-compile surefire:test@default-test -Dexec.skip=true -Dtest=SyncLeaveTest,SyncCycleTest,SyncSetupTest,DeviceIdentityTest` | exit 0 |
| 2 | 5: the schedule | `mvn -B -q test-compile surefire:test@default-test -Dexec.skip=true -Dtest=SyncScheduleTest` | exit 0 |
| 3 | re-key check, concept text | `mvn -B -q test-compile surefire:test@default-test -Dexec.skip=true -Dtest=RekeyTest,SyncLeaveTest` | exit 0 |

## Way back
Door: two-way — nothing calls it yet; revert the commit. No format change.

## Cleanup
none

## Risks
- An edit lost because the others ignore a removed device: the mark goes out only inside a snapshot that holds
  everything; tests with a peer that has seen nothing of the last edits, and with three devices.
- Counters given out twice after a new set-up: always a new id.
- An old configuration that comes back beside a deleted `.hw`: gives a new id already (tested for `.hw` missing).
