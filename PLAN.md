Approved: 2026-12-31 (reviewer)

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
1. **Mark.** `LocalMerge.left(state, device, now)` puts the removed stub (also for an id that is not registered yet).
   `published` accepts a marked device only for a last snapshot. The mark and the publisher block are written in one
   commit with the same instant: `removed == pub.at` with `pub.dev` = that id tells this computer's own unfinished leave
   from a removal by another device. `SyncSetupException`/`SyncCycle.Problem` get `LEAVING` for the former.
2. **Last snapshot.** `SqliteVault.makeLastSnapshot` = `makeSnapshot` with the mark (heap asked for before the commit).
   If it fails before it returns and this computer had no unfinished leave before the call, no marked file can have
   reached the folder: the mark is taken back with a second commit (the previous record, or none), best effort, and sync
   goes on as before. In a repeat the mark stays, so the state stays `LEAVING`.
3. **Repeat after a crash, a lock or a failed folder write.** Marked by this computer, and the vault is unchanged since the
   marked snapshot: made again under the same id (if the others have the first, nothing is missing). Changed since: under a new
   id, whose stub is in it, since the others ignore every later file of a marked id. Marked by another device: `REMOVED`,
   never success; the user can leave without telling. Whether the vault changed is decided inside `makeLastSnapshot`, in one
   hold of the monitor with the mark. A new id is drawn only if the current one is marked.
4. **`SyncCycle.leave(token)`**: a cycle that takes in what is there, then always publishes the last snapshot in the place
   of the normal one. One attempt past the back-off of cycles and publishing. At most 3 rounds while a round ends with
   `more` and without a problem. All rules for the own file hold (`SPLIT`, unread). Every check for "removed" on this
   path (syncView, mergeSnapshots, the early return after a merge, the view after the publish) lets the own mark pass, in both
   forms of `isRemovedHere`. `registerDevice` is not called.
5. **`SqliteVault.forgetSync`**: a configuration with a new id, no counters and no folder is written first; if that fails,
   nothing changed and leaving can be repeated. From then on this computer has left: `.hw` and `.idx` are deleted, a
   failure there is ignored (a leftover `.hw` beside a configuration without a set-up gives a new id at the next
   unlock). Writes local files only, so also for a read-only vault.
6. **Token.** A serial in `SqliteVault`, raised by `setUpSync`, `forgetSync` and a lock. A leave takes it when it is asked
   for; the new id of 3, `makeLastSnapshot`, the publish check and the final `forgetSync` compare it under the monitor. The final `forgetSync` of a
   leave also refuses if the vault changed since the marked snapshot (an edit while the file was copied): another round
   under a new id follows, within the 3 rounds; then the result is `LEAVING`. `leaveAnyway` skips that check. A leave that hung
   can so never touch a later set-up or unlock.
7. **`SyncSchedule.leave(longest)`** runs 4 then 5 on the schedule's thread and waits a limited time. Result: LEFT (also if
   the vault does not sync here), FAILED (reason in the status; at once for a read-only vault), RUNNING, LOCKED. An
   announced lock that does not follow repeats it. `leaveAnyway()` cancels a waiting leave and runs 5 at once; the
   vault is not marked, the others keep a stale line. After both: mode OFF, no problem, the result of a cycle still
   running is dropped (`session` raised).
8. **Re-key**: without a readable configuration only devices that are not marked count.

What is lost: held changes of unlock methods from others that wait for confirmation (the vault keeps its own); said in
the concept.

## Slices
Tests first; each new test class or method is seen red before the code.

| # | Slice (runs on its own) | Check command | expected |
|---|-------------------------|---------------|----------|
| 1 | 1 to 6 in the engine: leave, peers get the last edits, three devices, crash after the publish then edits then leave again, failure before and in the folder, removed elsewhere, clone, new id on the way, an edit while the file is copied, a repeat that fails here (same id, new id), stale token, set up again, leftover `.hw` | `mvn -B -q test-compile surefire:test@default-test -Dexec.skip=true -Dtest=SyncLeaveTest` (new class) | exit 0 |
| 2 | 7: the schedule, with a folder that hangs, leaveAnyway and a new set-up meanwhile | `mvn -B -q test-compile surefire:test@default-test -Dexec.skip=true '-Dtest=SyncScheduleTest$Leaving'` (new nested class) | exit 0 |
| 3 | 8 and the concept text | `mvn -B -q test-compile surefire:test@default-test -Dexec.skip=true -Dtest=RekeyTest#onlyDevicesThatStillSyncStopARekey` (new) | exit 0 |

## Way back
Door: two-way — nothing calls it yet; revert the commit. No format change.

## Cleanup
none

## Risks
- An edit lost because the others ignore a removed device: the mark goes out only inside a snapshot that holds
  everything; tests with a peer that has seen nothing of the last edits, and with three devices.
- Counters given out twice after a new set-up: always a new id.
- An old configuration that comes back beside a deleted `.hw`: gives a new id already (tested for `.hw` missing).
