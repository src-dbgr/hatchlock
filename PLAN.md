Approved: 2026-12-30 (reviewer)

# Plan: one sync cycle

## Task
Build the sync cycle of docs/concepts/folder-sync.md 3.4: scan the exchange folder, read the new files within budgets,
merge them, bring the registry up to date, publish this device's snapshot if there is something to tell. With the heap
check, the budgets, the cache of verdicts, the back-off and the emptying of `sync/tmp` that earlier parts left to it.
Not wired into the app: when a cycle runs (3.4 "When"), the messages, the confirmation of unlock methods, joining and
leaving are later parts.

## Class
risky: stored user data, concurrency, security (files anyone may have written).

## Baseline
`mvn -B verify`: 8 tests fail on this machine only, since it has no IPv6 (InstanceFileTest, LocalhostServerTest).

## Assumptions
- Assumption: the cycle deletes nothing in the exchange folder but this device's stale transient files (3.7 allows the
  own conflict copies and the files of removed devices). Question 5 of section 15 is open, and a file that stays costs
  one read. Refuted if the owner decides question 5.
- Assumption: state between cycles is kept in memory only. A restart or an unlock costs reading each file once more and at most one
  publish too many. Refuted if a measured start costs too much.

- Assumption: 64 files and 512 MiB per cycle, a heartbeat a day, and the heap check with a pause are the values of the
  concept whose questions 6, 8 and 14 are open; they are constants. Refuted if the owner decides otherwise.

## Changes at a glance
- new `vault/SyncCycle.java` (package-private): `SyncCycle(SqliteVault, InstantSource)`, `Report run()`; one per vault, one
  cycle at a time. Holds the verdicts, the back-off per name and for publishing, the hourly budget.
- `vault/SqliteVault.java`: `SyncView syncView()` (id, epoch, devices, exchange folder, last publish, whether anything is
  unpublished), `byte[] snapshotKey()`, `Path pullFolder()` (emptied), `boolean isCurrent(SnapshotFile)`; `mergeSnapshots`
  remembers that a merge without news left nothing to publish.
- `sync/ExchangeFolder.java`: `scan(own, devices, others)`: the own file first and what is known of it; without the listing for a crowded folder;
  `publish(…, stillWanted)`.
- new `SyncCycleTest`; docs/concepts/folder-sync.md (status; 3.3: marking is still missing; 3.4; 3.7).

Call chain: `SyncCycle.run` → `syncView` → `ExchangeFolder.scan`/`read` → `mergeSnapshots` → `registerDevice` →
`makeSnapshot` → `ExchangeFolder.publish`. Folder access never under the vault's monitor.

## Rules
1. Merge, then `registerDevice(Set.of())`, then `makeSnapshot`. Nothing else publishes. An earlier id of this computer is
   never marked as removed by a cycle: a late file of it would be ignored for ever. That is left to a later part.
2. Unpublished = the vault's manifest record is neither the one of the last snapshot made (its hash is recorded on disk)
   nor the one left by a merge without news from a published state. "Made" is not "in the folder": a snapshot that did
   not get there counts as needed until one does, in memory; and in every cycle the own file's number and ident are
   compared with the last one made, also when its verdict is remembered. This covers a crash and a restart, except while
   the own file is not downloaded: then the edit goes out with the next edit or heartbeat.
3. Publish if needed (2), or the last snapshot is 24 h old or of a future time, or the own file is certainly missing or
   another one. A file that is not downloaded, changing or unreadable is not "missing". Publishing only for the last
   reason waits 1 minute, then doubles to 1 hour, and starts anew only a day after it last waited: at most about 24 a day.
4. Never publish after a file that shows an identity split under the current id, nor while removed. Verdicts of a merge
   that gave this device a new id are dropped, and the folder is read again in the same cycle. The own canonical file is
   read first, before the peers' and the budget. Nothing is published before it was judged, as it is listed now: absent,
   verified, or refused. If it stays unread (not downloaded, changing, unreadable), an edit waits 2 minutes, then goes
   out all the same, so that an evicted file does not hold edits for ever. On a full disk the header decides: a number
   that this device did not give out holds the publish until the file can be checked.
5. Final verdicts are kept by (device, epoch, number, ident) of files whose tag was right, never by an unauthenticated
   header. CONTRADICTS, NO_ROOM, NO_MEMORY wait with back-off under the same key, so a new name does not get them read
   again; files that did not verify wait by name. All of it is dropped at every unlock and when id or epoch change.
6. A name whose size and time are unchanged is not opened for an hour; then its header is read again.
7. Budgets: 512 MiB per cycle; 1 GiB per hour of files with a wrong tag, after which only files under the canonical name
   of a registered device that has not failed yet are read (a departure from 3.4, written down there); 256 files per
   hour opened that are not under such a name.
8. The heap is checked before anything is allocated; a refusal pauses with back-off.
9. A cycle that finds nothing new and has nothing to publish neither merges nor writes.
10. Trouble with the others' files (a full disk) does not stop this device's edits: the copies are deleted, and the vault
    is merged alone and published. Pulling and publishing have back-offs of their own; only trouble with the vault itself
    pauses the whole cycle.
11. Lock or close during a cycle: every step of the vault refuses, the cycle ends with that, copies are deleted and the
    key is wiped. Before the rename the folder asks once more whether the vault is still open under the same id and epoch.
    The caller lets a cycle end before it closes the vault. The moment left between question and rename costs at most an
    older file under this device's name, which the next cycle of any process replaces (3).

## Slices
| # | Slice (runs on its own) | Check command | expected |
|---|---|---|---|
| 1 | Two devices exchange edits; an idle cycle writes nothing; no ping-pong; three devices, seeded, converge | `mvn -B -q test -Dtest='SyncCycleTest$Exchange'` | exit 0 |
| 2 | Refused, planted, damaged, renamed files; budgets, back-off, crowded folder | `mvn -B -q test -Dtest='SyncCycleTest$FolderFiles'` | exit 0 |
| 3 | Publishing: heartbeat, missing or old own file, failure and lock between making and rename (same session, restart), split, new id, full disk | `mvn -B -q test -Dtest='SyncCycleTest$Publishing'` | exit 0 |
| 4 | Heap: a refusal pauses; bytes allocated by an idle cycle | `mvn -B -q test -Dtest='SyncCycleTest$Memory'` | exit 0 |

At the end `mvn -B verify` against the baseline.

## Way back
Door: two-way. Nothing calls it; revert.

## Cleanup
None.

## Risks
- An edit is never published: rule 2 compares with what is on disk; test with a failure at each step.
- Lost edit through marking an old id too early: rule 1.
- Memory without end (the JVM frees none): rules 3, 5 to 9, and every table is bounded.
- A planted file keeps a peer's out: canonical names first, headers never trusted, back-off by content.
