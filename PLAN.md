Approved: 2026-12-31 (reviewer)

# Plan: a hanging sync folder never keeps the snapshot key in memory

## Task
The sync cycle derives the snapshot key before it reads from the exchange folder. It is to derive it only once a file is copied to
this computer, so that no key is held while the folder is waited for. (Sync cannot be set up by users yet.)

## Class
risky: security (key lifetime), and the place where untrusted files are authenticated.

## Baseline
`ar start`: `mvn -B -q test-compile` exit 0; `mvn -B -q verify` fails only in the 8 IPv6 tests (4 in `InstanceFileTest`, 4 in
`LocalhostServerTest`), since this machine has no IPv6. CI covers them.

## Assumptions
- Assumption: reading the local copy a second time costs little (page cache, at most 128 MiB, the one 64 KiB buffer is reused);
  refuted if the memory test of an idle or a pulling cycle fails.

## Changes at a glance
- `sync/ExchangeFolder.read`: takes `Supplier<byte[]>` instead of `byte[]`. The header bytes that were parsed and the tag stay in arrays in
  memory (never read twice). The payload is copied without any key; after the check that the file did not change, the key is
  asked for, the HMAC computed over those header bytes and the **local copy**, and the array wiped. A copy that is not exactly
  `payloadLength` long is an `IOException` (a local problem), not DAMAGED.
- `vault/SqliteVault.snapshotKey(long token, String epoch)`: only for the unlock and set-up that the cycle began with, and the epoch the file was
  compared with; a re-key meanwhile must not make a good file look damaged.
- `vault/SyncCycle.pull`: passes the supplier, holds no key; `requireSyncToken` after the files were read, so a cycle that was overtaken by lock and
  unlock merges nothing into the later one (today it does: a small change for the better).
- `vault/SyncJoin.firstGood`: passes a supplier over the data key. The join itself keeps passphrase, slot and data key while it waits, as concept 8.2 says.
- Publishing is not affected: the envelope is written locally under the key, then copied into the folder without it.
- Docs: concept 3.4, 3.6 step 3; Javadoc of `read` and `copy`.
- Left as it is: a lock during the HMAC pass over the local copy waits for at most 128 MiB of local reading until the key is wiped.

## Slices
| # | Slice | Check command | expected, and what is red before |
|---|-------|---------------|----------|
| 1 | `read` with a supplier, all callers adapted | `mvn -B -q test-compile surefire:test@default-test -Dexec.skip=true -Dtest='ExchangeFolderTest,SnapshotTest'` | exit 0. Red with the key taken first: `theKeyNeverWaitsForTheFolder` (from the moment the key is given, every read or stat of the folder fails the test; the array is zero afterwards), `aFileThatIsNotCopiedInFullNeedsNoKey`, and as a guard `withoutAKeyNoCopyStays` |
| 2 | Key bound to unlock and epoch; an overtaken cycle ends | same with `-Dtest='SyncCycleTest,SyncJoinTest,SyncScheduleTest,SyncLeaveTest,SyncSetupTest'` | exit 0. Red before: `aFileThatComesAfterALockGetsNoKey`, case lock and unlock (today the cycle merges); `snapshotKey` refuses an old token and another epoch |

## Way back
Door: two-way. Revert the commit; no stored data or file format changes.

## Cleanup
The key handling in `SyncCycle.pull` (array, `finally`) goes away.

## Risks
- The supplier takes the vault's monitor under the cycle's own: as every call of the cycle already does; the vault never calls the cycle, only
  `SyncSchedule`, which holds no lock while it calls either. So no deadlock.
- An exception of the supplier must not leave the copy behind: covered by the existing `finally`, tested in slice 2.
