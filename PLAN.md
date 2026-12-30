Approved: 2026-12-31 (reviewer)

# Plan: the unlock tries a new master passphrase that another device set

## Task
Folder sync, concept `docs/concepts/folder-sync.md` 5.8 step 4, first point: a passphrase that does not open the vault's
master slot is tried on the master slot that another device set and that waits for confirmation. If it opens, the vault
unlocks, and the change is applied from the sealed sync index. Like the rest of folder sync it has no API, page or
command yet.

## Class
risky — security: which passphrase opens a vault; a local file that is not sealed takes part in the unlock.

## Baseline
`ar start`: see the branch note. Without IPv6 8 tests of `InstanceFileTest` and `LocalhostServerTest` fail in the
cloud environment; the CI counts for them.

## Assumptions
- Assumption: nobody can have set folder sync up yet (no API), so `FolderSetup` may get an optional member; refuted if a
  released version writes a `folder` member.
- Assumption: a waiting master that is one of several, that is a conflict (this device changed its own as well) or that
  drops the key file does not open the vault at the unlock. The user opens it with the master it has and decides in the
  open vault, where the choice or the loss is shown (5.8 step 5). The concept only describes "a new master replacing the
  one this device has"; 5.8 and 7.1 will say so.
- Stricter than the concept: it lets a copy that the index does not hold open the vault and only applies nothing. Here
  such a copy opens nothing. The old master still does, so nobody is locked out, and the unsealed file decides nothing.
- Assumption: an unlock without a user (`interactive == false`, scripts) opens with the waiting master but takes nothing
  over, as it purges nothing.

## Changes at a glance
```
A src/main/java/app/hatchlock/sync/WaitingMaster.java        (slot id, params, wrap; hex)
M src/main/java/app/hatchlock/sync/FolderSetup.java          (optional member "waiting")
M src/main/java/app/hatchlock/sync/LocalRecord.java          (waiting(), waitingFor(..); kept by a new id)
M src/main/java/app/hatchlock/vault/DeviceIdentity.java      (static waitingMaster(config), waitFor(..))
M src/main/java/app/hatchlock/vault/SqliteVault.java
A src/test/java/app/hatchlock/vault/WaitingMasterTest.java
M src/test/java/app/hatchlock/sync/LocalRecordTest.java
M docs/concepts/folder-sync.md                               (3.1, 5.8 step 4, 7.1)
```
- **One rule** for which master may open the vault at the unlock, a pure function of the held changes, the vault's slots
  and its recorded removals: the vault's own master is recorded as removed (else it is a conflict); exactly one added
  master is held (compared by every byte), whose id is neither live nor recorded as removed; this version understands it;
  it needs a key file if the own one does.
- **The copy.** What the rule gives is written to the configuration, a cache of the sync index. It is computed from the
  `held` map in memory (no further read of the index), at the end of `merge(...)` (which may write the index without a
  commit) and after every commit that writes the index; written only if it changed. A commit that changes the master slot
  without the index, and a re-key, drop it. A write that fails leaves the old copy, never makes a merge or commit fail and
  is tried again next time. `published`, `renewed` and `syncingThrough` (same vault) carry the copy along; the setup of
  another vault drops it.
- **Unlock.** Before: `unlockVault -> requireMatchingKeyFile -> unlockSlots(master slot)`. After: if that ends in
  `WrongMasterException` or `WrongKeyFileException` (not `KeyFileRequiredException`) and there is a copy, the copy is tried:
  1. not at all if it needs no key file while the vault's own master slot (as it is in the file now) needs one, or if the
     given key file is not the one that it needs;
  2. one Argon2id run on the copy gives `DK'`, then `RK'`. `RK'` must open the meta record of the vault's own master slot;
  3. the usual load and verification of every record, nothing installed yet;
  4. the configuration's setup is this vault's (`syncs`), and the rule above, applied to the **sealed index** read with
     `RK'` and to the verified slots and removals, gives exactly the copy (id, params, wrap). An index that is missing or
     damaged gives none.
  If 1, 2 or 4 fails, also by a lack of memory in the second run or a file that cannot be read, all keys are closed and the
  first exception is thrown, unchanged. A former master from a backup, which wraps the same data key, therefore opens
  nothing: the index does not hold it, or its removal is recorded.
- **Taking over**, in the vault that is then open: the existing `takeOver(token)` with the row of the index. Whatever
  `RuntimeException` it throws (too little memory, removed from sync, `removedSlots` full, a lock that waits, a file error),
  the vault stays open, the unlock succeeds and the change goes on waiting. So it does in a read-only vault and a script.
  Until it is taken over, every re-entry still asks for the vault's own master (Javadoc and concept say so).
- For the page and command line to come: `masterAtUnlock()` (null, `TAKEN_OVER`, `WAITS`) in the open vault, and
  `waitingMaster()` (`NONE`, `WAITS`, `WAITS_WITH_KEY_FILE`) in the locked one.

## Slices
| # | Slice (runs on its own) | Check command | expected |
|---|-------------------------|---------------|----------|
| 1 | The local configuration keeps a waiting master: round trip, checksum, malformed text, a new id keeps it, another vault's setup drops it | `mvn -B -q test -Dexec.skip=true -Dtest=LocalRecordTest` | exit 0 |
| 2 | The copy follows the index: set after a merge; not for a conflict, two masters or a dropped key file; gone after the take-over, `keepOwnSlot`, an own new master and a re-key; kept by a new recovery code, a publish, a new id and a rename; a configuration that cannot be written fails neither merge nor commit, costs no id and is tried again | `mvn -B -q test -Dexec.skip=true -Dtest='WaitingMasterTest,Held*Test,SyncIndexTest'` | exit 0 |
| 3 | The unlock. Opens: old and new master, new master with its key file, replaced key file. Refused with the first exception: wrong one (two Argon2id runs, one without a copy), planted copies (another key, a former master, one in a vault without sync, one without the key file: no run), a rejected master whose copy stayed, missing or damaged index. Stays open without a take-over: script, read-only, removed from sync, `removedSlots` full; re-entry then needs the own master. A stop between the commit and the drop of the copy | same as 2, plus `DeviceIdentityTest,SyncCycleTest,SyncScheduleTest,SqliteVault*Test` | exit 0 |
| 4 | Concept text (3.1, 5.8 step 4, 7.1) | `mvn -B -q verify` | exit 0 except the baseline |

## Way back
Door: two-way — nothing writes a `waiting` member until folder sync can be set up; revert the commit.

## Cleanup
`PLAN.md` leaves the branch before the merge.

## Risks
- The local file is not sealed, and former masters from backups and old snapshots wrap the same data key. Whoever writes
  one into the file gains nothing: step 4 of the unlock asks the sealed index and the recorded removals.
- Its Argon2id parameters are checked against the floor and ceiling before the run; at most one more run for each wrong
  passphrase while a change waits, as the concept accepts.
- A second planted master (by someone with the data key) switches the convenience off; the old master still opens.
- Losing the device id by a failed or ill-timed write of the configuration: the copy is written with the counters as they
  are in memory, only after the commit was remembered.
