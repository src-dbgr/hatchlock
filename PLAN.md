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
  drops the key file is not tried at the unlock screen. The user then opens the vault with the master it has and decides
  in the open vault, where the choice or the loss is shown (5.8 step 5). Refuted if the concept wants it at the unlock
  screen: it only describes "a new master replacing the one this device has".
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
M docs/concepts/folder-sync.md                               (3.1, 5.8 step 4: which master is tried, when it is dropped)
```
- **The copy.** The configuration is a cache of the sync index and never decides anything. It is brought up to date where
  the held changes are known: after every merge, and after every commit that writes the index. A commit that changes the
  master slot without the index drops the copy. A write that fails leaves the old copy, and is tried again next time; it
  never makes a merge or a commit fail. A copy that is out of date can open the vault, but nothing is applied from it.
- **Unlock.** Before: `unlockVault → requireMatchingKeyFile → unlockSlots(master slot)`. After: if that ends in
  `WrongMasterException`, `KeyFileRequiredException` or `WrongKeyFileException`, and a copy exists whose key file rule the
  given key file meets: one Argon2id run on the copy → `DK'` → `RK'`. `RK'` must open the meta record of the vault's own
  master slot, so a copy with another vault's key counts as a wrong passphrase and never as a damaged vault. Then the
  usual load and verification of every record. In every other case the first exception is thrown, unchanged. A copy that
  is malformed counts as none.
- **Taking over**, in the vault that is now open: read the held changes from the index. Only if the one that may be tried
  at the unlock is byte for byte the copy (id, params, wrap), the existing `takeOver(token)` runs. If the index holds
  another one or none, the copy is replaced by what the index says, and nothing is applied. If it cannot be done now (too
  little memory, read-only, a lock is waiting, a file error), the vault stays open and the change goes on waiting.
- `MasterAtUnlock atUnlock()`: `TAKEN_OVER`, `WAITS`, `DROPPED` or null, and `boolean`-like `waitingMaster()` for the
  locked vault (none / waits / waits and needs its key file), for the page and command line to come.

## Slices
| # | Slice (runs on its own) | Check command | expected |
|---|-------------------------|---------------|----------|
| 1 | The local configuration keeps a waiting master: round trip, checksum, malformed text, a new id keeps it, another vault's setup drops it | `mvn -B -q test -Dexec.skip=true -Dtest=LocalRecordTest` | exit 0 |
| 2 | The copy follows the index: set after a merge; not for conflicts, two masters or a dropped key file; gone after the take-over, `keepOwnSlot` and an own new master; kept by a new recovery code and a rename | `mvn -B -q test -Dexec.skip=true -Dtest=WaitingMasterTest,Held*Test,SyncIndexTest` | exit 0 |
| 3 | The unlock: old and new master, wrong one (two Argon2id runs, one without a copy), key file, planted copy with another key, copy that the index does not hold, damaged and missing index, no take-over in a script or a read-only vault, a take-over that fails leaves the vault open | same as 2, plus `DeviceIdentityTest,SyncCycleTest,SyncScheduleTest,SqliteVault*Test` | exit 0 |
| 4 | Concept text | `mvn -B -q verify` | exit 0 except the baseline |

## Way back
Door: two-way — nothing writes a `waiting` member until folder sync can be set up; revert the commit.

## Cleanup
`PLAN.md` leaves the branch before the merge.

## Risks
- A slot from an unsealed file opens the vault: it opens only if it wraps this vault's data key, which nobody can make
  without having that key. Its Argon2id parameters are checked against the floor and ceiling before the run.
- A stale copy lets a master open this vault that was replaced meanwhile: only until the next merge or unlock with it;
  noticed by the tests of slice 3.
- One more Argon2id run for each wrong passphrase while a change waits, as the concept accepts.
- Losing the device id by a failed or ill-timed write of the configuration: the copy is written with the counters as they
  are in memory, only after the commit was remembered.
