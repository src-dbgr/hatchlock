# Plan: a re-key records its epoch in the sync state

## Task
First of several steps towards a re-key of a vault that syncs (concept folder-sync 7.2, docs/sync-1.md 13.1). The computer
that re-keys writes the sync state of the new epoch in the same transaction; what belongs to the former epoch (the sync
index, a master passphrase that waits for the user) goes; the next sync cycle publishes under the new key; files of a
former epoch are never read. The re-key of a vault that syncs stays refused for users (`REKEY_WHILE_SYNCING`): the other
computers cannot take it over yet.

## Class
risky: security (a re-key locks out whoever has the former key), stored user data.

## Baseline
`mvn -B -q test-compile`: exit 0. The full check is that of the commit this starts from.

## Assumptions
- Assumption: a re-key that cannot write the new sync state (no id for this computer, a damaged or full state record) must
  not fail. It then writes the rotation list alone, as released versions do. Without an id the next merge records the
  epoch (13.2); with a damaged or full record merges are refused, before the re-key as after it. Nothing of the former
  epoch becomes usable either way.
- Assumption: nobody but tests reaches a re-key with an active set-up; refuted if the check in `rekeyPreflight` has a gap.

## Reachable for users today
A vault with a sync state that no longer syncs (after "stop syncing", or after a merge of a conflict copy) can be re-keyed.
Its state now gets the epoch at once instead of in the next merge. Two
results get better: a list that is finished before the first merge is not brought back by an older copy (tested), and a
slot removed before that merge is recorded as removed.

## Changes at a glance
- `SqliteVault.rekey`: the state comes from `LocalMerge.rekeyed` (new), which uses the existing, tested
  `SlotChanges.rekeyState`; an epoch that nobody recorded is put into the chain before it. After the commit the sync index
  is deleted (sealed under the former key, so nothing can read it anyway). The waiting master is dropped as before.
- `forgot` (docs/sync-1.md 8.1, 9.4): a re-key sets it to `null` unless it is before the new `since`. Otherwise the next
  merge drops the new rotation list: after a list made and finished by a clock that ran ahead, or with a time planted under
  the former key. The same for a re-key by a version without sync (13.2). Specification, Java, the Python check and the
  vectors change together; existing vectors stay byte for byte, four are added. The concept and two comments follow.
- Tests: `RekeySyncTest` (new). A new hook makes the re-key of a version without sync, for the tests of an
  epoch that the chain lacks: `SnapshotTest`, and `SettingChangeTest` and `MergeCopyTest` with both kinds of re-key.

## Slices
| # | Slice | Check command | expected |
|---|-------|---------------|----------|
| 1 | state of the new epoch, index dropped, `forgot` | `mvn -B -q test-compile surefire:test@default-test -Dexec.skip=true -Dtest='RekeySyncTest,RekeyTest,RekeyVectorsTest,SnapshotTest,SettingChangeTest,MergeCopyTest,WaitingMasterTest,SyncCycleTest,SyncMergeVectorsTest'` | exit 0 |
| 2 | vectors recomputed independently | `python3 -I src/test/resources/vectors/check_sync_vectors.py` | exit 0 (with the former rule the two new vectors with a late `forgot` fail: shown once) |
| 3 | everything | `mvn -B -q verify` | exit 0, but for the 8 IPv6 tests of the baseline on this machine; CI runs all |

`RekeySyncTest` covers: every member of the state; the next cycle (published under the new key with number 1, an edit made
under the former key not taken in, the id stays); what waited is gone; killed right after the commit (this computer's three
local files put back as they were: id stays, former masters open nothing, the cycle repairs the rest); a failure before the
commit; an unrecorded earlier epoch; the rotation list after a merge; a vault that no longer syncs.

## Way back
Door: two-way for the code. The state is what 13.2 makes of any re-key in the next merge, so released versions and the
present one read it.

## Not in this step
Taking over the re-key on other computers, its texts, and lifting the refusal. A re-key while "stop syncing" has not
finished: `isLeaving` recognises that by `pub.at`, which a re-key clears; to be decided before the refusal is lifted. So is whether a vault that syncs
refuses the re-key when its state record cannot be written, instead of falling back.

## Cleanup
none; this file is removed before the merge.

## Risks
A wrong chain costs this computer its id or stops publishing: both are asserted in the tests.
