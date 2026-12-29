Approved: 2026-12-29 (reviewer)
# Plan: a manual merge keeps the setting that was changed

## Task
A manual merge of a conflict copy can silently undo a setting of the vault (card number hints, browser access): no
writer records that a setting was changed, so the merge decides by a hash (docs/sync-1.md 9.2, tie at `n` = 0;
docs/concepts/folder-sync.md 15). docs/sync-1.md 9.2 already says what a sync-aware writer records; do it.

## Class
risky — stored user data (the vault's state record).

## Baseline
`mvn -B -q test-compile`: exit 0. `mvn -B -q verify`: exit 1 on this machine: 8 tests need IPv6 (4 in
`InstanceFileTest`, 4 in `LocalhostServerTest`). CI runs them.

## Assumptions
- Assumption: only a vault that has the key `sync` records it, as the specification says; a vault without one has no
  place for it. What stays open, and the concept will say: a setting changed **before the vault's first merge** has no
  record, and that merge makes none, so merges go on deciding it by the hash (and naming it in their outcome) until it
  is changed the next time.
- Assumption: a change is a change of what the setting means, and absent means on. Switching on what was never
  switched off records nothing, so it cannot beat a real "off" elsewhere.
- Assumption: a vault opened without a device id records nothing, as a writer without sync; if the setting has an
  item, the next merge notices the change (sync-1 9.3), else the hash decides. The same if the record has no room.

## Changes at a glance
- `sync/LocalMerge.java`:
  - new pure `settingChanged(before, after, key, epoch, slotIds, device, now)`: `lww.<key>` = `{n + 1, dev, v, at}`;
    `n` the vault's, plus one more if a writer without sync changed the setting since (`v` stale, 9.3), 0 without an
    item, never above the largest integer. `after` as it is if there is no valid `sync`, no device, no change, or no
    room in the record (the setting itself must not fail for it).
  - new `epochRecorded(state, epoch, slotIds, device)`: sync-1 13.2 on the state alone (chain, `since` from the open
    `rotation`, `pub`, `removedSlots`, `slots`, every `n` 0), nothing if the chain ends in the epoch. A re-key in this
    app does not write the chain, and a merge then sets the live vault's `n` to 0.
  - `mergeCopy` brings the settings of the **copy** up to date as the merge does it for the live vault: `epochRecorded`,
    then 9.3 (a setting changed by a version that records nothing, 2.4.1 too, gets `n + 1`), with the copy's derived device id,
    so that merging the same copy again changes nothing. `settingChanged` does both to the live state first. Removed
    slots of the copy (10.1) are not recorded, as today.
- `sync/SyncMerge.java`: the loop of 9.3 becomes a method that both use; no change of behaviour, the vectors check it.
- `vault/SqliteVault.java`: `setBrowserAccess` and `setCardNumberHint` use it, the latter with one time for the item
  and the entries.
- docs: sync-1.md 18 (step 2: re-key and settings of the copy), folder-sync.md 15, DESIGN.md 9.21.

An older version reads such a vault unchanged: it keeps the key `sync` byte for byte, and `lww` items are part of the
released form and merge rules.

## Slices
The tests are written first and seen red.

| # | Slice (runs on its own) | Check command | expected |
|---|-------------------------|---------------|----------|
| 1 | A setting changed after a merge survives the merge of a copy that did not change it, for both settings and both values; a change in the copy (larger `n`) wins; a re-key between the changes and the copy, with the later change here and in the copy; a change in the copy by a version that records nothing, with and without a re-key, and the same copy merged twice; a vault without `sync` gets none; the rules of `settingChanged`, absent and stale values included; docs | `mvn -B -q test -Dtest='SettingChangeTest,MergeCopyTest,SyncMergeVectorsTest'` | exit 0 |

## Way back
Door: two-way — revert; items already written stay valid under the released merge rules.

## Cleanup
none

## Not solved here
Card number hints on here and off in the copy: entries taken from the copy keep empty hints (sync-1 9.5 fills them only
when the live vault changes from off to on). As today.

## Risks
- A setting change that fails because of the new item: it never refuses, it leaves the item out.
- Browser access turned off on this computer and turned on again by a merge: this is the defect being fixed for
  vaults that merged before; the outcome of a merge still names every setting that it changed.
