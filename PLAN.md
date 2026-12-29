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
  place for it. So the very first merge of two copies still decides by the hash and reports the change, as today.
  Refuted if the specification wants the key made by a setting change.
- Assumption: a call that stores the value already stored is no change and records nothing.
- Assumption: a vault opened without a device id (no local configuration) records nothing, as a writer without sync;
  the next merge notices the change if the setting has an item (sync-1 9.3).

## Changes at a glance
- `sync/LocalMerge.java`: new pure `settingChanged(before, after, key, device, now)`: `lww.<key>` =
  `{n: the vault's n + 1 (or 1), dev, v, at}`, `n` never above the largest integer. `after` as it is if there is no
  valid `sync`, no device, no change of the value, or no room in the record (the setting itself must not fail for it).
- `vault/SqliteVault.java`: `setBrowserAccess` and `setCardNumberHint` use it.
- docs: folder-sync.md 15 (what changed), DESIGN.md 9.21.

An older version reads such a vault unchanged: it keeps the key `sync` byte for byte, and `lww` items are part of the
released form and merge rules.

## Slices
The tests are written first and seen red.

| # | Slice (runs on its own) | Check command | expected |
|---|-------------------------|---------------|----------|
| 1 | A setting changed after a merge survives the merge of a copy that did not change it, for both settings and both values; the later change in the copy wins if its `n` is larger; a vault without `sync` stays byte for byte as before; the rules of `settingChanged`; docs | `mvn -B -q test -Dtest='SettingChangeTest,MergeCopyTest'` | exit 0 |

## Way back
Door: two-way — revert; items already written stay valid under the released merge rules.

## Cleanup
none

## Risks
- A setting change that fails because of the new item: it never refuses, it leaves the item out.
- Browser access turned off on this computer and turned on again by a merge: this is the defect being fixed for
  vaults that merged before; the outcome of a merge still names every setting that it changed.
