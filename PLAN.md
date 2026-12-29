# Plan: set folder sync up and keep the device registry

## Task
Next building block of folder sync (docs/concepts/folder-sync.md 8.1, 4.2, 3.3): the open vault can be set up to
sync through a folder, and its registry names this device and marks the ids this computer no longer uses. Like
the blocks before it, nothing in the app calls it yet.

## Class
risky — stored user data (the state record, the local sync configuration) and a security boundary (what may lie
in a folder that a sync service reads).

## Baseline
`mvn -B -q test-compile`: exit 0. `mvn -B -q verify`: exit 1 on this machine: 8 tests need IPv6 (4 in
`InstanceFileTest`, 4 in `LocalhostServerTest`). CI runs them.

## Assumptions
- Assumption: materialising every entry (5.2) and publishing need not be part of the set-up itself: the first sync
  cycle, which follows at once, does both before anything is published (3.4 steps 3 and 4). Refuted if a snapshot
  can be made before a merge step ran; today `makeSnapshot` already requires that its caller merged first.
- Assumption: an unreleased local file format may gain a member (`label` in `folder` of `sync/<sha256>.json`). No
  release and no code path in the app writes that part yet. Refuted if a release contains a caller of `syncThrough`.

## Changes at a glance
- `sync/LocalMerge.java`: new `setUp(state, epoch, slotIds, syncId, device)` (adds the state key `sync` if there is
  none, refuses an invalid one) and `registered(state, device, label, retired, now)` (pure). `initialState` takes
  the epoch, the state and the slot ids instead of a whole snapshot. `published` refuses a device that is not in the
  registry.
- `sync/FolderSetup.java`, `sync/LocalRecord.java`: the label of this device.
- `sync/LiveState.java`: the ids of the registry, so that a new id is none of them (3.3).
- `sync/ExchangeFolder.java`: whether the folder holds any snapshot.
- new `vault/SyncFolderCheck.java`: checks of the chosen folder and exchange name (3.1), creates the exchange folder.
- new `vault/SyncSetupException.java`: why a set-up was refused, as an enum for the later dialog.
- `vault/DeviceIdentity.java`: takes the label; a new id avoids the registry.
- `vault/SqliteVault.java`: `setUpSync(folder, exchange, label)` replaces `syncThrough`; `registerDevice(merged)`.
- docs: folder-sync.md (status, 3.3, 8.1), DESIGN.md 9.21.

Set-up, in this order:
1. Checks, which write nothing: label not blank and at most 48 bytes in canonical form; exchange name valid as a
   vault name; the sync folder is an existing folder, taken by its real path; neither the vault file nor the local
   `sync/` folder lies in it (real paths; the vault file's own link target too); the exchange name in it is free or a
   real folder, no link. The state has a valid `sync` or none; the registry has room for one more id.
2. A vault **without** a sync id is refused if the exchange folder holds anything that may be a snapshot: that is
   another vault, or this one from another computer, and calls for joining (8.2).
3. The exchange folder is created if it is missing (owner-only where there are modes).
4. The sync id is drawn and the new device id chosen; configuration and high-water file are written.
5. One transaction writes the state: sync id, epoch, slots, publisher block (number 0), this device in the registry.

A crash or failure between 4 and 5: a vault that had no sync id does not match the configuration, so the next
unlock drops the set-up (existing rule `belongsTo`). A vault that had one syncs but its device is not registered;
`makeSnapshot` refuses until `registerDevice` ran, which the sync cycle calls and which needs only the label in
the configuration.

`registerDevice(merged)`: adds this device if it is missing, and marks those ids of the configuration's retire list
as removed whose snapshot the caller has merged or found missing. **Not all of them at once:** a merge ignores the files of a
removed device, so a mark set too early would drop the edits that only the old id's snapshot still holds (a vault
restored from a backup). A device that is itself marked as removed stays removed. The label of a device that got a
new id is the one the registry has for its latest retired id, else the one in the configuration. Nothing is written
if nothing changes.

## Slices
| # | Slice (runs on its own) | Check command | expected |
|---|-------------------------|---------------|----------|
| 1 | Registry rules, pure: set-up of the state, registering, marking retired ids, 32 ids, label, size limit; a new id avoids the registry | `mvn -B -q test -Dtest='RegistryTest,LocalRecordTest,DeviceIdentityTest'` | exit 0 |
| 2 | `setUpSync` with the folder checks, and `registerDevice`; a snapshot only of a registered device; crash between configuration and commit | `mvn -B -q test -Dtest='SyncSetupTest,SnapshotTest,MergeCopyTest'` | exit 0 |
| 3 | Concept and DESIGN.md say what is built | `mvn -B -q test-compile` | exit 0 |

## Way back
Door: two-way — revert; nothing in the app calls it, so no vault and no local file can contain any of it.

## Cleanup
`SqliteVault.syncThrough` is replaced and removed.

## Risks
- A live vault put into the folder that a service copies: refused by real path, tested with links.
- A used counter under a new id, or an old id marked as removed before its last edits were merged: tests for both.
- Two vaults in one exchange folder: refused at set-up of a new sync id; a file planted later is the sync cycle's
  matter (it checks the sync id, 3.6 step 6).
