Approved: 2026-12-30 (reviewer)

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
  cycle, which follows at once, does both (3.4 steps 3 and 4). Nothing enforces that a merge step ran before a
  snapshot, but a snapshot without it is still merged correctly (sync-1 6.2: a missing vector counts as empty, edits
  of an older writer go to the publisher). Refuted if a peer would drop a version of such a snapshot.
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
- docs: folder-sync.md (status; 3.1 and 3.3: the label is also in the local configuration, in plain text; 3.3: when
  an old id is marked; 8.1), DESIGN.md 9.21.

Set-up, in this order:
1. Checks, which write nothing: label not blank and at most 48 bytes in canonical form; exchange name valid as a
   vault name; the sync folder is an existing folder, taken by its real path; neither the vault file (its link target
   too) nor the local `sync/` folder lies in it, by real path and by walking up their parents with `isSameFile`
   (bind mounts, macOS firmlinks). The state has a valid `sync` or none; the registry has room for one more id.
2. The exchange folder is created with a call that fails if the name exists (owner-only where there are modes); an
   existing one is taken. Either way it is then opened without following a link, which refuses a link or a file.
3. A vault without a sync id, **or whose registry is empty** (a manual merge makes a sync id of its own on each
   computer), is refused if that open folder holds anything that may be a snapshot: any visible name ending in
   `.hlsync` or like a conflict copy of one, any placeholder, a listing that was cut off. That is another vault, or this one from another
   computer, and calls for joining (8.2). A new, empty folder that step 2 made stays; it is harmless.
4. The sync id is drawn if there is none, and the new device id chosen; configuration and high-water file are
   written, the configuration with the mark of the **new** sync id, although the vault does not hold it yet.
5. One transaction writes the state. No `sync` yet: sync id, epoch, slots, publisher block (number 0), registry with
   this device. A valid `sync`: only the registry changes; `epoch`, `slots` and `pub` stay, since a difference between
   them and the vault is how materialisation notices a re-key or a removed slot (sync-1 10.1, 13.2).

A crash between 4 and 5: a vault that had no sync id does not match the configuration, so the next unlock drops the
set-up (existing rule `belongsTo`) and takes a new id. A vault that had one syncs but its device is not registered;
`makeSnapshot` refuses until `registerDevice` ran, which the sync cycle calls and which needs only the label in the
configuration. If the commit **fails** without a crash, the session goes on under the new id, which gave out nothing
before: later edits count under it as usual, and a second try takes another new id. Same two outcomes at the next unlock.

**Marking the ids this computer no longer uses.** A merge ignores the files of a removed device, so a mark set too
early drops the edits that only the old id's snapshot still holds. So:
- After an automatic new id (restore, doubt) the id stays in the registry as it is until `registerDevice(merged)`
  is told that its snapshot **was merged**. A missing file proves nothing (not downloaded yet, share not mounted,
  listing cut off): the id stays unmarked, which costs a stale line in the device list, never an edit. Whether the
  merged file was the newest one of that id is for the sync cycle to judge; this block only documents it.
- An id given up by `setUpSync` itself (another folder) is marked at once if the registry has it: the vault agreed
  with the records of that id, so it holds all its edits.

`registerDevice(merged)`: adds this device if it is missing, and marks `merged` ∩ the configuration's retire list.
A device that is itself marked as removed stays removed (refused). The label of a device that got a new id is the
one the registry has for its latest retired id, else the one in the configuration. More than 32 ids, stubs included,
or a state record that is too large: refused, nothing written; the device then cannot publish, which the sync
status will have to say. Nothing is written if nothing changes.

Not built here, and named as open in the concept: the warning when the vault's own folder looks synced (3.1), joining,
leaving, refusing a re-key while syncing, the sync cycle.

## Slices
The new test classes are written first; the red run is recorded with `ar check --slice` before the code.

| # | Slice (runs on its own) | Check command | expected |
|---|-------------------------|---------------|----------|
| 1 | Registry rules, pure: set-up of the state, registering, marking merged ids only, 32 ids, label, size limit; a new id avoids the registry | `mvn -B -q test -Dtest='RegistryTest,LocalRecordTest,DeviceIdentityTest,MergeCopyTest'` | exit 0 |
| 2 | `setUpSync` with the folder checks (links, vault after a manual merge, placeholder), `registerDevice` (a file that is missing and arrives later), failed commit then edit, retry and unlock; a snapshot only of a registered device; concept and DESIGN.md say what is built | `mvn -B -q test -Dtest='SyncSetupTest,SnapshotTest,MergeCopyTest'` | exit 0 |

## Way back
Door: two-way — revert; nothing in the app calls it, so no vault and no local file can contain any of it.

## Cleanup
`SqliteVault.syncThrough` is replaced and removed.

## Risks
- A live vault put into the folder that a service copies: refused by real path, tested with links.
- A used counter under a new id, or an old id marked as removed before its last edits were merged: tests for both.
- Two vaults in one exchange folder: refused at set-up unless the vault's registry already names devices; a file planted later is the sync cycle's
  matter (it checks the sync id, 3.6 step 6).
