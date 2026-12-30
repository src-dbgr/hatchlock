# Plan: confirm unlock methods that other devices changed

## Task
Folder sync holds back every change of an unlock method (slot) that another device made (concept folder-sync 5.8
step 4; done: `SqliteVault.mergeSnapshots`, kept in the sync index). This adds the step in which the user takes such a
change over on this device, or keeps their own when two devices changed the same one. Engine only: like the rest of
folder sync it has no API, page or command yet.

## Class
risky: it changes who can open a stored vault, and it is a concurrency boundary with sync cycles.

## Baseline
`mvn -B -q test-compile` exit 0. `mvn -B -q verify` exit 1: only the 4 tests of `InstanceFileTest` and the 4 of
`LocalhostServerTest` that need IPv6, which this machine does not have.

## Assumptions
- Assumption: everything but a new master needs a re-entry with the master this device has, as removing a device slot
  and replacing the recovery code do today; the concept only says "Was this you?". Refuted if the owner wants one click.
  A new master is confirmed by typing it, as the concept says.
- Assumption: "No" writes nothing for a change that is not a conflict (concept: it stays pending, the page offers the
  re-key). So it needs no method.

## Changes at a glance
- New `vault/HeldSlotChange.java`: one held change as the user is asked about it: `SlotInfo`, added or removed, whether a
  master needs a key file, from which devices (label, time of the snapshot), and
  - `conflict`: an added master or recovery slot while this vault has its own that is not recorded as removed: two
    devices changed it apart; the user may also keep their own;
  - `possible`: whether the slot set it leads to is allowed (F7 4.6).
- New `vault/SlotChangeException.java`: `GONE` (no longer held: applied, removed or replaced meanwhile), `CONTRADICTS`
  (two devices bring different rows under one id, or a slot that does not hold this vault's key), `NEWER` (a slot this
  version does not understand; taking it over would make the vault read-only), `REMOVED_FULL` (64 removals recorded, or
  no room in the state record).
- `SqliteVault`, all `synchronized`, vault unlocked, writable and syncing:
  - `List<HeldSlotChange> heldSlotChanges()`
  - `void takeOverMaster(String id, Secret newMaster, KeyFile keyFile)`: opens the held master slot with what was typed
    (one Argon2id run) and compares the data key with the one held, in constant time; then replaces this vault's master
  - `void confirmSlotChange(ReEntry reEntry, String id)`: every other change
  - `void keepOwnSlot(ReEntry reEntry, String id)`: only for a `conflict`: the other device's slot is recorded as removed,
    which travels to it (concept 5.8 step 5)
- `LocalMerge.slotsChanged(state, epoch, live ids, next ids, removed ids, device)`: the state record after it, with
  what a version without sync changed recorded first (sync-1 10.1, 13.2): otherwise writing `sync.slots` would forget it.
- One transaction: slots, state record, manifest, and the sync index with what is still held (not required, as for a
  publish: an index that stays old lists only what the vault does not have or has not recorded as removed).
- Nothing deleted. docs: concept 5.8, sync-1 10.3, DESIGN.md where it describes the sync parts that exist.

## Slices
| # | Slice (runs on its own) | Check command | expected |
|---|-------------------------|---------------|----------|
| 1 | Listing, and confirming passkeys, device slots, recovery slots and removals; state record and index in the same commit; refusals | `mvn -B -q test -Dtest=HeldSlotTest` | exit 0 |
| 2 | Taking a new master over: wrong passphrase, key file, slot of another key, old master opens until then and not after | the same with the new cases | exit 0 |
| 3 | Conflicts: keep one's own, both devices decide at once, three devices converge; 64 removals; failed commit; docs | the same, and `mvn -B -q test -Dtest='Sync*Test,Snapshot*Test,Slot*Test'` | exit 0 |

Tests that must be there: a planted slot is never applied without the call; a slot that wraps another key never replaces the
master; a removal by a version without sync just before a confirmation still travels; the confirmed state reaches the
other devices and nothing is held anywhere afterwards; a confirmation counts as unpublished; the held slot is stored byte
for byte; an id that was replaced by the next snapshot is `GONE`.

## Way back
Door: two-way. Revert the PR; no format changes. Slots taken over are ordinary slots.

## Cleanup
none

## Risks
- Locking the user out: a master slot is only taken over after it opened to this vault's data key; the slot set rule is
  checked in the commit as for every slot change.
- A recovery or passkey slot cannot be tried here: whoever has the data key could plant one. That is why it is asked
  about, shown with its device and date, and needs the master.
- Losing the record of a removal: covered by the materialisation above and its test.
