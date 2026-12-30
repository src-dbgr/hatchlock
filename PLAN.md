Approved: 2026-12-30 (reviewer)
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
`LocalhostServerTest` that need IPv6, which this machine does not have, and `RecoveryCodeVaultTest`'s test of a failed
write, which needs a run without root's file rights (`setpriv`).

## Assumptions
- Assumption: everything but a new master needs a re-entry with the master this device has, as removing a device slot
  and replacing the recovery code do today; the concept only says "Was this you?". Refuted if the owner wants one click.
  A new master is confirmed by typing it, as the concept says.
- Assumption: "No" writes nothing for a change that is not a conflict (concept: it stays pending, the page offers the
  re-key). So it needs no method.

## Changes at a glance
- New `vault/HeldSlotChange.java`: one held change as the user is asked about it: a `token` (SHA-256 over direction, id,
  kind, params, wrap and meta), `SlotInfo`, added or removed, from which devices (label, time of the snapshot), and
  - `needsKeyFile` (an added master needs one) and `dropsKeyFile` (this vault's master needs one, the added does not);
  - `conflict`: an added master or recovery slot while this vault has its own that is not recorded as removed: two
    devices changed it apart, and the user may also keep their own;
  - `possible`: false for a slot this version does not understand (taking it over would make the vault read-only), for
    a slot set that F7 4.6 forbids, and always for the removal of the master: this version unlocks only with it. The
    master leaves only through a new one.
  A removal of the master or recovery slot is not listed while a slot of its kind to take its place is held: it is part
  of that change. Different rows under one id are different changes with different tokens.
- New `vault/SlotChangeException.java`: `GONE` (nothing held has this token: applied, removed or replaced meanwhile),
  `NOT_POSSIBLE`, `REMOVED_FULL` (64 removals recorded, or no room in the state record).
- `SqliteVault`, all `synchronized`, vault unlocked, writable and syncing; the token says which change the user saw:
  - `List<HeldSlotChange> heldSlotChanges()`: against `removedSlots` brought up to date (sync-1 10.1: slots that a writer
    did not record as removed count); throws if the index cannot be read, never an empty list instead
  - `void takeOverMaster(String token, Secret newMaster, KeyFile keyFile)`: opens the held master slot with what was
    typed (one Argon2id run) and compares the data key with the one held, in constant time; then replaces the master
  - `void confirmSlotChange(ReEntry reEntry, String token)`: every other change. A recovery code on offer is discarded if
    a recovery slot is taken over.
  - `void keepOwnSlot(ReEntry reEntry, String token)`: only for a `conflict`: the other slot is recorded as removed, which
    travels to its device (concept 5.8 step 5)
- Order in each: find the token, check it, the re-entry or new master, then `mergeSnapshots(List.of())` (brings the vault
  up to date alone, so that purges by a version without sync get their vectors before the state record changes, and
  removals are recorded), then find the token again and commit.
- `LocalMerge.slotChanged(...)`: the state record after it, by `SlotChanges.confirm` and `recordRemoval`, which have
  vectors and no caller yet; `sync.slots` set to the new ids.
- One transaction: slots, state record, manifest. The index is carried along with the held list **unchanged**
  (`carryIndex`): after a crash between index and commit nothing held is lost; the listing filters what is live or
  removed, and the next merge prunes it.
- Nothing deleted. docs: concept 5.8, sync-1 10.3, DESIGN.md where it describes the sync parts that exist.

## How conflicts end (into concept 5.8 step 5)
- Both devices keep their own, or both take the other's: `removedSlots` then names both slots. Each has only the
  removal of its own live slot held, which is not possible. The way out is an ordinary new master or recovery code on
  one device, which the other takes over.
- Two devices changed it and a third has the old one: the third is offered both, neither as a conflict; after it took
  one, the other is a conflict that it can take or reject.

## Slices
| # | Slice (runs on its own) | Check command | expected |
|---|-------------------------|---------------|----------|
| 1 | Listing, and confirming passkeys, device slots, recovery slots and removals; state record and index in the same commit; refusals | `mvn -B -q test -Dtest=HeldSlotTest` | exit 0 |
| 2 | Taking a new master over | `mvn -B -q test -Dtest=HeldMasterTest` | exit 0 |
| 3 | Conflicts and convergence of two and three devices; docs | `mvn -B -q test -Dtest=HeldConflictTest` | exit 0 |

At the end also `mvn -B -q test -Dtest='Sync*Test,Snapshot*Test,Slot*Test,Held*Test'` and the full verify.

Tests that must be there: a planted slot is never applied without the call; a slot that wraps another key never replaces
the master; the same id with another row from the same device is `GONE`; `{M, R, P}` with the master removed elsewhere is
not possible to confirm; a removal by a version without sync just before a confirmation still travels; the new index
beside the old vault still holds the slot; an unreadable index is an error; the old master opens until the new one is
taken over and not after; wrong passphrase and key file; 64 removals; the held slot is stored byte for byte; the
confirmed state reaches the other devices, nothing is held anywhere afterwards, and it counts as unpublished; both
devices decide at once, for master and recovery; three devices.

## Way back
Door: two-way. Revert the PR; no format changes. Slots taken over are ordinary slots.

## Cleanup
none

## Risks
- Locking the user out: a master slot is only taken over after it opened to this vault's data key; the slot set rule is
  checked in the commit as for every slot change, and the master is never only removed.
- A recovery or passkey slot cannot be tried here: whoever has the data key could plant one. That is why it is asked
  about, shown with its device and date, and needs the master.
- Losing the record of a removal: covered by the materialisation above and its test.
