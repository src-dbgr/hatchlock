Approved: 2026-12-30 (reviewer)

# Plan: the sync index (concept folder-sync 5.5, 5.8 step 4)

## Task
Build the next part of folder sync: the sync index `sync/<sha256>.idx`, sealed under `RK`. It keeps what this device
knows of its entries' vectors, so that a purge by a version without sync gets a vector, and the unlock methods that
other devices added, which no later merge brings again. Only the manual merge of a conflict copy is visible today; it must keep working wherever it does now.

## Class
risky — stored data of the sync, decides which edits a tombstone deletes, sealed records.

## Baseline
`mvn -B -q test-compile` exit 0. `mvn -B -q verify`: 8 tests need IPv6, which this machine lacks (`InstanceFileTest`,
`LocalhostServerTest`); the CI runs them.

## Assumptions
- Assumption: `tombstone.rev = entry.rev + 1` in every released format-7 writer; refuted if one writes less.
- Assumption: a held change that is lost costs a question to the user, never an edit or access; refuted if anything
  but the confirmation (a later part) reads it.

## Design
**File.** `magic || file id (16 random bytes) || count || count sealed pieces`, each at most the record limit, sealed
with `RecordCipher` under `RK`, aad `sync-index/<sync id>/<file id>/<n>/<count>`: pieces of two files, of another vault
or another epoch never mix. Any defect reads as "no index"; an I/O error is an error. Written to a temporary file with
`fsync` and moved, owner-only, like the configuration. At most 32 MiB, else it is written without vectors.

**Content.** Device id, SHA-256 of the vault's sealed state record; per entry id its effective vector, bases, `rev` and
marks; per bringing device the unlock methods held (slot rows, `sync.pub.at`, ids it removed).

**Written before the commit** of a merge or a publish, for the state that commit makes, and put back (best effort) if
it certainly did not commit. That commit always seals the state record anew. If the index cannot be written,
`mergeSnapshots` commits nothing, since what it records as seen would lack its held slots. A manual merge (visible to
users today) and a publish go on: they bring no held slots, and the old index then names another state record. If a merge
writes nothing to the vault but the held list changed, the index alone is written: with the new list and the old
index's device id, state hash and vectors unchanged (none if there was no index), never with vectors of a later moment.

**When vectors apply** — stricter than docs/sync-1.md 7.4, each doubt ends in the fallback:
1. The same device id, and the vault holds **byte for byte the state record** that the index was written with. Its nonce
   is random, and a purge or an edit leaves it alone, so it names one merge or publish: not a vault from before it (a
   crash before the commit, a restored backup), nor another computer's fork that merged the same snapshots. No new
   member in the vault is needed. A changed setting or registry ends it too, until the next merge or publish.
2. Per tombstone: the counter that the local configuration has for the entry is not above this device's member in the
   index. Otherwise this device edited it after the index; the purge may have been made on a file without that edit,
   and that counter plus one would claim it. (Not checking would use a counter twice.)

A merge in which this device takes a new id uses no vectors: the id changed because its counters may stand for two
contents. The held list is read whatever these rules say.
If the indexed vector has 32 members and no room for this device, it is taken as it is (as `LocalMerge.tombstoneExt`).

**Held unlock methods.** Only from `mergeSnapshots`; a manual merge reports differences as today and stores none. It
is carried over by every index written; if the old index cannot be read (an I/O error), a publish and a manual merge
write none, and `mergeSnapshots` commits nothing. Per device the latest merged snapshot replaces what that device brought before: a valid vault holds at most 1 + 1 + 16 + 16
slots and the registry 32 ids, which bounds it (the concept's "16 others" with a notice is simplified). Dropped only
when live, in `removedSlots`, or with the epoch: **not** when the bringing device is removed, since a computer that
came back under a new id marks its old one, which may have brought the only copy of a new recovery slot. The outcome of
`mergeSnapshots` lists everything held, not only what this call found; `SyncMerge.joined` goes away.

## Changes at a glance
- new `vault/SyncIndexFile.java`, `SyncIndexFileTest`, `SyncIndexTest` (whole vaults)
- `vault/SqliteVault.java`: `Change.commit` writes the index for a merge or publish; `mergeSnapshots`, the manual merge
  and `makeSnapshot` use it
- `vault/DeviceIdentity.java`: `follow` moves the `.idx` too (before the high-water file); file writing takes bytes
- `vault/SnapshotsOutcome.java`, `sync/LocalMerge.java`, `sync/SyncMerge.java`, `sync/DeviceCounters.java`
- `docs/concepts/folder-sync.md` 3.3, 5.5, 5.8; `docs/sync-1.md` 7.4, 10.2 (engine scope; vectors unchanged)

## Slices
| # | Slice (runs on its own) | Check command | expected |
|---|---|---|---|
| 1 | File: round trip, several pieces, every damaged byte, wrong key or vault, follows a rename | `mvn -B -q test -Dtest='SyncIndexFileTest,DeviceIdentityTest'` | exit 0 |
| 2 | Vectors: a purge without sync gets the indexed vector and a concurrent edit survives. Fallback after: a restored vault with a raised generation, a crash between index and commit, another fork of the file, an own edit after the index (also when the held list alone was written since), a new id in the merge, a changed state. Full vector. Manual merge with an unwritable folder still works, `mergeSnapshots` commits nothing | `mvn -B -q test -Dtest='SyncIndexTest,SnapshotTest,MergeCopyTest'` | exit 0 |
| 3 | Held unlock methods survive later merges, a publish, lock and unlock and the removal of their device; go when removed or live; outcome lists all; a repeated implausible file stores them; an unreadable index is not replaced | `mvn -B -q test -Dtest='SyncIndexTest,SnapshotMerge*Test,SnapshotRulesTest'` | exit 0 |
| 4 | Memory: `snapshotCost` and `mergeRecordCost` include the index; new cases with 2 000 entries and long vectors in `SnapshotTest` and `SnapshotMergeMemoryTest`; documents | `mvn -B -q test -Dtest='SnapshotTest,SnapshotMergeMemoryTest,MergeMemoryTest'` | exit 0 |

## Way back
Door: two-way — revert. The `.idx` file is an application file; without it the fallback applies as today.

## Cleanup
`SyncMerge.joined`, `LocalMerge.joinedSlots` and their test, replaced by the held list.

## Risks
- An index ahead of the vault lets a tombstone delete an unseen edit: rules 1 and 2, each tested with a vault that must not match.
- Memory is never freed: the index is read once per merge, written once per merge or publish that commits; measured.
