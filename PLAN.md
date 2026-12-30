# Plan: the sync index (concept folder-sync 5.5, 5.8 step 4)

## Task
Build the next part of folder sync: the sync index `sync/<sha256>.idx`, sealed under `RK`. It keeps what this device
knows of its entries' vectors, so that a purge by a version without sync gets a vector, and the unlock methods that
other devices added, which no later merge brings again. Like the parts before it, no user-visible code calls it yet.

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

**Content.** Device id, SHA-256 of the canonical `sync.pub`, manifest generation; per entry id its effective vector,
bases, `rev` and marks; per bringing device the unlock methods held (slot rows, `sync.pub.at`, ids it removed).

**Written before the commit** of a merge or a publish, for the state that commit makes, and put back if it certainly did
not commit. If it cannot be written, nothing is committed. So nothing recorded as seen can lack its held slots. A
crash in between leaves an index ahead of the vault, which does not apply.

**When vectors apply** — stricter than docs/sync-1.md 7.4, each doubt ends in the fallback:
1. same device id, equal hash of `sync.pub` (contains `seq` and what was seen of the others), vault generation not smaller;
2. per tombstone: `t.rev` > the indexed `rev`. A smaller one comes from an older state of the entry (a restored vault);
   its purge has not seen what the index names.

**Counter never used twice.** Edits of this version after the last index are not in it. This device's member is
therefore raised to the counter the local configuration has for the entry before the merge adds one.

**Held unlock methods.** Per device the latest merged snapshot replaces what that device brought before: a valid vault
holds at most 1 + 1 + 16 + 16 slots, which bounds it; no separate limit, nothing dropped with a notice (the concept's
"16 others" is simplified). Dropped: what became live, is in `removedSlots`, or was brought only by a removed device. The
outcome of `mergeSnapshots` then lists everything held, not only what this call found; `SyncMerge.joined` goes away.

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
| 2 | Vectors: an entry purged without sync stays deleted and a concurrent edit survives; restored vault, own edit after the index, failed and interrupted commit | `mvn -B -q test -Dtest='SyncIndexTest,SnapshotTest,MergeCopyTest'` | exit 0 |
| 3 | Held unlock methods survive later merges, lock and unlock; go when removed; outcome lists all | `mvn -B -q test -Dtest='SyncIndexTest,SnapshotMerge*Test,SnapshotRulesTest'` | exit 0 |
| 4 | Memory: publish and merge allocate no more than they ask for; documents | `mvn -B -q test -Dtest='SnapshotTest,SnapshotMergeMemoryTest,MergeMemoryTest'` | exit 0 |

## Way back
Door: two-way — revert. The `.idx` file is an application file; without it the fallback applies as today.

## Cleanup
`SyncMerge.joined`, `LocalMerge.joinedSlots` and their test, replaced by the held list.

## Risks
- An index ahead of the vault lets a tombstone delete an unseen edit: rules 1 and 2, tested with a restored vault.
- Memory is never freed: the index is read once per merge, written once per merge or publish that commits; measured.
