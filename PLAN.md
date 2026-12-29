# Plan: make this device's snapshot

## Task
Next building block of folder sync (docs/concepts/folder-sync.md 3.4 step 4, 3.5 steps 1 and 2; docs/sync-1.md 14):
the open vault writes its publisher block and makes the snapshot file that `ExchangeFolder.publish` puts into the
folder. Nothing calls it yet, so nothing visible changes. Not here: when to publish, the merge of peers, the registry.

## Class
risky - a sequence number used twice looks like a second device; a snapshot is a copy of the whole vault.

## Baseline
As on the branch below: `test-compile` exit 0; `verify` exit 1, only the 8 tests that need IPv6.

## Assumptions
- One thread syncs a vault. Refuted by a caller that makes two snapshots at once.
- The merge before a publish has materialised the vault (concept 3.4 steps 3 and 4), so a chain that does not end with
  the vault's epoch, or a registry in which this device is removed, is an error of the caller here, not a user message.

## Changes at a glance
- `sync/Envelope.write`: header, tag and payload streamed from a file into a new file (one buffer, one pass, fsync).
- `sync/SyncState` or `LocalMerge`: the state with the next publisher block, pure.
- `vault/SqliteVault.makeSnapshot()`: steps below; returns the device id and the file. The caller publishes it
  outside the vault's monitor (a folder can be slow) and deletes it.

## Rules
1. Refused before anything is written: locked, read-only, no folder sync, no local identity, this device removed in the
   registry, an epoch chain whose last element is not the vault's epoch, or a `sync` above the 12 000 bytes of 4.2.
2. Order: (a) number = `identity.nextSequence`; (b) commit of the state with `pub` = this device, epoch, number, now;
   `seen` stays within one epoch and is emptied in another; (c) `VACUUM INTO` the private `sync/tmp`; (d) check the copy:
   intact, the very manifest record of the vault in memory, at most 128 MiB; (e) write the envelope beside it, its unlock block
   and `ident` read from the copy; (f) `identity.publishing` records number and ident in both local files. Only then
   the file is returned. A stop anywhere before (f) costs a number; a stop after it too. No number is ever given twice.
3. The payload copy is deleted in every case, the envelope file if anything fails; what a crash leaves is deleted at the
   next snapshot of this vault, as for merges. Nothing is created outside `sync/tmp`; files are owner-only.
4. `K_snap` is wiped after use. Nothing of the vault is in an exception's text.

## Tests
A snapshot read back by `ExchangeFolder.read` verifies under the vault's key, its payload opens with the master and
holds every entry, and its block matches the payload; numbers rise over snapshots, unlocks and failures; `seen` is kept
in an epoch; a failure at (c), (e) and (f) leaves no file and burns the number; the refusals of rule 1 write nothing;
an interrupted run's leftovers go; `Envelope.write` equals `Envelope.encode` byte for byte.

## Slices
1. `Envelope.write`. Check: `mvn -B -q test -Dtest=ExchangeFolderTest,SyncMergeVectorsTest,EnvelopeFileTest`
2. `makeSnapshot`. Check: `mvn -B -q test -Dtest=SnapshotTest,MergeCopyTest,DeviceIdentityTest`
3. DESIGN 9.21. Check: `mvn -B -q test-compile`

## Rollback
Revert the commit: nothing calls it.
