Approved: 2026-12-29 (reviewer)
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
1. Refused before anything is written: locked, read-only, no folder sync, no local identity (`identity`, not a session's
   id), this device removed in the registry, an epoch chain whose last element is not the vault's epoch, the new `sync`
   above the 12 000 bytes of 4.2 or the new state record above its limit; too little heap for reading the rows.
2. Order: (a) number = `identity.nextSequence`; (b) commit of the state with `pub` = this device, epoch, number, now;
   `seen` stays within one epoch and is emptied in another; (c) `VACUUM INTO` the private `sync/tmp`; (d) check the copy;
   (e) write the envelope beside it, its unlock block and `ident` read from the copy; (f) `identity.publishing` records
   number and ident in both local files. Only then the file is returned. A stop costs at most a number, and no number is
   returned for publishing twice (one that was never returned may come again: two computers on one vault file).
3. (d) is: intact (as for merges); at most 128 MiB, else a refusal of its own type that the caller can tell apart; the
   very manifest record of the vault in memory; and the manifest computed anew over all rows of the copy (slots, vault
   row, keyring, state, every record; no entry is opened) equals it. Accepted limit, as the format has it: of
   attachment chunks the manifest covers the ids; a peer checks their content (3.6 step 7) and refuses the file.
4. Temporary files: a prefix of their own (`.snapshot-<vault>-`), payload and envelope named from one random id;
   leftovers of that prefix are deleted once, at the start. The payload copy is deleted in every case, the envelope file
   if anything fails. Nothing is created outside `sync/tmp`; files are owner-only. Emptying `sync/tmp` at the start
   of the app and of every cycle (3.4), also after a rename, stays with the cycle.
5. Contract for the caller, in the Javadoc: publish while this instance still holds the vault's file lock, one snapshot
   at a time, and only if device id and epoch are still those of the snapshot; then delete the file.
6. `K_snap` is wiped after use. No key, passphrase or entry text in an exception.

## Tests
A snapshot read back by `ExchangeFolder.read` verifies under the vault's key, its payload opens with the master and
holds every entry, and its block matches the payload; numbers rise over snapshots, unlocks and failures; `seen` is kept
in an epoch and emptied with a number from 1 in a new one; a renewed device id; two computers on one file; failures at
(c), (d), (e) and (f) leave no file and record nothing as published; a row, a slot or the vault row changed by another
program without the manifest is not published; the size cap; the refusals of rule 1 write nothing; leftovers go, a
merge in between deletes no snapshot; `Envelope.write` equals `Envelope.encode` byte for byte.

## Slices
1. `Envelope.write`. Check: `mvn -B -q test -Dtest=EnvelopeFileTest`, red first
2. `makeSnapshot`. Check: `mvn -B -q test -Dtest=SnapshotTest,MergeCopyTest,DeviceIdentityTest`
3. DESIGN 9.21. Check: `mvn -B -q test-compile`

## Rollback
Revert the commit: nothing calls it.
