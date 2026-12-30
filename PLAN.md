Approved: 2026-12-30 (reviewer)

# Plan: merge the other devices' snapshots into the open vault

## Task
Next building block of folder sync (docs/concepts/folder-sync.md 3.4 step 3, 3.6 steps 4 to 7, 6.2): the open vault
takes files that `ExchangeFolder.read` authenticated, decides what each one is, verifies its payload as an unlock does,
and merges all accepted ones n-way in one transaction. Nothing in the app calls it yet; the sync cycle comes later.

## Class
risky — security (files from an untrusted folder, though authenticated), stored user data.

## Baseline
`mvn -B -q test-compile` before the first change: see `ar report`. The full verify on this machine fails only in the
8 tests that need IPv6 (`InstanceFileTest` 4, `LocalhostServerTest` 4).

## Assumptions
- One file that fails never stops the others, but a broken limit of the *result* (sync-1 5.4) refuses the whole merge.
  Refuted if the concept wants a merge without the offending peer.
- Slot changes stay held. The result lists them; keeping the slot rows (sync index, concept 5.8 step 4) is a later
  block that must exist before a cycle runs. Refuted if `seen` may not be recorded before that: nothing calls this yet.

## Changes at a glance
- `sync/LocalRecord.java`: `classifyOwn(live, seq, ident)`, over `Sequences.classifyOwn` with the recorded publishes of
  the current epoch only (none after a re-key).
- `sync/SyncMerge.java`: "implausible" counts per file, not per device: of two files of one device in one merge, the
  plausible number is recorded (sync-1 8.3).
- `sync/LocalMerge.java`:
  - `classifyPeer(state, epoch, device, seq, ident)`: verdict against `sync.pub.seen` (nothing seen after a re-key that
    is not recorded yet), or null for a removed device;
  - `snapshotProblem(state, syncId, epoch, device, seq)`: the payload's `sync` against the live vault and the header:
    valid form, same sync id, last element of the chain = the epoch, `pub.dev`, `pub.epoch`, `pub.seq`;
  - `mergeSnapshots(live, peers, vault, device, now)`: `SyncMerge.merge` with all peers and the live vault's own
    sync id, plus whether the result holds anything beyond materialisation and `sync.pub` (concept 3.4 step 4: publish
    again only then).
- `vault/SnapshotsOutcome.java` (new, package-private): one verdict per file, in the order given, and what the merge did:
  written or not, whether it is a reason to publish (this merge alone: a local write, an edit by a version without sync
  and a crash before the publish are the cycle's to notice; the Javadoc says so), counts, conflict copies, settings, held
  slot changes, new devices, this device removed, a new id for this computer. With a new id the verdicts on files of
  the old one do not count any more: they are read again and merged like a peer's.
- `vault/SqliteVault.java`:
  - `mergeSnapshots(List<ExchangeFolder.Pulled>)`. Order per file: verified status and current epoch; own id, removed
    device, sequence number (from the authenticated header, the payload is not opened), each against what is recorded;
    database header without SQLite (newer format told apart, WAL refused); `requireIntact`; heap check over all files;
    then rows and records as an unlock (`verify7`); token salt and parameters equal the vault's; the unlock block equals
    the payload's row and slots; `ident` = hash of the manifest record; `snapshotProblem`; every attachment the vault
    lacks against its digest.
  - Two files of one device with different numbers are both merged. With **one number**, only files that passed all
    checks compete: the same ident is known, of two idents the smaller one is merged and the other is a reused number,
    whatever the order of the files. New rule in sync-1 11.1.
  - A failure to read a **local** copy (`isStorageFailure`, also in the database header, where `VaultRepository.header`
    hides it today) aborts the call with `VaultStorageException` and is never the verdict "damaged", which a cycle caches.
  - A computer that the registry marks as removed merges nothing (`SyncSetupException` REMOVED), as `registerDevice`.
  - A counter of this device's id above the recorded ones in an accepted file: new id before the merge (concept 3.3).
    If it cannot be recorded, the call ends there: no session id as in the manual merge.
  - `mergeFrom`/`applyMerge` take a list of sources instead of one copy; `mergeCopy` passes one.
    `mergeKeyrings` joins several keyrings as sync-1 9.6 says: all keys of all inputs are compared (a conflict refuses,
    needed or not), then reduced to those a resulting entry needs, then counted against 160. One change for `mergeCopy`:
    a copy is no longer refused as `keyring-full` for keys that nothing needs.
  - An empty list materialises the vault (concept 5.2), which the first cycle needs.
- Docs: DESIGN 9.21, concept 6.2 and sync-1 11.1 (two files with one number in one cycle).

Call chain, new: `mergeSnapshots` → classify → open and verify each → `LocalMerge.mergeSnapshots` → `applyMerge` →
`Change.commit` (verified before the commit, one transaction).

## Slices
| # | Slice (runs on its own) | Check command | expected |
|---|-------------------------|---------------|----------|
| 1 | Pure part: verdicts from the header, payload state against header, n-way merge and "worth publishing" | `mvn -B -q test -Dtest='SnapshotRulesTest,SyncMergeVectorsTest'` | exit 0 |
| 2 | Sources as a list in the manual merge; keyring rule: a union above 160 that needs fewer merges (red before), a conflict on an unneeded key refuses, keys of two peers are both taken (with slice 3) | `mvn -B -q test -Dtest='MergeKeyringTest,ManualMergePropertyTest,MergeCopyTest,MergeMemoryTest,MergeApiTest,MergeCliTest'` | exit 0 |
| 3 | `mergeSnapshots` with two and three devices on real files: edits, conflict, deletion, attachments, imported keys, the same file again, order independent | `mvn -B -q test -Dtest=SnapshotMergeTest` | exit 0 |
| 4 | Hostile and odd files: each check of 3.6 seen red without it; the live file byte-identical, the other files still merged; own id, removed, older, reused (both orders, first damaged and second good), implausible; a local read error is no verdict; new id; memory below what is asked for | `mvn -B -q test -Dtest='SnapshotMergeTest,SnapshotMergeRefusalTest,MergeMemoryTest'` | exit 0 |

## Way back
Door: two-way — revert the commit; nothing calls the new method and no format changes.

## Cleanup
None.

## Risks
- The refactoring changes the manual merge that users have: its tests stay untouched and must pass.
- A lost edit: a three-device test compares all vaults after everyone merged everyone's last snapshot.
- Known gap, not closed here: if a clone of this computer counted other edits under the same id, those can dominate this
  computer's own (concept 3.3, 10, 12.2 H2). The new id only protects later edits. A rule change belongs in the concept.
- The heap bound counts all files together, so many large vaults at once are refused, also after a restart. The
  measured bound goes into DESIGN; merging in groups is a later fallback for the cycle.
- Heap (Epsilon frees nothing): the cost is asked for over all files before any record is read, and measured.
