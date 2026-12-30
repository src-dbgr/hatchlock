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
- `sync/LocalRecord.java`: `classifyOwn(live, seq, ident)`, over `Sequences.classifyOwn` with the recorded publishes.
- `sync/LocalMerge.java`:
  - `classifyPeer(state, epoch, device, seq, ident)`: verdict against `sync.pub.seen` (nothing seen after a re-key that
    is not recorded yet), or null for a removed device;
  - `snapshotProblem(state, syncId, epoch, device, seq)`: the payload's `sync` against the live vault and the header:
    valid form, same sync id, last element of the chain = the epoch, `pub.dev`, `pub.epoch`, `pub.seq`;
  - `mergeSnapshots(live, peers, vault, device, now)`: `SyncMerge.merge` with all peers and the live vault's own
    sync id, plus whether the result holds anything beyond materialisation and `sync.pub` (concept 3.4 step 4: publish
    again only then).
- `vault/SnapshotsOutcome.java` (new, package-private): one verdict per file, in the order given, and what the merge did:
  written or not, worth publishing, counts, conflict copies, settings, held slot changes, new devices, this device
  removed, a new id for this computer.
- `vault/SqliteVault.java`:
  - `mergeSnapshots(List<ExchangeFolder.Pulled>)`. Order per file: verified status and current epoch; own id, removed
    device, sequence number (from the authenticated header, the payload is not opened); same device and number twice in
    one call: the same ident is known, another ident is a reused number (first file wins, as if they came one after the
    other); database header without SQLite (newer format told apart, WAL refused); `requireIntact`; heap check over all
    files; then rows and records as an unlock (`verify7`); token salt and parameters equal the vault's; the unlock
    block equals the payload's row and slots; `ident` = hash of the manifest record; `snapshotProblem`; every
    attachment the vault lacks against its digest.
  - A computer that the registry marks as removed merges nothing (`SyncSetupException` REMOVED), as `registerDevice`.
  - A counter of this device's id above the recorded ones in an accepted file: new id before the merge (concept 3.3).
  - `mergeFrom`/`applyMerge` take a list of sources instead of one copy; `mergeCopy` passes one and behaves as before.
    `mergeKeyrings` joins several keyrings and takes over only keys that a resulting entry needs (sync-1 9.6).
  - An empty list materialises the vault (concept 5.2), which the first cycle needs.
- Docs: DESIGN 9.21, concept 6.2 and sync-1 11.1 (two files with one number in one cycle).

Call chain, new: `mergeSnapshots` → classify → open and verify each → `LocalMerge.mergeSnapshots` → `applyMerge` →
`Change.commit` (verified before the commit, one transaction).

## Slices
| # | Slice (runs on its own) | Check command | expected |
|---|-------------------------|---------------|----------|
| 1 | Pure part: verdicts from the header, payload state against header, n-way merge and "worth publishing" | `mvn -B -q test -Dtest=SnapshotRulesTest` | exit 0 |
| 2 | Sources as a list in the manual merge, keys needed only | `mvn -B -q test -Dtest='MergeCopyTest,MergeMemoryTest,MergeApiTest,MergeCliTest'` | exit 0 |
| 3 | `mergeSnapshots` with two and three devices on real files: edits, conflict, deletion, attachments, imported keys, the same file again, order independent | `mvn -B -q test -Dtest=SnapshotMergeTest` | exit 0 |
| 4 | Hostile and odd files: each check of 3.6 seen red without it; the live file byte-identical, the other files still merged; own id, removed, older, reused, implausible; new id; memory below what is asked for | `mvn -B -q test -Dtest='SnapshotMergeTest,SnapshotMergeRefusalTest,MergeMemoryTest'` | exit 0 |

## Way back
Door: two-way — revert the commit; nothing calls the new method and no format changes.

## Cleanup
None.

## Risks
- The refactoring changes the manual merge that users have: its tests stay untouched and must pass.
- A lost edit: a three-device test compares all vaults after everyone merged everyone's last snapshot.
- Heap (Epsilon frees nothing): the cost is asked for over all files before any record is read, and measured.
