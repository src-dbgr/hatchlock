Approved: 2027-01-01 (reviewer)
# Plan: open a re-keyed snapshot and show what a catch-up would do

## Task
Concept folder-sync 7.2, steps 2 to 5, without the write: a computer whose sync pauses because another one re-keyed the vault
can, with the new master passphrase, open the new epoch's snapshot, check that it is a later epoch of the same vault, and learn
what taking it over would mean. Nothing in the vault, the local configuration or the folder changes. Not reachable for users
yet: the re-key of a synced vault is still refused, and the write (next slice), API and UI follow in PRs of their own.

## Class
risky: security (which key a vault may move to), reads files that anyone may have written.

## Baseline
`ar start`: `check` exit 0. `full-verify` fails here only in the 8 tests that need IPv6 (`InstanceFileTest`,
`LocalhostServerTest`); CI decides for those.

## Assumptions
- The caller repeats the passphrase for the write, as a join does after its question; so no key of the new epoch is kept
  between the preview and the confirmation. The preview names the snapshot (epoch, computer, number, ident), so the write can ask again
  if another one is there by then.
- Only the user ends the pause (built that way). So a file that turns out not to belong to this vault is only named in the
  refusal; the user ignores it. The concept said the pause ends by itself there: "As built" says so.

## Changes at a glance
- `sync/CatchUp.java`: the decision for one former entry (nothing / own id / copy) becomes a method that `catchUp` and the new
  `outlook(localDevice, former, authority)` share. `Outlook(carried, copied, listedTombstones)` holds ids. No secrets needed.
- `sync/LocalMerge.java`: `epochSince(state)`.
- `vault/SyncJoin.java`: the search takes a `Rules` object: which headers count, which device ids are registered, what happens
  once a slot opened, which state records count, a check before each slow step, whether the first good snapshot ends the search. A join keeps its behaviour (all tests of `SyncJoinTest`
  unchanged).
- new `vault/SyncCatchUp.java` (package-private): `preview(vault, file, master, keyFile, formerKeyFile)`; new
  `vault/CatchUpPreview.java`, `vault/CatchUpRefusedException.java`.
- `vault/SqliteVault.java`: `startCatchUp()` (what the search needs, taken under the monitor), `previewCatchUp(start, found)`, `endCatchUp(start)`,
  a private folder `tmp/catch-up-<vault>` beside the cycle's (which the cycle empties at any time), swept like it at the start.
- `docs/sync-1.md` 13.3, 14.5 and concept 7.2 "As built".

## The flow
1. Under the vault's monitor: unlocked, writable, syncing, not removed; take the sync token, chain, sync id, registry ids, own
   master slot, and the master slots that other computers brought and that wait for the user.
2. Without the monitor: list the folder (registered names first), read headers. Only epochs outside the own chain count.
3. At most 3 candidates (`UnlockCandidates`, with the registry), one Argon2id run each; the memory limit and the key file rules
   are those of a join. A named file is tried alone.
4. Once a slot opens, before any file is read further: the same passphrase must not open this vault's own master slot
   (`FORMER_MASTER`, ends everything). If the own slot needs a key file and neither given one is it: `FORMER_KEY_FILE_NEEDED`; without it
   nobody knows whether the passphrase is the former one, and whoever has the former secrets could leave the key file out. The
   same test on the masters that other computers brought and that are not this vault's (from the sync index as it is, before marks of
   removal are applied): at most 3 runs, within the default memory. **Whatever cannot be tried is a refusal** (`WAITING_MASTER`:
   decide about those first), never "does not open": a missing key file, a fourth one, too much memory. Too little memory for
   the own slot refuses the preview.
5. Tag of the whole file, then only the state record (as a join does for removal marks): `Epochs.classify`. `OTHER_VAULT`, `NOT_EXTENDING`
   (`NOT_THIS_VAULT`) and `TOO_FAR_BEHIND` are remembered, cost nothing more, and the next candidate is tried; refused with the
   file's name if none is right.
6. The first `CATCH_UP` or `CONCURRENT` is verified in full (`verifyToJoin`) and ends the search; a computer that another file of
   the new epoch marks as removed comes last.
7. Under the monitor again: same token, same own master slot and same waiting masters, classified anew against the chain as it is
   now; anything else is `CHANGED_MEANWHILE`, never a preview. Then the numbers: entries added, kept as copies, deleted here but not there; who made the file and when, since
   when the epoch is, slots, recovery code, key file, `concurrent`, whether the publisher or this computer is marked as removed
   there; and **what was not opened**: the other unknown epochs with their files (and whether this one replaced them), unread files,
   too many files. A later epoch beside an older or a made-up one is thus told.
   The sync token is asked before every run of Argon2id, every file and every full check, so a lock ends it at once; the part
   under the monitor gives way to a lock that is announced.
8. The local copies are deleted and the keys wiped, whatever happened. One preview per vault at a time (`BUSY`).

## Slices
| # | Slice | Check command | expected |
|---|-------|---------------|----------|
| 1 | `CatchUp.outlook`: same ids as `catchUp` in every vector and in random vaults | `mvn -B -q test-compile surefire:test@default-test -Dexec.skip=true -Dtest='SyncMergeVectorsTest,CatchUpOutlookTest'` | exit 0 |
| 2 | Search with rules; refusals (former master; waiting master that opens, lacks its key file, or is one too many; former key file missing, wrong, right; other vault, then the real file; too far behind; planted files; real slot under another epoch; other slot under the real epoch; wrong passphrase), runs counted | `… -Dtest='SyncCatchUpTest,SyncJoinTest'` | exit 0 |
| 3 | Preview: numbers, concurrent, removed, other epochs beside it, a lock at every step, a cycle and a change meanwhile, vault, local files and folder byte for byte the same, leftovers swept | `… -Dtest='SyncCatchUpTest,SyncPauseTest,RekeySyncTest'` | exit 0 |
| 3b | Two previews in one JVM each stay within what they ask the heap for | `mvn -B -q test-compile surefire:test@own-jvm -Dexec.skip=true -Dtest=SnapshotMergeMemoryTest` | exit 0 |
| 4 | Docs | `ar verify` | only the IPv6 tests |

## Way back
Door: two-way. Nothing is stored; revert the commit.

## Cleanup
PLAN.md is removed before the merge.

## Risks
- A forged epoch of someone with the former key: steps 4 and 7; tests forge each with real keys. Remaining, and written into the
  concept: a passphrase from before the present one, which the vault does not remember, or a waiting one that the forger replaced with
  a later snapshot before the pause. So the next slices must say that only the passphrase chosen at the re-key counts, and that names and times are
  the file's own claims.
- Memory that the JVM never frees: the heap is asked before each step. The checks of a cycle and of a preview may pass at the same
  moment, as for a join already; both ask for more than they use (tested), up to 80 % of the heap, and a cycle that pauses merges nothing.
- Files that the user ignores may still take the three runs: their hash is only known by reading them. The names of registered
  computers come first, and the user can name a file. A named file that is gone or of the vault's own epoch is only a hint: all are tried.
- The refactoring of the join: its tests stay as they are.
