Approved: 2027-01-02 (reviewer)
# Plan: take over a later epoch (the write of the catch-up)

## Task
The write of the catch-up of docs/sync-1.md 13.4 and folder-sync 7.2: the vault of a computer that missed a re-key becomes the new
epoch's snapshot, plus this computer's own entries as material for review, in one step that a crash at any point leaves either
undone or done. `SyncCatchUp.preview` (find, check, tell) exists. Still not reachable for users: no API, web or command line here.

## Class
risky — security, stored user data.

## Baseline
`ar start`: see the branch note. Known here only: 8 tests that need IPv6 (`InstanceFileTest`, `LocalhostServerTest`).

## Assumptions
- Assumption: one transaction **in the live file** instead of a new file that is moved over it (the concept's wording). Same guarantee
  ("moved over it only after it verifies" becomes "committed only after it verifies, read back inside the transaction"), and it is how
  the re-key itself works (DESIGN 9.20): SQLite's journal undoes a crash, the file keeps its lock, owner, permissions and links, and
  Windows needs no rename over an open file. Refuted if: the former key opens something of the file afterwards, or a kill before the
  commit changes one byte of it.
- Assumption: re-keys on both sides (`CONCURRENT`) stay refused by the write; the choice between two epochs is the next step.
- Assumption: a computer that the new epoch marks as removed may take it over. Its edits are saved that way; the mark stays, so it does
  not sync until it is set up again, as today.

## Behaviour
1. `SyncCatchUp.take(vault, shown, file, master, keyFile, formerKeyFile)` searches again exactly as the preview, with every refusal of it.
   `shown` = epoch, device, number, ident, fromRemoved of the preview that the user confirmed. Anything else found:
   `CatchUpRefusedException(ANOTHER_SNAPSHOT)`, nothing changed, the user looks again. `CONCURRENT`: refused (`REKEYED_HERE`).
2. `SqliteVault.takeOver(start, found, shown)`, under the monitor, after the checks of `previewCatchUp` (token, writable, not removed in
   the former epoch, master and waiting masters unchanged, verdict by the vault as it is now):
   - heap check before anything is opened; gives way to a lock until the commit;
   - `CatchUp.catchUp` (pure, has vectors) decides; `K_sync` is the vault's sync id;
   - every row of the snapshot is copied as it is (sealed under the new key already); added are the carried entries and copies, their
     secrets and attachments (opened with the former key, digest checked, sealed under the new one);
   - keyring: the snapshot's, then former keys that a token of an added entry needs, then the former `DK` under the former token salt only
     if such a token needs it. Only the keys that an added entry needs are compared: another key there under the same id, or no place
     among the 160, is refused with the title of the entry, which the user can delete (13.4 lets the snapshot's key win, which gives
     a wrong password; amended);
   - a carried entry that names a secret or an attachment which the snapshot holds under another entry (only a forged one can): refused
     in the same way, before the write;
   - generation = the larger of both + 1 (never behind this computer's high-water file);
   - as a re-key: `identity.reserve(List.of())` first, which refuses while the local files cannot be kept, and the manifest record is
     compared inside the transaction, so that another program's write is never overwritten;
   - inside the transaction, on the same connection, the whole file is read back and verified as an unlock does (`verify7`), then committed. More than 32 MiB of
     attachments together: refused with `attachment-limit` before the write;
   - no backup under the former key.
3. After the commit the memory is what was verified, under the new key and a new unlock number (ends browser sessions, closes the
   re-prompt window, drops an offered recovery code and a waiting master). Sync index of the former epoch removed. If that fails: lock,
   and say that the vault was taken over and opens with the new passphrase.
4. Device id: resolved again from the local files as an unlock does. It stays if the counters agree with the new vault. If not (an own edit
   that the new epoch lacks), a new id, since a counter would be given out twice. The former id is **not** marked as removed, as
   everywhere else (`SyncCycle`): a file of it that has not arrived yet may hold the only copy of an edit. An idle line in the list costs
   nothing. If the snapshot was made under this id, or its maker has seen it in the new epoch, a new id is taken *before* the commit.
   A mark as removed in the new epoch also holds for the new id, as today (`isRemovedHere`).
5. Rotation list: docs/vault-format-7.md 16 already says that an entry with `ext.sync.rekey` is open until it is checked off after that
   time. The code lacks it: `RotationDone`, the check-off time, the "changed since" flag and the forget step follow it. And the catch-up
   drops a `rotationDone` of a former entry (else whoever has the former key could keep an entry off the list): docs/sync-1.md 13.4 and a
   vector (a carried entry, a copy, one that `crit` names). What is compared is the version as stored; the base of a carried entry and the
   id of a copy are made from the version without the mark.
6. Files under an *earlier* id of this computer (`retire`) that are of a former epoch and newer than what this vault has merged of them are
   not read (they may be forged), but named in the preview and in the outcome: they may hold edits from before a restored backup.
7. Returned: ids added, copied and still listed as deleted here; the former slots that were dropped; whether there is a rotation list (if
   the other computer has already closed it, the added entries are on none: the user has to be told in the later step).

## Changes at a glance
- new: `vault/CatchUpOutcome.java`, `vault/CatchUpRows.java` (builds and seals the added rows), tests `SyncTakeOverTest`, `TakeOverCrashTest`
  with `TakeOverChild`, `TakeOverMemoryTest`
- changed: `SyncCatchUp`, `CatchUpPreview` (`shown()`), `CatchUpRefusedException` (2 reasons), `SqliteVault`, `VaultRepository` (`takeOver`),
  `RotationDone`, `sync/CatchUp`, vectors `sync-merge-vectors.json` (one more), `docs/sync-1.md` 13.4, `docs/concepts/folder-sync.md` 7.2 "as built" and 3.3,
  `DESIGN.md`
- No format change, no migration: nothing of the file differs from what a re-key and a merge write today.

## Slices
| # | Slice | Check command | expected |
|---|---|---|---|
| 1 | Rotation rule for carried entries, `rotationDone` dropped by the catch-up, vector | `mvn -B -q test-compile surefire:test@default-test -Dexec.skip=true -Dtest='RotationCarriedTest,RekeyTest,SyncMergeVectorsTest'` | exit 0 |
| 2 | Repository transaction, take-over, memory state, refusals | `… -Dtest='SyncTakeOverTest,SyncCatchUpTest,RekeySyncTest'` | exit 0 |
| 3 | Kill in another process: while rows are written, before the commit, right after it, after the local files. Each time the vault opens (former or new master), nothing is lost, and the catch-up or the sync goes on | `… -Dtest=TakeOverCrashTest` | exit 0 |
| 4 | Memory within the heap check | `… -Dtest=TakeOverMemoryTest` | exit 0 |

Security tests of slice 2, each with a counter-check (rule off → red): the former key opens no record of the file; slots, settings,
registry, `removedSlots` are byte for byte the new epoch's; a former version with a forged vector never replaces an entry; another
snapshot than the shown one; every added entry is a copy or has its own id and is on the rotation list; passwords of carried generated
entries stay the same (former `DK` in the keyring only if needed); after it both computers agree after a cycle.

Each new test class is run alone first and seen red. More cases: kill after a new id was written but before the commit; local files that
cannot be written after the commit; a snapshot made under this computer's id, or whose maker has seen it; a computer marked as
removed there that gets a new id stays removed; an unread file of an earlier id is named; the two collisions above; another program's
write in between.

## Way back
Door: one-way for a vault that took over (as a re-key); two-way for the code, which nothing calls.

## Cleanup
None.

## Risks
- A counter used twice loses an edit: step 4; test with an edit after the take-over and a cycle on both sides.
- The idle cycle's memory (limit 150 KB, close on Windows): nothing here runs in a cycle.
- A snapshot near the limits plus own entries does not fit: refused before the write, the vault stays usable under the former key.
