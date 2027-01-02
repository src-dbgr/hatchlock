# Plan: both computers re-keyed, and the user picks (folder sync 7.3)

## Task
Two computers re-keyed the vault while apart. The user picks which re-key to keep: the one of the other computer (this one is given
up and catches up, 7.2), or this computer's own. Nothing decides by itself. Not reachable for users yet, as the catch-up (the API
and the texts are a later change).

## Class
risky: security (which key a vault ends up under), stored user data, concurrency.

## Baseline
`ar start` (see `ar report`): test-compile exit 0; full verify fails only in the 8 tests that need IPv6.

## What is missing today
1. `SqliteVault.takeOverEpoch` refuses `CONCURRENT` (`REKEYED_HERE`).
2. After the choice nobody knows the epoch that was given up. Its files stay in the folder (this computer's own under a former id, those
   of a third one) and pause every computer, again after each change of such a file.
3. The guard of 7.2 step 3 (the typed passphrase must not be a former master) only knows this vault's present master. After a re-key here
   that is the new one, so a "re-key" that somebody made with the former key and the former passphrase would pass it: the
   user types the old passphrase, and the vault goes under the forger's key.

## Design
**Former masters (3).** At a re-key and at a catch-up this computer remembers the master slots of the epoch that ends: its own and those
that waited (5.8), each with its epoch. They are kept in the local configuration (`FolderSetup.former`) as one record sealed
with the record key of the new epoch (aad: sync id and epoch), so neither the file nor the former key gives them away. They wrap the former
data key, which the keyring under the same key usually holds as well. At most 6 slots, whole epochs dropped, the oldest first; only
epochs of the vault's chain. An epoch is recorded only if it is known what waited (the sync index is there) and at most 3 did.
- `SyncCatchUp.opened` tries the typed passphrase on these too; if one opens: `FORMER_MASTER`. This closes the gap for the ordinary
  catch-up as well (a forger can read the chain in the plain header and extend it).
- For `CONCURRENT`, every epoch of this vault from the last common one up to the one before the present must have been tried, else
  the file is refused with the new reason `FORMER_UNKNOWN` (it fails closed; the way on is to join again). For `CATCH_UP` a gap is no refusal, as today.
- A slot that needs a key file that was not given, or more memory than the default and than this vault's own, counts as not tried.
- Written after the commit. If that fails or a crash comes between, the old record does not open under the new key: the same as none.

**Given-up epochs (2).** `FolderSetup.givenUp`: epochs (16 hex digits, at most 64, the oldest give way) that the user decided against on this
computer. Their files are not read and do not pause, as those of a former epoch. Only local: a list in the vault would let whoever has the
present key end the pause that a real later re-key causes, which is the one thing the pause is for. So each computer asks once.
- What goes in is the part of a chain after the last common element, from a snapshot whose tag verified under a passphrase that is no
  former one. Never from a header alone; for that there is *Ignore this file*.
- A given-up file is still found if it is named, so the user can change their mind; a search without a name passes over it.

**Keeping the other's (1).** `takeOverEpoch` allows `CONCURRENT` if the user was shown that (`Shown.concurrent`, compared like the rest:
a re-key here after the preview is refused as `ANOTHER_SNAPSHOT`). Before the commit the own epochs after the last common one
go into `givenUp`. Harmless if the commit then fails: an epoch of the present chain never counts as unknown. The rest is the ordinary catch-up.

**Keeping the own one.** `SyncCatchUp.keep(shown, …)` looks for the snapshot with every check again, requires `CONCURRENT` and the epoch
that was shown (a newer snapshot of it is fine: the chain decides), and puts the other's epochs into `givenUp`. The vault does not change.

**Known and documented, not solved here:** the other computer pauses too and asks its user; if the two are answered in opposite ways the
computers do not sync and show each other as having another key; the same new passphrase on both is refused as `FORMER_MASTER`
(change one of them first).

## Changes at a glance
- `sync/Epochs.java`: `afterCommon(chain, other)`; `sync/FolderSetup.java`, `LocalRecord.java`: `givenUp`, `former`
- `vault/FormerMasters.java` (new): the sealed list
- `vault/SyncCatchUp.java`, `CatchUpPreview.Shown` (+`concurrent`), `CatchUpRefusedException.Reason` (+`FORMER_UNKNOWN`, −`REKEYED_HERE`)
- `vault/SqliteVault.java`: `rekey`, `takeOverEpoch`, `continueWith`, `strangers`, `isUnknownEpoch`, `CatchUpStart.former/givenUp`, `keepOwnEpoch`
- tests: `SyncBothRekeyedTest` (new), `LocalRecordTest`, `TakeOverCrashTest`, two changed expectations of `REKEYED_HERE`
- docs: concept 7.2, 7.3; sync-1 13.3; DESIGN

## Slices
| # | Slice | Check command | expected |
|---|-------|---------------|----------|
| 1 | Former masters: remembered, tried, fail closed | `mvn -B -q test-compile surefire:test@default-test -Dexec.skip=true -Dtest='SyncBothRekeyedTest,SyncCatchUpTest,LocalRecordTest'` | exit 0 |
| 2 | Pick the other's: take over, given-up epochs, crash at each step | the same with `SyncBothRekeyedTest,SyncTakeOverTest,TakeOverCrashTest,SyncPauseTest` | exit 0 |
| 3 | Keep the own one; three computers; change of mind | the same with `SyncBothRekeyedTest` | exit 0 |
| 4 | Docs | `mvn -B -q test-compile` | exit 0 |

## Way back
Door: two-way: revert the commit. The two members of the local configuration are optional; a version without them reads the file as damaged and
takes a new device id, as with every member added before. No release can set up a sync yet.

## Cleanup
`REKEYED_HERE`.

## Risks
- A legitimate choice refused because something was not remembered: `FORMER_UNKNOWN` says so, joining again still works.
- A real later re-key hidden by `givenUp`: only epochs of an authenticated chain that branches off; tests re-key again after the choice and expect a pause.
- More Argon2id runs per prompt (at most 6 more, only after a slot opened).
