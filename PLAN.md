Approved: 2027-01-02 (reviewer)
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

## Design (second version, after the review of the first)
**Former masters (3).** Right before the commit of a re-key or a catch-up this computer remembers the master slots of the epoch that ends: its
own always, and the first 3 of those that waited (5.8), with a flag whether that was all. They are kept in the local configuration
(`FolderSetup.former`), sealed with the record key of the next epoch (aad: sync id and epoch), beside the earlier record under the
present key; after the commit only the new one stays. So a crash at any point loses nothing. At most 6 slots: those that waited give way first
(others can bring any number), then the oldest.
- `SyncCatchUp.opened` tries the typed passphrase on these too, for both verdicts alike; if one opens: `FORMER_MASTER`. Except the slot of exactly
  the epoch that is being opened: one that was given up here can be taken back.
- A gap is a doubt, not a refusal: an epoch of **this vault's own chain** (never the peer's, which a forger writes) without its own
  master, not complete, or with a slot that cannot be tried (key file not given, memory). It is told in the preview (`formerUnknown`, which
  takes in the former `waitingUnknown`) and bound in `Shown`: taking or keeping with a doubt that the user was not shown is refused. Refusing
  outright would let a planted slot, or having joined later, block a user for good.

**Given-up epochs (2).** `FolderSetup.givenUp`: epochs (16 hex digits, at most 64, the oldest give way) that the user decided against on this
computer. Their files are not read and do not pause, as those of a former epoch. Only local: a list in the vault would let whoever has the
present key end the pause that a real later re-key causes. So each computer asks once.
- Keeping the own one: only the epoch of the opened snapshot, never others that its chain names. Taking the other's: the own epochs after the
  last common one, in the same write after the commit that drops the former record. After a crash before that write the left-over file pauses
  until the user ignores it.
- Strangers of a given-up epoch leave the record in that write; `pausedBy` first drops those of the vault's chain. So neither
  fills the 16 places that a later re-key needs.
- A given-up file is still found if it is named; a search without a name passes over it.

**Keeping the other's (1).** `takeOverEpoch` allows `CONCURRENT` if the user was shown that (`Shown.concurrent`, compared like the rest:
a re-key here after the preview is refused as `ANOTHER_SNAPSHOT`). The rest is the ordinary catch-up.

**Keeping the own one.** `SyncCatchUp.keep(shown, …)` looks for the snapshot with every check again, requires `CONCURRENT` and the epoch
that was shown (a newer snapshot of it is fine: the chain decides), and puts that epoch into `givenUp`. The vault does not change.

**Known and documented, not solved here:** the other computer pauses too and asks its user; if the two are answered in opposite ways the
computers do not sync and show each other as having another key; the same new passphrase on both is refused as `FORMER_MASTER`
(change one of them first);
an epoch id is a hash of the public token salt, so a forger can reuse that of a real re-key: who keeps their own over such a file gives up
the real one too. It needs a passphrase that the user types and that is no former one.

## Changes at a glance
- `sync/Epochs.java`: `afterCommon(chain, other)`; `sync/FolderSetup.java`, `LocalRecord.java`: `givenUp`, `former`
- `vault/FormerMasters.java` (new): the sealed list
- `vault/SyncCatchUp.java`, `CatchUpPreview.Shown` (+`concurrent`), `CatchUpRefusedException.Reason` (−`REKEYED_HERE`), `SyncJoin.Rules.opened(epoch)`
- `vault/SqliteVault.java`: `rekey`, `takeOverEpoch`, `continueWith`, `strangers`, `isUnknownEpoch`, `CatchUpStart.former/givenUp`, `keepOwnEpoch`
- tests: `SyncBothRekeyedTest` (new), `LocalRecordTest`, `TakeOverCrashTest`, two changed expectations of `REKEYED_HERE`
- docs: concept 7.2, 7.3; sync-1 13.3; DESIGN

## Slices
| # | Slice | Check command | expected |
|---|-------|---------------|----------|
| 1 | Former masters: remembered, tried, gaps told; forged continuation, 4 planted that wait, crash | `mvn -B -q test-compile surefire:test@default-test -Dexec.skip=true -Dtest='SyncBothRekeyedTest,SyncCatchUpTest,LocalRecordTest'` | exit 0 |
| 2 | Pick the other's: take over, given-up epochs, crash at each step | the same with `SyncBothRekeyedTest,SyncTakeOverTest,TakeOverCrashTest,SyncPauseTest` | exit 0 |
| 3 | Keep the own one; three computers; change of mind | the same with `SyncBothRekeyedTest` | exit 0 |
| 4 | Docs | `mvn -B -q test-compile` | exit 0 |

## Way back
Door: two-way: revert the commit. The two members of the local configuration are optional; a version without them reads the file as damaged and
takes a new device id, as with every member added before. No release can set up a sync yet.

## Cleanup
`REKEYED_HERE`.

## Risks
- `formerUnknown` told too often (each computer that joined after a re-key): the text of the later change has to be calm and exact.
- A real later re-key hidden by `givenUp`: only epochs of an authenticated chain that branches off; tests re-key again after the choice and expect a pause.
- More Argon2id runs per prompt (at most 6 more, only after a slot opened).
