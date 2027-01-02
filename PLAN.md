# Plan: re-key a vault that syncs

## Task
Until now Hatchlock refuses to re-key a vault that syncs (`REKEY_WHILE_SYNCING`), since no other computer could follow. Now they can: the web app looks at
another computer's re-key, takes it over, or keeps the own one. So the refusal goes, and every text that says "stop syncing on all computers first" says what to
do instead. The command line still only tells about another computer's re-key; taking over there is a later step.

## Class
risky: security (what a re-key after a leak protects), stored user data.

## Baseline
`mvn -B -q test-compile` exit 0. Full verify fails here only in the tests that need IPv6 (4 in `InstanceFileTest`, 4 in `LocalhostServerTest`).

## Assumptions
- The parts below the refusal are merged and tested with a test hook: the state of a new epoch, the pause elsewhere, the catch-up, two re-keys (`RekeySyncTest`,
  `SyncPauseTest`, `SyncCatchUpTest`, `SyncTakeOverTest`, `SyncBothRekeyedTest`). This change takes the hook away; those tests then run what users run.
- Another computer's file with an unknown key does not keep this one from re-keying: otherwise whoever can write into the folder could keep a user from answering a
  leak. Then both are re-keyed, and the user picks one (folder-sync 7.3). The dialog says so before.

## Changes at a glance
- `SqliteVault.rekeyPreflight`: still refused, with the same code, where the other computers could not follow or a promise would break:
  - this computer's own sync files cannot be read, while the vault says that computers sync it. Without them the former master passphrases cannot be remembered, and the
    new epoch has no device that publishes it. Text: names the file, and the way out (permissions; else move it away, unlock again, re-key, set the sync up again);
  - stopping the sync has begun and not ended (`isLeaving`): a re-key would drop what tells a leave from a removal. Text: finish stopping first, or stop at once.
- A computer that another one removed is **not** refused: whoever has the leaked key can forge that mark. The app and the command line say, before and after, that the others hear of
  the re-key only once this computer is set up again.
- `offerRekey` refuses (`REKEY_FORMER_MASTER`, new code) a new master passphrase that opens what this computer remembers of former epochs, or what waits here from another computer: the
  others would refuse the re-key for good as a possible forgery. At most 9 more Argon2id runs within the default memory; what cannot be tried does not refuse. Only for a
  vault that syncs. The form says: one that you never used for this vault, on any computer. `FORMER_MASTER` on the other computer names the way out.
- A state record without room, or damaged: the re-key writes its list alone, as a version without sync does, and the next cycle records the epoch before it publishes
  (`anEpochThatNobodyRecordedGoesIntoTheChain`); if that has no room either, the cycle does not publish and says why, which the last page shows (below).
- Tests that turn round with the decision: `RekeyTest.aVaultThatSyncsIsNotRekeyed` (gone: `RekeySyncTest` re-keys such vaults), `aSyncSetUpAfterTheOfferStopsTheRekey` (now does not stop it).
  The test hook `allowRekeyWhileSyncingForTest` goes.
- `SyncDetails.DeviceFile.FORMER_KEY`, `SyncCycle`: the file of a known computer is made with a key that this vault had before, by its header: "seems not to have taken over the
  re-key yet". Until now it was `OTHER_KEY`. Such files no longer count for `otherKey`, which the app shows as a warning. Nothing else changes: they were and are never read.
- Web: `RekeyDialog` says for a synced vault, before: the changes of the other computers arrive only until the re-key, so sync first (with the state of the sync); they pause until
  the vault is taken over there; if the sync is paused by another key, decide about that first, or both are re-keyed. The computers whose latest state is not taken in are named: what they
  changed is lost if they are gone. After: whether the re-keyed vault is in the folder yet, asked for every 3 s until it is, else why not (`info.sync`); what to do on each other
  computer; to remove a lost one; that the sync folder and its service may keep copies under the former key. The page after the re-key reads the state of then, so a sync that was set up
  meanwhile is told too. `SyncDialog`: text for `FORMER_KEY`; the three texts with "stop syncing on all computers".
- Command line: `hatch rekey` says the same in short before it asks, that the app is needed on the other computers, and afterwards that nothing has gone out until `hatch sync now`
  succeeds; `hatch sync` texts (`OTHER_KEY`: look at it in the app; new
  computers; removing one).
- Docs: `API.md`, `DESIGN.md` 9.20, `folder-sync.md` 7.2, `user-guide.md`, `cli.md`.
- Left from the review of the dialog (#221): the summary of a take-over comes back after a reload of the page; a request that was never sent is no unknown outcome; an
  outcome does not take the user out of the recovery screen; the lock-screen notice follows a renamed vault and ends with a deleted one.

## Slices
| # | Slice | Check command | expected |
|---|-------|---------------|----------|
| 1 | Leftovers of #221 | `npm --prefix web test -- otherRekey` | new tests red before, then exit 0 |
| 2 | Re-key while syncing: refusals, `FORMER_KEY`, without the hook | `mvn -B -q test-compile surefire:test@default-test -Dexec.skip=true '-Dtest=Rekey*Test,Sync*Test,MergeCopyTest'` | red before (the hook is gone), then exit 0 |
| 3 | Texts in the app, on the command line, in the docs | `npm --prefix web run typecheck && npm --prefix web test`, `mvn -B -q test-compile surefire:test@default-test -Dexec.skip=true '-Dtest=*Cli*Test,*Message*Test'` | exit 0 |
| 4 | Two real apps in a browser: set up, join, re-key on one, edit on the other, take over, both in sync; then both re-key | script outside the repository, result in the pull request | every step seen |

## Way back
Two-way door for the code: revert. A vault that was re-keyed while syncing stays valid in every version since 2.0; a version without the dialog would show its other computers as
paused. No release can set up a sync yet.

## Cleanup
`allowRekeyWhileSyncingForTest` and its calls.

## Risks
- A user thinks that the leak is closed while another computer still writes under the former key. The dialog and the list of computers say which ones have not
  taken over, and that what comes from there is added for review only.
- A header can be forged, so `FORMER_KEY` may be shown for a planted file. It claims only "seems", and nothing is decided by it.

## Deviations
- A half-finished leave is not refused either: the code review showed that whoever has the leaked key can forge its mark like a removal. Both get the same texts.
- Waiting and former slots that cost more than the default Argon2id run are skipped in `offerRekey`, since they could be planted to hold up a lock.
