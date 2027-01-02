Approved: 2027-01-02 (reviewer)
# Plan: take over another computer's re-key, or ignore a file, on the command line

## Task
`hatch sync` can tell that a file with another key pauses the sync, but only the app can take the re-key of another computer over or
ignore the file. The command line gets both, with every doubt that the preview in the app tells, and the same proofs.

## Class
risky: security (the vault gets another key) and stored user data.

## Baseline
`ar start` recorded it. In this environment (no IPv6) 8 tests of `InstanceFileTest` and `LocalhostServerTest` fail without any change.

## Assumptions
- Assumption: the logic stays as it is (`SyncCatchUp.preview`, `take`, `keepOwn`, `SyncCycle.ignore`), already reviewed and used by the
  app; refuted if a command needs a check that the vault does not do itself.
- Assumption: `hatch sync rekeyed` and `hatch sync ignore <file>` are good names; refuted if they clash with an existing word.

## Changes at a glance
- `vault/FolderSync.java`: `pausing()`, `ignore(Pausing, Runnable)`, `verifyForRekeyed(ReEntry)`, `previewRekey`, `takeOverRekey`, `keepOwnRekey`.
  Thin calls, one thread, no schedule.
- `cli/SyncCli.java`: the subcommands `rekeyed [--file <file>] [--new-keyfile <file>]` and `ignore <file>`; `status` and `now` name the files that
  pause the sync; texts point to the commands instead of the app.
- `cli/VaultCli.java`, `cli/Commands.java`: the re-entry for `rekeyed`, the options, the help, the text before a re-key.
- `docs/cli.md`, `docs/user-guide.md`, `docs/concepts/folder-sync.md`, `DESIGN.md`.
- No change of a format, of the API or of the web app.

### `hatch sync rekeyed`
1. Needs a terminal and a writable vault. Options that do not apply are refused before any prompt. There is no `--yes`: what the file is has to be seen.
2. The master passphrase of this vault is asked for in the same command (as for `devices remove`), then proved again with
   `verifyForRekeyed` before anything else, so both *take over* and *keep* have the proof that the API demands. A passphrase of another
   computer that still waits does not count, and the text says which one does.
3. A computer that was removed or is leaving stops here with the known text.
4. Asks for the master passphrase chosen at the re-key, and says that only that one counts. Its key file: `--new-keyfile`, else that of
   `--keyfile`. `--keyfile` also goes along as the former one whenever it is given, also if the present passphrase needs none.
5. Shows the preview: who and when, and that these are claims of the file; unlock methods; file name; the doubts `formerUnknown`, `concurrent`,
   `givenUp`, `fromRemoved`, `thisComputerRemoved`, `others`, `unread`, `tooMany`, `earlier`; the effects (`added`, `copies`, `deletedHere`,
   none), what becomes invalid, and that no backup is made. All names go through `Printable`.
6. Asks. With `formerUnknown` first whether the passphrase is the one chosen at the re-key (anything but `y` stops). With `concurrent` or `givenUp`
   which one stays: `other`, `this`, anything else stops. Else `[y/N]`.
7. Takes over or keeps exactly `preview.shown()`: the vault checks everything again and refuses another snapshot.
8. After a take-over: what opens the vault now, the recovery code, **all** titles that were added, as copies or are back (nothing else tells them if
   there is no rotation list; if they cannot be read, their number: what opens the vault is told first), what was not added, the dropped unlock methods, `earlier`, and that older backups still open with the former
   secrets. After both answers one sync; if that is not complete the exit code is 1 and
   the text says that the decision stands. Before the write: which passphrase to try if it is interrupted. `TakenOverException` says that the vault was taken over, never that nothing changed.
9. Every refusal has a text of its own that says what to do (`CatchUpRefusedException.Reason`, wrong passphrase or key file of the re-key,
   nothing found, an entry in the way by its title).

### `hatch sync ignore <file>`
Only a file that the last sync recorded as pausing, by its name. Warns as the app does, asks `[y/N]` (no `--yes`), then runs one sync that ignores it
only if it is still that one (`SyncCycle.ignore`, by the record of its header, then by SHA-256). Says so if the file is another one by now or the
folder could not be looked into; then it ends with 1. A file that cannot be read ends the pause too (`SyncCycle.lookAt`), but is not ignored for
good: the text says that it is asked about again.

### What the tests showed while building
- This computer's own file from before a take-over (under its id or a former one) counted as another computer that is behind, so every later
  `now` ended with 1. `FolderSync.outcome` leaves own files of another key out. The other computers list the former id until it is removed: said.
- A file with another key under a name that is no computer's is harmless once the user has decided, as other foreign files are.

## Slices
| # | Slice (runs on its own) | Check command | expected |
|---|-------------------------|---------------|----------|
| 1 | `pausing` in `status` and `now`; `hatch sync ignore <file>`: ignored, declined, changed meanwhile, unknown name, no folder | `mvn -B -q test-compile surefire:test@default-test -Dexec.skip=true -Dtest=SyncCliTest` | exit 0 |
| 2 | `hatch sync rekeyed`: take over, decline, both re-keyed (other, this, stop), a former passphrase, a wrong one, a doubt, key files, removed computer, no terminal, hostile names | the same | exit 0 |
| 3 | Texts, help and docs; no text sends the user only to the app for this any more (but for a master passphrase that waits, which only the app can decide) | `mvn -B -q test-compile surefire:test@default-test -Dexec.skip=true -Dtest='SyncCliTest,RekeyCliTest,CommandsTest'` | exit 0 |

The new methods of `SyncCliTest` were red first (the subcommands did not exist). At the end the full check: `mvn -B verify` (`full-verify`).

Afterwards once by hand: two vaults on two homes through one folder with the packaged jar in a terminal (pseudo terminal).

## Way back
Door: two-way. Reverting the commit removes the commands; a vault that was taken over is an ordinary vault. For
the user a take-over has no way back, on purpose (concept 7.2): a backup would open with the secrets that leaked. The preview says so.

## Cleanup
This file goes before the merge.

## Risks
- A doubt that the app shows is missing here: a test goes through the components of the record `CatchUpPreview` and expects a text or a stated reason for each.
- "Nothing was changed" after a write: only refusals that the vault documents as such say it; `TakenOverException` is tested.
- A file name or a computer's name writes a line of its own: `Printable`, with a test.
- The cycle object of the command is used after the key changed: the test syncs after the take-over in the same command, then the other computer.
