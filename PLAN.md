Approved: 2027-01-01 (reviewer)
# Plan: pause the sync while another computer seems to have re-keyed the vault

## Task
Concept folder-sync 7.2, step 1. When a file in the exchange folder names a key epoch that this vault does not know, this
computer stops merging **any** other computer's file of its own epoch (one of them may be forged with a leaked key), goes on
publishing its own edits, says so, and lets the user say "ignore this file" for exactly that content. The catch-up itself
(7.2 steps 2 to 5) is not part of this; a re-key of a syncing vault stays refused (`REKEY_WHILE_SYNCING`).
Also three leftovers of the review of #211: `SyncCycle.publish` throws a NullPointerException if a re-key lands between
putting the file into the folder and `view().last()`; tests with one cycle object across a re-key; sync-1 13.1 wording.

## Class
risky: security, concurrency (schedule, cycle and API threads), a new member of the local sync configuration.

## Baseline
`ar start --class risky --ui` on main 4e3232a; without IPv6 8 tests of InstanceFileTest and LocalhostServerTest fail here.

## Assumptions
- Assumption: this is reachable today without a re-key under sync: all computers stop syncing, one re-keys and sets up the same
  folder again, and one computer had not stopped. So the way out must ship with the pause. Refuted if the folder can hold
  only files of the own chain.
- Assumption: until the catch-up exists, "yes, I re-keyed" means: stop syncing here and add the synced vault anew. The text says so.
- Assumption: whoever can write the folder can also delete or withhold the other computer's new file, so the pause is no barrier
  against someone who withholds it from the start. Once it was seen, only the user ends the pause. An invented file can pause the sync: the text says that
  such a file may come from anyone who can write the folder, and ignoring it ends the pause.

## Design
**What pauses.** A file under any name whose header parses and whose `epoch` is not in this vault's chain (current and former
epochs, `LiveState.chain`), unless the user ignored exactly this content. A former epoch never pauses. No exemption for
removed computers: header and removal mark can both be forged with the former key. `SqliteVault.isUnknownEpoch`.

**The pause is a record, and only the user ends it.** The file (`Stranger`: name, epoch, dev, seq, ident) goes into the local
configuration (`FolderSetup.strangers`, one per name, at most 16; written only when it changes). While one is there whose epoch is not in the chain,
nothing of the others is merged: also after a lock or restart, and if the file is gone, evicted, half written, unlisted in a crowded folder, or
replaced by anything else. A newer unknown file of the same name takes its place. It also ends with a new set-up, or once the vault has that epoch.

**In `SyncCycle.pull`.** First a header pass over all listed files (at most 64), before any payload: every file whose size or time changed since the
last look, or an hour ago, whatever its back-off; a look that
could not read it does not count. All are looked at again after the user ignored one, so that a file for which the record had no room is found
before anything is merged; if it is full, files under the name of a registered computer take the place of others. Then, unless paused, the payload loop as it is today. Paused: only the own file is read (a split must
still be seen); another computer's snapshot under the own name is not merged but replaced. Should a file turn unknown between the two passes, it is recorded
at once and what this cycle read is discarded. Failing to write the record is `LOCAL_FILES`: nothing merged.
Remaining gap, documented: an unregistered name beyond 64 files or 256 opened per hour is not looked at, and a file that could not be read yet.
The own name: recorded like any other, then replaced by the own publish as today; the record stays until the user decides.
`Problem.OTHER_KEY` goes into `Progress.problem` as `LOCAL_FILES` does. If the own edit is held back as well, `OWN_FILE_UNREAD` is told.

**Ignoring.** By an opaque `id` (hash of the `Stranger`). Kept in `SyncSchedule` (memory, cleared by a lock), which starts a cycle at once (no
back-off of files or the 6 an hour apply; the wait after a failed cycle does, and the wish then stays). The cycle reads the file (the hourly budget does not apply), then
drops the record and adds the hash in one write:
- still that header: SHA-256 over the whole open file (fixed buffer; stamp and end checked after it), recorded in `FolderSetup.ignored` (at most 64,
  oldest dropped);
- absent or something else: nothing more, the sync goes on without it. Another unknown header: recorded anew, still paused. Unreadable: found again later.
An unknown file is hashed only if the list is not empty; bytes count against the hourly budget; budget used up: not recognised, so paused.

**Schedule.** With `OTHER_KEY`, `allOut` and `finish` work as without a problem, since publishing works. `complete` is not set.

**Shown.** `GET /api/sync`: `pausing: [{ "id", "file", "device" }]` (`device`: registered computer whose *name the file has*, else null).
`POST /api/sync/ignore { "id" }` → `200 { "found": true|false }`; the web page reloads the list either way. `sync.problem` `OTHER_KEY`.
Texts (app, CLI): a file is made with an unknown key, as after a re-key on another computer, but anyone who can write the folder can make such a
file; changes of the others are not taken in. If you re-keyed: changes made here do not reach the re-keyed vault; stop syncing here, add the synced vault
anew, and keep this vault until its changes are carried over by hand. If nobody did: ignore the file (with a confirmation that repeats this).
The command line points to the app for ignoring; the guide says so.

## Changes at a glance
- `vault/SyncCycle`, `SyncSchedule`, `SyncDetails`, `SwitchableVault`, `SqliteVault`, `DeviceIdentity`, `FolderSync` (unchanged type); `sync/ExchangeFolder` (`hash(name, entry)`),
  `FolderSetup`, `LocalRecord`, `Stranger` (new); `web/ApiHandler`; `cli/SyncCli`; `web/src` (SyncDialog, client, types, mock, i18n en/de); `docs/API.md`, `docs/sync-1.md`,
  `docs/concepts/folder-sync.md` ("as built"), `DESIGN.md`, user guide.

## Slices
| # | Slice | Check command | expected |
|---|---|---|---|
| 1 | a re-key during a publish ends the cycle with `more`; one cycle object goes on across a re-key (before merge, before publish) | `mvn -B -q test-compile surefire:test@default-test -Dexec.skip=true -Dtest=RekeySyncTest` | exit 0 |
| 2 | pause in the cycle, schedule | `… -Dtest='SyncPauseTest,SyncCycleTest,SyncScheduleTest,SyncDeviceFilesTest'` | exit 0 |
| 3 | ignoring, configuration, API, CLI | `… -Dtest='SyncPauseTest,LocalRecordTest,SyncApiTest,SyncCliTest,ExchangeFolderTest'` | exit 0 |
| 4 | web app, docs | `npm --prefix web run check` and vitest | exit 0 |

Slice 1 gets a test hook between `folder.publish` and `view().last()`; the test is seen red first (NullPointerException).
Tests of slice 2 and 3 (each red or shown to fail without its code): unknown epoch under a registered name and under another name, sorted before and after a good
file, a byte budget of one file: nothing merged, own edits out and told as out, also right after an unlock without edits; still paused after: deleted, truncated,
replaced by a forged own-epoch file, more than 64 names over two cycles, 20 unknown files of which the 16 on record are ignored, a full record and a registered name, lock, restart with a placeholder, restart while `CHANGING`; a removed computer's
name pauses; a former epoch does not; a damaged file in back-off that becomes the unknown one pauses at once; ignore ends it and survives a restart; same header but
other content pauses again; ignore of a file that is gone; a stale id; 17 files; the own name; the record cannot be written; idle allocation as before, paused idle cycle about the same.

## Way back
Door: two-way. Revert the commit. A configuration with `ignored` is not read by an earlier build or `strangers` (as with `heard`): this computer then gets a new device id.

## Cleanup
None.

## Risks
- Sync stuck for good: every pause has the ignore button, also if the file is gone.
- A legitimate new epoch ignored by mistake: each later snapshot of that computer is another content and pauses again.
- Memory: headers only while paused; hash with a fixed buffer.
