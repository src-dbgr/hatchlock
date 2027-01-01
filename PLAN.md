Approved: 2027-01-01 (reviewer)

# Plan: what the sync knows of every other computer, and what came from them

Concept `docs/concepts/folder-sync.md` 9.1, 9.3, 6.2 ("Freezing"), 6.3. Today the Sync dialog lists the computers with
their name and date only. A file that is missing, older, damaged or made with another key is never shown in the app, and
neither is what a merge brought.

## Goal
For every other computer the dialog says when it made the latest state that this vault holds, and how its file in the
folder is. It says if the folder holds files made with another key. It lists what the sync took in since the unlock.
`hatch sync devices` says the time too.

## Not part of it
The cross-check of `seen` (6.2), notices about a re-key (phase 3), a history that outlives a lock.

## Design
1. **When heard of (`heard`).** `FolderSetup` (local file, no secret) gets an optional member `heard`: device id →
   `{epoch, seq, at}`, at most 32, absent if empty (as `known`). `SqliteVault.merge` records it after `applyMerge` returned, only from
   the files of this transaction (`sources.keySet()`), not for `MERGED_IMPLAUSIBLE`, not without a sealed `sync.pub.at`; `at` at most now.
   Of two files of one device the larger number counts; ids outside the registry are dropped. Best effort: nothing it throws
   reaches the caller of a committed merge. Written by `DeviceIdentity` like `waitFor` (after the commit, same counters, `high` and
   `outdated` untouched), skipped if nothing changed. All copy methods keep it, `syncingThrough` only for the same vault.
   **Shown only if it is about what the vault holds now:** the sealed `sync.pub.seen` of that device in the present epoch has exactly
   this number. So a restored older vault, a lost write and a re-key show "no state on record" until the next merge, never a wrong time.
   No released version writes or reads folder set-ups, so there is nothing to migrate.
2. **How its file is (`DeviceFile`).** `SyncCycle` derives one value per registered other device where it finds `takenIn` today. First
   match: today's `takenIn` condition, unchanged → `TAKEN_IN`; listed as not downloaded → `WAITING`; in `scan.blocked()` → `UNREADABLE`;
   not in the scan → `MISSING` ("not found"); not judged as it is listed now → `WAITING`; settled and of another device → `NOT_ITS_OWN`; settled and
   behind, or `OLDER` → `OLDER`; `MERGED_IMPLAUSIBLE` → `IMPLAUSIBLE`; `NEWER_FORMAT` → `NEWER_VERSION`; verdict forgotten → `WAITING`; any other verdict →
   `REFUSED`. Not settled: refused by the vault (`CONTRADICTS`, `NO_ROOM`, `NO_MEMORY`; a flag on the name, kept when a later read says
   `KNOWN` while the snapshot is in `waiting`) → `REFUSED`; `OTHER_EPOCH` → `OTHER_KEY`; `CHANGING`, `GONE`, `KNOWN`, `NOT_DOWNLOADED`, none → `WAITING`;
   else `UNREADABLE`. Removed devices are skipped. `otherKey`: a remembered name of no registered device whose last status is
   `OTHER_EPOCH`. In memory only; no file is opened for it. Empty after a cycle that did not get so far. An idle cycle must stay within
   `SyncCycleTest.anIdleCycleCostsNextToNothing`.
3. **Schedule.** `SyncSchedule` keeps the last ended cycle's answer for display, cleared by lock, set-up and leave. `hasTakenIn` and its
   field stay as they are. `SnapshotsOutcome` gets `from`: the ids of the devices whose files were merged, joined by `and()`. The schedule keeps the
   last 20 merges that changed entries or settings or made copies (`Brought`: time, `from`, added, updated, removed, copies, settings),
   cleared the same way. No titles.
4. **API.** `GET /api/sync`: each device gets `heard` and `file` (`null` if not known, and for `self`), the answer gets `otherKey` and
   `brought`. Vault and schedule are read under one monitor. `GET /api/state` stays as it is.
5. **App.** Per computer "latest state from … (by its clock)", at most now; or "no state of it on record here". A warning after 14 days without one (without a record:
   since `added`), only once a sync completed in this unlock. A line for every `file` but `TAKEN_IN`; it speaks of "the file under its name", since names
   can be forged. "Taken in from other computers": "with the files of iMac and PC: 2 new, …"; an id without a name is shown as such, none as "another
   computer". `otherKey`: "seem to be made with another key", without an action. **No automatic reload** (it would count as activity and cost
   memory): the details are loaded at the opening, after a change, and once after the sync that the user asked for with *Sync now*, when `complete` or `problem`
   changed; a failure of that one keeps the old details and the view, except for a lock. German and English.
6. **Command line.** `hatch sync devices` prints the time, and after 14 days a hint to `hatch sync now`.
7. Docs: `API.md`, user guide, `cli.md`, `DESIGN.md`, and the concept (3.1 `heard`; 6.2 cross-check later; 9.3 recent changes since the unlock only).

## Slices and checks
1. `heard`: `mvn -B -q test-compile surefire:test@default-test -Dexec.skip=true -Dtest='LocalRecordTest,SyncDeviceFilesTest'`
2. `DeviceFile`, `otherKey`, schedule, `brought`: the same with `SyncDeviceFilesTest,SyncScheduleTest,SyncRemoveDeviceTest,SyncCycleTest`
3. API and command line: the same with `SyncApiTest,SyncCliTest,SyncSetUpInAppTest`
4. App: `npm --prefix web test -- syncDialog` and the type check
5. Full: `mvn -B -q verify`

## Risks
- `heard`. Tests: unwritable config after a commit, and the same id at the next unlock after a good and a failed write; joint merge refused and one
  file refused alone; restored older vault; renewed id; no `at`; round trip with 32 ids, with and without `known` and `waiting`, all copy methods.
- `brought`. Tests: a merge followed by a storage error keeps its devices.
- Display and removal stay apart. Test: after `syncNow` the display still says `TAKEN_IN` while `hasTakenIn` is false.
- `hasTakenIn` must not become true more often. The existing tests stay unchanged.
- More memory per cycle: measured against main.
- Names and labels come from other computers: shown through `printable`/`Printable`.

## Rollback
Revert the commit. A local file with `heard` is then not read by the older build, which takes a new device id and drops the folder set-up; only
unreleased builds are concerned.
