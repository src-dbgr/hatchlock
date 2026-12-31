Approved: 2026-12-31 (reviewer)
# Plan: Say when a new computer joined the sync

## Task
Concept folder-sync 5.8 step 4 and 9.3: when another computer appears in the vault's device registry, tell the user of this
computer ("New device <label> joined sync. Not you?"), until they say that they know it. Today the dialog only lists it.

## Class
risky: security (the notice is the threat model's measure "a new device is announced") and a local file gets a new member.

## Baseline
`ar start --class risky --ui` on main (5184bb6); known failures here: 8 tests that need IPv6, which the CI runs.

## Assumptions
- Assumption: no release can set the folder sync up yet, so no installed configuration has a `folder`; refuted if a tag
  contains `POST /api/sync`. (v2.4.1 does not.) A configuration without the new member is still read.
- Assumption: saying "I know it" needs no re-entry. It changes nothing in the vault, only ends the notice on this computer;
  refuted if it could take over or allow anything.

## Design
- **New = in the registry, not an id of this computer, not in `known`.** That includes a device that arrives already marked as
  removed: the snapshot that brings the mark also brings its edits (8.3), so a stranger could change entries and leave unseen.
  A mark has no name and no date, so it is announced as removed since.  `known` is a list of device
  ids in the local configuration (`FolderSetup`). Nothing is derived from a merge event, so a crash, a lost answer or a
  restart cannot lose a notice, and every doubt (a file without the list, a configuration that came back) shows it again.
- A set-up and a **join** start with the ids that are marked as removed by then (history); every active computer is announced once.
  After a join the user did not pick the file it started from (8.2), and anyone who can write the folder and has the key can offer
  one, so nobody in its registry is taken for known. A move to another folder and a new id of this computer keep `known`.
- Only `seenDevices(ids)` adds to it: the ids that the page showed, so that one which joined meanwhile is still announced.
  Ids that the registry does not hold are ignored, and ids no longer in it dropped, so it stays within 32.
- Not in the sealed index: that is lost on some renames and rewritten by every merge, and ids are no secret (they are the
  names of the files in the folder). Who can write this computer's local files is no attacker of the concept (section 11).
- Limit, to be said in the docs: whoever holds the vault's key can also write under the id of a known device.
- One of the user's own computers appears again after a restore, or after a new set-up following "Stop at once": the guide says so.
- "Not yours?" names the steps that work today, as for the unlock methods: stop syncing on all computers, then "Something leaked?". A
  re-key button would be refused while the vault syncs; the concept is aligned, also that this answer needs no re-entry.
- `seenDevices` changes memory only after the file is written; else `500 VAULT_STORAGE`, and the notice stays.
- `slotNews` changes in every commit that changes the registry (background merge, manual merge of a copy), and after `seenDevices` (for other tabs). `GET /api/state` stays cheap.

## Changes at a glance
- changed: `sync/FolderSetup`, `sync/LocalRecord`, `sync/LocalMerge`, `vault/DeviceIdentity`, `vault/SqliteVault`,
  `vault/SwitchableVault`, `web/ApiHandler`; `web/src` (client, types, `SyncDialog`, `Vault`, texts en and de), `web/mock/server.ts`
- new: `GET /api/sync/new-devices` → `[{ id, label, added, removed }]`; `POST /api/sync/new-devices/seen` `{ "ids": […] }` → 204
- docs: `docs/API.md`, `docs/user-guide.md`, `DESIGN.md`, concept 3.1, 5.8, 9.3
- `mergeSnapshots` → registry changed → `SyncEvents.slotChanges()` → `slotNews` → the page asks both lists

## Slices
| # | Slice (runs on its own) | Check command | expected |
|---|-------------------------|---------------|----------|
| 1 | The vault knows new devices: list, seen, failed write, restart, join, move, leave and set-up, stop at once, new id, removed, a first snapshot that marks itself, `slotNews` (also manual merge) | `mvn -B -q test-compile surefire:test@default-test -Dexec.skip=true -Dtest=NewDevicesTest` | exit 0 |
| 2 | API | `mvn -B -q test-compile surefire:test@default-test -Dexec.skip=true -Dtest='NewDevicesApiTest'` | exit 0 |
| 3 | Page: banner, dialog with "Not you?", texts, mock, docs | `npm --prefix web run typecheck && npm --prefix web test -- --run syncDialog -t "a new computer"` (red before: no such test) | exit 0 |

## Way back
Door: two-way. Revert the commit. A build without it does not read a configuration with `known`: the sync is then off there until it is
set up again, and the old id stays in the registry. The vault loses nothing. Only builds from main can have written one, and
it is written only once the list is not empty.

## Cleanup
PLAN.md is removed before the merge.

## Risks
- A false alarm at every join or restart teaches users to ignore it: tests for join, restart, own new id.
- A missed notice: tests that a device merged right before a crash, or between list and "seen", is announced.
- Memory: listing reads the state record once per request, and the page asks only when `slotNews` changes.
