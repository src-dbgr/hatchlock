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
- **New = in the registry, not marked as removed, not an id of this computer, not in `known`.** `known` is a list of device
  ids in the local configuration (`FolderSetup`). Nothing is derived from a merge event, so a crash, a lost answer or a
  restart cannot lose a notice, and every doubt (a file without the list, a configuration that came back) shows it again.
- `known` starts empty at a set-up. A move to another folder and a new id of this computer keep it. A **join** starts with the
  devices of the snapshot that the user chose, since they are the vault that was joined; whoever comes in later is announced.
- Only `seenDevices(ids)` adds to it: the ids that the page showed, so that one which joined meanwhile is still announced.
  Ids that the registry does not hold are ignored, and ids no longer in it dropped, so it stays within 32.
- Not in the sealed index: that is lost on some renames and rewritten by every merge, and ids are no secret (they are the
  names of the files in the folder). Who can write this computer's local files is no attacker of the concept (section 11).
- Limits, to be said in the docs: whoever holds the vault's key can also write under the id of a known device; a device that was
  marked as removed before this computer saw it is not announced (its later files are ignored).
- `slotNews` changes whenever a merge changed the registry, and after `seenDevices` (for other tabs). `GET /api/state` stays cheap.

## Changes at a glance
- changed: `sync/FolderSetup`, `sync/LocalRecord`, `sync/LocalMerge`, `vault/DeviceIdentity`, `vault/SqliteVault`,
  `vault/SwitchableVault`, `web/ApiHandler`; `web/src` (client, types, `SyncDialog`, `Vault`, texts en and de), `web/mock/server.ts`
- new: `GET /api/sync/new-devices` → `[{ id, label, added }]`; `POST /api/sync/new-devices/seen` `{ "ids": […] }` → 204
- docs: `docs/API.md`, `docs/user-guide.md`, `DESIGN.md`, concept 3.1, 5.8, 9.3
- `mergeSnapshots` → registry changed → `SyncEvents.slotChanges()` → `slotNews` → the page asks both lists

## Slices
| # | Slice (runs on its own) | Check command | expected |
|---|-------------------------|---------------|----------|
| 1 | The vault knows new devices: list, seen, restart, crash, join, move, new id, removed | `mvn -B -q test-compile surefire:test@default-test -Dexec.skip=true -Dtest='NewDevicesTest,LocalRecordTest'` | exit 0 |
| 2 | API | `mvn -B -q test-compile surefire:test@default-test -Dexec.skip=true -Dtest='NewDevicesApiTest'` | exit 0 |
| 3 | Page: banner, dialog with "Not you?", texts, mock, docs | `npm --prefix web run typecheck && npm --prefix web test -- --run syncDialog a11y` | exit 0 |

## Way back
Door: two-way. Revert the commit. A build without it does not read a configuration with `known` and takes a new device id, as after
every unreadable configuration (3.3); only builds from main can have written one.

## Cleanup
PLAN.md is removed before the merge.

## Risks
- A false alarm at every join or restart teaches users to ignore it: tests for join, restart, own new id.
- A missed notice: tests that a device merged right before a crash, or between list and "seen", is announced.
- Memory: listing reads the state record once per request, and the page asks only when `slotNews` changes.
