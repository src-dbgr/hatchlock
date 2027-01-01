# Plan: remove another computer from the sync (concept folder-sync 7.4)

## Task
A user can take another computer (sold, broken, lost) out of the folder sync: in the app's Sync dialog, over the API and with
`hatch sync devices remove <computer>`.

## Class
risky: it writes the registry of the vault for good, and the others ignore a removed device's files from then on.

## Assumptions
- Assumption: only an explicit wish of the user, with the master passphrase, marks another device; never a missing or old file (3.3).
- Assumption: edits that the removed computer never brought into the folder stay on it alone. They are not lost: set up again there,
  the vault gets a new id and brings them. The dialog and the command say so before the question.
- Assumption: what its file holds by now is taken in first. The command syncs right before; if that is not complete, it refuses without
  `--at-once`. The app refuses (`NOT_SYNCED`) unless the last cycle did everything and refused no file of that device in this unlock;
  the user may repeat it with "remove anyway". A file that arrives between the last cycle (at most minutes ago) and the mark is the
  case of the line above.
- Deviation from 7.4, recorded there: the device's file stays in the folder (it may hold the only copy of edits; the service keeps old
  copies anyway), and no device slot is removed, since slots carry no device id; the texts point to the re-key.
- An id that this computer itself used before is not offered: `registerDevice` marks it once its snapshot was merged.

## Changes at a glance
- `LocalMerge.removed`, `SqliteVault.removeDevice(ReEntry, id)`: re-entry, `bringUpToDate()` (as every commit that ends the vectors of the
  sync index), the mark and the index in one transaction, then the id counts as seen here.
- `FolderSync.removeDevice`, `SyncCli` `devices remove`.
- `SwitchableVault.removeDevice(reEntry, id, anyway)`, `Code.SYNC_DEVICE_REFUSED` (`NOT_SYNCED`, `GONE`, `REMOVED`, `LEAVING`),
  `POST /api/sync/devices/remove` (frame: re-entry, id, `anyway`), docs/API.md.
- Web: *Remove…* beside each other computer, a view with the passphrase; en, de; mock.

## Slices
| # | Slice | Check command | expected |
|---|---|---|---|
| 1 | engine: the other stops, keeps its vault, comes back under a new id with its edits; wrong passphrase, own and unknown id change nothing; held unlock methods go on waiting | `mvn … -Dtest=SyncRemoveDeviceTest` | exit 0 |
| 2 | command line | `… -Dtest=SyncCliTest` | exit 0 |
| 3 | API: 204, each refusal, and the next cycle tells the other | `… -Dtest=SyncRemoveDeviceApiTest` | exit 0 |
| 4 | web | `npx vitest run src/test/syncDialog.test.tsx src/i18n` | exit 0 |

## Way back
Door: one-way for the user (a mark is never taken back; the computer can be set up again under a new id), two-way for the code.

## Cleanup
none

## Risks
- The mark without the last merge strands edits: see the third assumption; tested with a damaged file.
- A removed computer that someone else has can still read its copies and write under another id: every text says that only a re-key helps.
