# Plan: remove another computer from the sync (concept folder-sync 7.4)

## Task
A user can take another computer (sold, broken, lost) out of the folder sync: in the app's Sync dialog, over the API and with
`hatch sync devices remove <computer>`.

## Class
risky: it writes the registry of the vault for good, and the others ignore a removed device's files from then on.

## Assumptions
- Assumption: only an explicit wish of the user, with the master passphrase, marks another device; never a missing or old file (3.3).
- Assumption: edits that the removed computer never brought into the folder are only on it. Set up again there, the vault gets a
  new id and brings them; if that computer is gone, they are lost. The dialog and the command say so before the question.
- Assumption: what its file holds by now is taken in first, judged by what is there and not by what failed: the last cycle found its
  file under its name, and that is the latest snapshot of it that the vault has merged (`SyncCycle.takenIn`). An older one that was
  put back, absent, being written, blocked, damaged or not
  downloaded all count as "not taken in", in the app (`NOT_SYNCED`, then "remove anyway") and the command (`--at-once`) alike. The
  schedule keeps the answer of the last cycle of this unlock only. What arrives between that cycle (minutes ago at most) and the mark
  is the case above.
- Deviation from 7.4, recorded there: the device's file stays in the folder (it may hold the only copy of edits; the service keeps old
  copies anyway), and no device slot is removed, since slots carry no device id; the texts point to `hatch slots` / Security and the re-key. The concept's other mentions (3.7, 8.3) are aligned.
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
- The mark without the last merge strands edits: see the third assumption; tested with a damaged file (also after a lock and unlock), an absent one, an older one (seen before or not) and one that is being written; each seen red.
- A removed computer that someone else has can still read its copies and write under another id: every text says that only a re-key helps.
