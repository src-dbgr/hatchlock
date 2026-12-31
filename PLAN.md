Approved: 2026-12-31 (reviewer)

# Plan: unlock methods of other computers over the API

## Task
Endpoints for the unlock methods that other computers added or removed and that wait for the user (concept folder-sync
5.8, 9.3): list them, take a new master over, confirm any other change, keep the own one in a conflict. The page must learn
without polling that something waits, and the lock screen that a new master passphrase waits. No page yet.

## Class
risky — security (which slots open the vault), concurrency (monitors, a lock during a request).

## Baseline
`ar start`: `mvn -B -q test-compile` exit 0; `full-verify` fails on this machine only for its missing IPv6 (4 tests in
`InstanceFileTest`, 4 in `LocalhostServerTest`); CI covers those.

## Assumptions
- Assumption: `takeOverMaster`, `confirmSlotChange`, `keepOwnSlot` keep their rules (what is taken over is the very slot shown,
  re-entry for all but a new master, no removal of the master alone); refuted if a review finds a hole in them.
- Assumption: a list in memory is as good as the index: only this process writes the index while it holds the vault's lock.

## Changes at a glance
- `HeldSlotChange.token` also covers the own master or recovery slot that the change would replace. So a request answers only the
  question that was asked: a code, master or key file set here meanwhile (`conflict`, `dropsKeyFile` differ) gives `GONE`. The
  lookup after `bringUpToDate()`, inside the monitor, compares it.
- `SqliteVault`: the held map of the index stays in memory (`heldKnown`, null = not read), never the index. Rows are computed from it at each
  request with the present slots and removals. A commit that writes the index sets it (to null before the write, so a failure leaves it
  unread), as does a merge that writes only the index. Null after a lock, `use(...)` (set-up, new id, leaving) and a re-key.
  `SyncEvents.slotChanges()` (sets a volatile, takes no lock) when the map differs or the own slots changed; a publish changes neither.
- `SqliteVault.masterAtUnlock` ends (`null`) with another own master, when that slot is no longer held, by leaving, and by a re-key.
- `waitingMaster` answers only while locked, decided inside the monitor, and decodes the copy once.
- `SyncSchedule`: `slotNews`, a number like `merges` (process-wide counter, volatile, read without a monitor).
- `SwitchableVault`: `heldSlotChanges`, `takeOverMaster`, `confirmSlotChange`, `keepOwnSlot`, `slotNews`, `waitingMaster`,
  `masterAtUnlock`, under its monitor as `setMaster`. `SlotChangeException` and "removed / leaving" become
  `RefusedException(SLOT_CHANGE_REFUSED, problem)`; `SYNC_OFF` by asking first, no exception is caught for it, so
  `VAULT_STATE`, `MERGE_REFUSED`, `MEMORY_LOW`, `VAULT_READ_ONLY` stay what they are. `HeldSlotChange` becomes public.
- `ApiHandler`:
  - `GET /api/sync/slots` → `200 [{ token, slot, added, from: [{device, label, at}], needsKeyFile, dropsKeyFile, conflict, possible }]`
  - `POST /api/sync/slots/master`, frame: token, key file text (empty: `--keyfile`), new master → `204`
  - `POST /api/sync/slots/confirm`, frame: re-entry (3), token → `204`
  - `POST /api/sync/slots/keep`, frame: re-entry (3), token → `204`
  - a token of the wrong kind or form: `400 MALFORMED_REQUEST`
  - `GET /api/state`: `slotNews` (number); `waitingMaster` (`null` | `{ "keyFile": bool }`, locked only);
    `masterAtUnlock` (`null` | `TAKEN_OVER` | `WAITS`, unlocked only)
- New code `SLOT_CHANGE_REFUSED` (409) with `problem` `GONE`, `NOT_POSSIBLE`, `REMOVED_FULL`, `REMOVED`, `LEAVING`; texts in English
  and German; `docs/API.md`, `DESIGN.md`.

## Slices
| # | Slice | Check command | expected |
|---|---|---|---|
| 1 | The held map stays in memory and follows every change, the number moves with it, the token names the question | `mvn -B -q test-compile surefire:test@default-test -Dexec.skip=true -Dtest=HeldListTest`, then with `Held*Test,WaitingMasterTest,SyncScheduleTest,SyncJoinTest` | exit 0 |
| 2 | Endpoints, state fields, code, texts, docs | the same with `-Dtest=SyncSlotsApiTest`, then `CodeTest,SyncApiTest,SyncStateApiTest,MessageCodesApiTest`; `npm --prefix web test -- serverMessages` | exit 0 |

Tests of slice 1: after every cycle of every `HeldSlots` test the list equals the one computed from the index; read once per unlock; a publish
moves no number; an own code or key file set meanwhile gives `GONE`; a failed index write; leaving. Slice 2: two vaults over a
folder; a new master (wrong, then right, then at the unlock); a recovery code; a conflict kept; stale and malformed tokens;
locked → 423, not syncing → `SYNC_OFF`; wrong re-entry changes nothing.

## Way back
Door: two-way — no file format changes; revert the commit.

## Cleanup
"not used yet" in DESIGN.md.

## Risks
- A list that is out of date: refused, since the token covers the slot and what it would replace, and is looked up again after the vault
  was brought up to date.
- `dropsKeyFile`: in the list and, through the own master in the token, bound to the answer. The page must say it (docs/API.md).
