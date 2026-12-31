Approved: 2026-12-31 (reviewer)

# Plan: endpoints to set up, look at, run and stop the folder sync

## Task
The sync engine is complete and tested, but nothing in the app can start it. Offer it over the local HTTP API: set
up, details (folder, computers), "sync now", stop. The frontend follows in a later change.

## Class
risky — it makes the first path by which the app writes a (sealed) copy of the vault into a folder that other
computers read, and it touches the threads of the schedule.

## Baseline
`mvn -B -q test-compile` exit 0. `mvn -B -q verify`: only the 8 tests that need IPv6 fail on this machine.

## Assumptions
- No re-entry of the master: what leaves is sealed, no plain text. Residual risk: someone at an unlocked, unattended app can
  send sealed copies to a folder of their choice and guess the master offline (concept 11). Refuted if the concept (8.1, 11) asks for one; it does not.
- A network path (`\\host\share`, `//host/…`) is refused, as for the Pwned Passwords file: opening it contacts that
  host, on Windows with the user's credentials. A mounted share or mapped drive works.
- Details are read only when asked for, never polled: each look at the state record costs memory that is not freed.

## Changes at a glance
- `web/ApiHandler`: `GET /api/sync`, `POST /api/sync` `{folder, exchange, label}`, `POST /api/sync/now`,
  `POST /api/sync/leave` `{tellOthers}`; `SyncSetupException` → `409 SYNC_SETUP_REFUSED` with `problem`.
  All need the token (as everything under `/api`), a vault directory and an unlocked vault.
- `message/Code`: `SYNC_SETUP_REFUSED`, `SYNC_FOLDER_INVALID` (`problem`: network, relative, path), `SYNC_OFF`; texts
  in both languages; docs/API.md.
- `vault/SwitchableVault`: public `syncDetails()`, `syncNow()`, `leaveSync(boolean tellOthers)`. None of them waits for
  the folder under a monitor. `setUpSync` tells the schedule.
- `vault/SyncDetails` (new, public record), `vault/SqliteVault.syncDetails()`, `sync/LocalMerge.activeDevices`.
- `vault/SyncSchedule.setUp()`: a new session, mode ON, first cycle at once and `asked`; a pending leave is answered FAILED.
  So nothing that a cycle or leave of the former set-up still reports counts. Called in the same `synchronized` block of
  `SwitchableVault` as `vault.setUpSync` (lock order SwitchableVault, vault, schedule). `leaveAnyway` reads session and token together at the start, as `leave` does, and forgets only the
  set-up of that token; else it is refused with VAULT_STATE and changes nothing.
- `vault/SyncSchedule.syncNow()`: at once and past the distance after a snapshot, at most 6 times an hour, also across
  locks; more are answered the same and change nothing. The first cycle of a set-up does not count, and its `asked` outlives a lock.
  Leaves that failed are bounded likewise (6 an hour until a cycle goes well); leaving without telling never is.
- `vault/SyncCycle.runAsked()` (`Work.cycle(boolean asked)`): resets `cycles` (not after NO_MEMORY), `pulling` and `publishing`.
  `waiting`, `Name.failures`, `repairs` and the budgets per hour stay.
- A set-up through the same real folder and exchange name changes nothing (a double click must not use up one of the 32
  registry places), unless this computer is REMOVED, LEAVING or SPLIT, or a leave
  still waits or runs: then a real set-up is made, which ends the leave.
- Network addresses: all four prefixes of `BreachList.localPath`. Error answers carry `problem` and a fixed text, no paths.
- Concept 8.1 gets the rules for repeated set-ups, network addresses and "sync now".

| Answer | When |
|---|---|
| leave `200 LEFT` | does not sync any more, or never did |
| leave `200 FAILED` | still syncs; `sync.problem` in the state says why |
| leave `200 RUNNING` | no result after 3 s; the wish stands and may be fulfilled later |
| leave `423`/`409 VAULT_STATE` | locked meanwhile |
| now `204` | also right after an unlock (the first cycle follows), read-only, or while a cycle runs (another follows) |
| now `409 SYNC_OFF` | this computer does not sync the vault |
| `GET /api/sync` | works also when REMOVED or LEAVING; this computer is then not among `devices`, but folder and label are given; `vaultCopiedBy` is the warning of concept 3.1 |
- Call chain: ApiHandler → SwitchableVault (monitor only to read which vault and schedule) → SyncSchedule → its thread →
  SyncCycle.

## Slices
| # | Slice | Check command | expected |
|---|-------|---------------|----------|
| 1 | "Sync now" and "set up" in the schedule and the cycle | `mvn -B -q test-compile surefire:test@default-test -Dexec.skip=true -Dtest='SyncScheduleTest,SyncCycleTest,SyncLeaveTest,SyncJoinTest'` | exit 0 |
| 2 | Details, "sync now" and leaving on the open vault | `mvn -B -q test-compile surefire:test@default-test -Dexec.skip=true -Dtest='SyncSetUpInAppTest'` | exit 0 |
| 3 | The endpoints with their codes and texts, on a real server with two vaults and a folder | `mvn -B -q test-compile surefire:test@default-test -Dexec.skip=true -Dtest='SyncApiTest,CodeTest'` and `npm --prefix web test -- serverMessages` | exit 0 |

Named tests: stale cycle and leave of a former set-up, set-up between the steps of `leaveAnyway`, seventh "sync now", failing
leaves, a move after a failed publish, the same set-up sent twice, every refusal over HTTP.

Final gate: `mvn -B verify` with nothing but the 8 IPv6 tests failing here, and CI on three systems.

## Way back
Door: two-way for the code. A set-up itself takes a registry place for good. Reverting the commit removes the endpoints; a vault that was set up meanwhile keeps its state key and its
local configuration, which earlier versions read already.

## Cleanup
"Not used yet" in DESIGN.md for the parts that the endpoints reach.

## Risks
- A request that hangs with a dead folder: set-up answers after 10 s, leaving after 3 s, at most three folders hang. A cycle that
  hangs keeps the next set-up from syncing until the folder answers or the app restarts: documented in docs/API.md.
- Stopping without telling the others by mistake: `tellOthers` has no default; without it the request is refused.
- "Sync now" again and again costs memory: a cycle that finds nothing costs next to nothing, one with edits about
  50 KB per entry, hence the bound of 6 an hour.
- A lock, a switch or a second set-up in between: refused by the token of the unlock (existing), tested over the API.
