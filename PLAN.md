Approved: 2026-12-31 (reviewer)

# Plan: join a synced vault over the API

## Task
`SwitchableVault.join` makes a vault on this computer from the snapshots in a sync folder. Offer it over the local HTTP API.
The frontend follows later. This branch is stacked on the endpoints to set up, run and stop the sync.

## Class
risky — it takes the master passphrase, creates a vault, and waits for a folder that may never answer.

## Assumptions
- One join at a time is enough (`SwitchableVault` allows only one). Refuted if two vaults must be joined at once.
- As a vault switch, it needs no unlocked vault and works in every state but RECOVERING.

## Changes at a glance
- `web/JoinJob` (new): runs one join on a daemon thread of its own and keeps its outcome (a result or a throwable) until the next
  one starts, or the app is locked. It owns passphrase and key file and wipes them when the join ends, whatever happens.
- `POST /api/sync/join`, a secret frame of 7 fields: name, exchange folder, file, epoch, label, key file, master passphrase. Waits up
  to 15 s for the outcome, else answers `202 { "result": "RUNNING" }`; the join goes on. While one runs: `409 SYNC_JOINING`,
  and the passphrase of the second request is wiped at once.
- `GET /api/sync/join`: `200 { "result": "NONE" | "RUNNING" }`, else the same answer as the POST would have given. Passive
  for the auto-lock, like `GET /api/state`: the idle lock ends a join that waits for a dead folder.
- Outcomes: `200 { "result": "JOINED", "device", "publishedAt", "removed" }`; `409 SYNC_JOIN_CHOICE` with `choices`, `unopened`, `unread`,
  `tooMany`; `409 SYNC_SETUP_REFUSED` with the problems of a join as well (`NO_SNAPSHOT`, `NOT_DOWNLOADED`, `DAMAGED_SNAPSHOT`,
  `NAME_A_FILE`, `NOT_ALL_TRIED`); `401 WRONG_MASTER`/`WRONG_KEY_FILE`, `400 KEY_FILE_REQUIRED`, `409 VAULT_EXISTS`/`VAULT_IN_USE`; a lock meanwhile:
  `409 VAULT_STATE`, whatever vault is open by then. Only these exceptions are told; anything else is `500 INTERNAL_ERROR`, never an
  answer about the vault that is open now. No paths in answers.
- Folder: the same rule as for the set-up (full path, no network address).
- `message/Code.SYNC_JOIN_CHOICE`, `SYNC_JOINING`, texts in both languages, docs/API.md, DESIGN.md.
- `SwitchableVault.moment()`: counts of locks and of visits (open, create, unlock, begin of a recovery) when the request comes in; the join
  refuses to switch (`VAULT_STATE`) if either grew. The key file is read outside every monitor.
- Call chain: ApiHandler → JoinJob (its thread) → SwitchableVault.join, which holds its monitor only at the end.

## Slices
| # | Slice | Check command | expected |
|---|-------|---------------|----------|
| 1 | The job: outcome, a join that hangs, secrets wiped, not told after a lock | `mvn -B -q test-compile surefire:test@default-test -Dexec.skip=true -Dtest='JoinJobTest'` | exit 0 |
| 2 | The endpoints on a real server: joined, refused, choice, key file, `RUNNING` then the result, a second join, a lock and a visit meanwhile, an internal error | `mvn -B -q test-compile surefire:test@default-test -Dexec.skip=true -Dtest='SyncJoinApiTest,SyncApiTest,SyncJoinTest,CodeTest'` and `npm --prefix web test -- serverMessages` | exit 0 |

Final gate: `mvn -B verify` with nothing but the 8 IPv6 tests failing here, and CI on three systems.

## Way back
Door: two-way. Reverting removes the endpoints; vaults that were joined stay ordinary vaults.

## Cleanup
None.

## Risks
- A folder that never answers: one thread and its keys stay until it does or the app ends (concept 8.2 accepts that); further joins are refused with
  `SYNC_JOINING`, everything else works, and the request itself ends after 15 s, so that no place of the API is kept.
- A late join takes the app away from the vault that stayed open since before the request: documented that a page must block typing while
  it runs. From a vault that the user went to since, it never does.
- What a hostile folder says (labels, slot names, file names) is shown to the user: it is data in JSON, bounded by the readers' limits, and
  docs/API.md says that nothing vouches for it.
- The outcome names computers of the vault: only holders of the session token can read it, and it is not told after a lock.
