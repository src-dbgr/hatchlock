# Plan: run sync cycles by themselves while a vault is open

## Task
Folder sync has a complete cycle (`SyncCycle`), but nothing runs it. Build "when a cycle runs" of
docs/concepts/folder-sync.md 3.4: after an unlock, 5 s after an edit, at a lock, every 30 s, never more often; the
cycle ends before the vault is closed; `sync/tmp` is emptied when the app opens a vault; the app knows a status for the user.

## Class
risky: concurrency, and it touches the lock of the vault.

## Baseline
`mvn -B -q test-compile`: exit 0. In this container 8 IPv6 tests (`InstanceFileTest`, `LocalhostServerTest`) fail
before the change too, since it has no `::1`; the CI runs them.

## Assumptions
- Assumption: only the web app runs cycles by itself (`SwitchableVault`); `hatch` never does (3.4); refuted if the
  concept asks for it in a terminal session.
- Assumption: a scan every 30 s is enough, without a file-system watch. On macOS Java's watch polls anyway, network
  shares report nothing, and the concept allows the scan. Refuted if 30 s prove too slow.
- Setting up is still not reachable for users, so the status gets no API or UI here.

## Design
- `SyncSchedule` (package `vault`), one per open `SqliteVault`, made by `SwitchableVault`: a daemon thread, started only when
  the vault says that it syncs. It holds its own lock for its fields only, and never calls the vault while holding it.
- `SqliteVault` tells it, under the vault's monitor and without waiting: unlocked, committed, locked. It says so only if
  the vault's registry names devices, so vaults without sync never start the thread. Commits by the schedule's own
  thread do not count as edits.
- When (monotonic clock): at once after an unlock; 5 s after the last edit, but at most 30 s after the first one not yet
  taken up; else 30 s after the end of the last cycle. If a cycle reports `more`: after 1 s, at most 20 times in a row.
- **Lock.** A lock never waits for a cycle's folder access: it wipes the keys at once, and the running cycle ends by
  itself (`VAULT_STATE`), as it does today. Only the user's own *Lock* and *Quit* first let an edit that was not yet
  taken up go out, and wait for that at most 2 s, outside every monitor, so that the idle lock and the lock on wake get
  through meanwhile. Whatever does not make it goes out after the next unlock (the vault knows it is unpublished).
- **Close, switch, rename.** `SwitchableVault` locks the vault, then waits at most 10 s for the cycle to end, and only
  then releases the file lock or renames the file. If a dead network share holds it longer, the app goes on:
  `ExchangeFolder.publish` asks again whether the vault is open before its last step, and an older own file that
  slips through is replaced by the next cycle (3.4, "replaced by an older one").
- **Status** (`SyncStatus`): OFF, SYNCING, SYNCED, PAUSED; the problem and its detail; when a cycle last did everything;
  whether an edit waits. Read without waiting for the vault. Read-only vault: PAUSED with its own reason.
- An unforeseen exception in a cycle is a status, never the end of the thread.
- **`sync/tmp`**: when the app opens a vault, whose lock it then holds, everything of this vault there goes; of other
  vaults only files older than a day, since their merge may be running in another process. Only regular files with
  our names; a missing folder is not created.

## Changes at a glance
- new: `vault/SyncSchedule.java`, `vault/SyncStatus.java`, `SyncScheduleTest.java`
- changed: `SqliteVault` (events, sweep), `SwitchableVault` (owns the schedule), `VaultService` (`syncBeforeLock`, does
  nothing by default), `ApiHandler` (Lock and Quit call it), `SwitchableVaultTest`, DESIGN.md, docs/concepts/folder-sync.md 3.4

## Slices
| # | Slice | Check command | expected |
|---|---|---|---|
| 1 | Schedule on a real vault: unlock, edits, 30 s, `more`, exceptions, status | `mvn -B -q test -Dtest=SyncScheduleTest -Dexec.skip=true` | exit 0 |
| 2 | Lock, quit, switch, rename, a folder that hangs | `mvn -B -q test -Dtest=SyncScheduleTest,SwitchableVaultTest -Dexec.skip=true` | exit 0 |
| 3 | `sync/tmp` at the start; documents | `mvn -B -q test -Dtest=SyncScheduleTest,SwitchableVaultTest,SyncCycleTest -Dexec.skip=true` | exit 0 |

## Way back
Door: two-way. Revert the pull request: nothing is stored.

## Cleanup
The sentences "not used yet" in DESIGN.md and "still missing" in the concept that this makes untrue.

## Risks
- Deadlock between the vault's monitor, `SwitchableVault`'s and the schedule's lock. Order: `SwitchableVault`, vault,
  schedule; the cycle's thread takes only the vault's and then the schedule's. Tests switch, rename and lock while a cycle hangs.
- A loop of cycles through its own commits: test that an idle pair of devices stays quiet.
- Memory, which is never freed: at most one idle cycle per 30 s while unlocked; the auto-lock ends it.
