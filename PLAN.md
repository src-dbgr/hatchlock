Approved: 2026-12-30 (reviewer)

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
  needed, never interrupted. It holds its own lock for its fields only and never calls the vault while holding it.
- `SqliteVault` tells it, under the vault's monitor and without waiting: unlocked (state UNLOCKED only, also at the end of a
  recovery), committed, locked. It says so only if the registry names devices, so vaults without sync never start the
  thread. Commits by the schedule's own thread do not count as edits.
- **Whether.** After an unlock or a commit the thread asks the vault once: does this computer sync it
  (`identity.record().syncs(liveState())`), and may it be written? If not (a copied vault, a read-only one) the status says OFF or
  PAUSED, no cycle runs, and nothing is asked again before the next unlock or commit.
- **When** (monotonic clock). At once after an unlock; 30 s after the end of the last cycle; 5 s after the last edit (30 s after
  the first one at the latest).
- **Memory, measured:** a cycle that publishes an edit allocates 12 MB with 200 entries, 50 MB with 1000, 96 MB with 2000 (never
  freed, heap 3 GB); an idle one 0.12 MB. So a cycle for an edit starts at the earliest 30 s after the last one that
  published, 2 min from a quarter of the heap on, 4 min from half on (below the 5 min of the idle lock). `HeapCheck` in the
  cycle ends it at 80 %, below the 85 % that stop the app. The wait at *Lock* passes over these distances. If a cycle
  reports `more`, the next comes after 1 s, at most 20 times an hour. The concept (3.4) gets these numbers.
- **A lock comes first.** `mergeSnapshots` and `makeSnapshot` hold the vault's monitor (0.3 s with 2000 entries, longer with
  many devices' files), and a lock waits for the monitor. So a lock is announced before it waits (a volatile flag,
  `VaultService.announceLock`, also before the state is asked in `WebServer.lockIfIdle` and `lockIfJumped`): between two
  files and before each commit the two methods look at it and end with `VAULT_STATE`; nothing is half written. The two places
  in `mergeSnapshots` and `mergeOneByOne` that catch `RefusedException` pass `VAULT_STATE` on, so no file gets a verdict for it.
  `announceLock` takes no monitor (`current` is volatile), `lockVault` announces before it takes one, `lockIfIdle` announces only
  if idle, and *Lock* only after its wait. The flag goes
  with the lock, with the next unlock, or with the cycle that it ended; if no lock followed, a cycle runs 5 s later.
- **The user's own *Lock* and *Quit*** first wait until the edits made so far are **published**, the running cycle included, at
  most 2 s, outside every monitor, so that the idle lock and the lock on wake get through meanwhile. No wait if nothing is
  unpublished, or the last cycle had a problem. The lock follows in a `finally`. The idle lock and the lock on wake never
  wait; what did not get out goes out after the next unlock. An edit counts as waiting until a cycle that began after it
  published, or ended without a problem with nothing unpublished left in the vault.
- **Close and switch.** The file lock is released only after the cycle ended. `SwitchableVault` locks the old vault and waits
  at most 1 s; if the cycle still hangs in a dead folder, its thread releases the file lock when it ends, and until then that
  vault counts as in use (`VaultInUseException`). Who releases it is decided once, under the schedule's lock; a thread that never
  started or has ended leaves it to the closer. When the app ends, the process ends with the lock.
- **Rename** first, **before it takes any monitor**, lets the cycle end and starts none, at most 5 s, so a lock on wake gets
  through meanwhile. Then it takes the monitor and goes on only if the vault is still the current one and its schedule stands still. Else it is
  refused as `VaultInUseException` with nothing changed and the schedule going on. The new instance gets a new
  schedule, on the failure path as well.
- **Status** (`SyncStatus`): OFF, SYNCING, SYNCED, PAUSED; the problem and its detail; when a cycle last did everything;
  whether an edit waits. Read without waiting for the vault.
- An unforeseen exception in a cycle is a status, never the end of the thread.
- **`sync/tmp`**: when the app opens a vault, whose lock it then holds, everything of this vault there goes, also what its
  folder `pull-<sha256>` holds; of other vaults only files older than a day, since a merge may be running in another process.
  Only regular files (never a link) with our names; a missing folder is not created.

## Changes at a glance
- new: `vault/SyncSchedule.java`, `vault/SyncStatus.java`, `SyncScheduleTest.java`
- changed: `SqliteVault` (events, announced lock, sweep), `SwitchableVault` (owns the schedule), `VaultService` (`syncBeforeLock`,
  `announceLock`: do nothing by default), `ApiHandler` (Lock and Quit), `WebServer`, their tests, DESIGN.md, folder-sync.md 3.4

## Slices
Each command names new tests, which are red (they do not exist) before the slice. All with `mvn -B -q test -Dexec.skip=true -Dtest='…'` (in single quotes, because of the `$`)
| # | Slice | Check command: `-Dtest=` | expected |
|---|---|---|---|
| 1 | When: unlock, edits, distances, 30 s, `more`, OFF, read-only, exceptions, status | `SyncScheduleTest$When` | exit 0 |
| 2 | Lock during a merge of several files (it stops, no file gets a verdict) and while the folder hangs; wait for a published edit | `SyncScheduleTest$Locking` | exit 0 |
| 3 | Close, switch and rename while a cycle hangs, and without; a lock on wake during a rename that waits | `SyncScheduleTest$Switching` | exit 0 |
| 4 | Web: Lock and Quit call `syncBeforeLock` and lock also if it throws; idle and wake lock announce and never wait | `SyncLockWebTest` | exit 0 |
| 5 | `sync/tmp` at the start; documents | `SyncScheduleTest$Leftovers` | exit 0 |

## Way back
Door: two-way. Revert the pull request: nothing is stored.

## Cleanup
The sentences "not used yet" in DESIGN.md and "still missing" in the concept that this makes untrue.

## Risks
- Deadlock between the vault's monitor, `SwitchableVault`'s and the schedule's lock. Order: `SwitchableVault`, vault,
  schedule; the cycle's thread takes only the vault's and then the schedule's. Tests switch, rename and lock while a cycle hangs.
- A loop of cycles through its own commits: test that an idle pair of devices stays quiet.
- Memory: see "Memory, measured"; the auto-lock ends the idle cycles.
- *Lock* keeps the keys at most 2 s longer than today, only if sync is on and an edit is not out yet. The page hides everything at once.
