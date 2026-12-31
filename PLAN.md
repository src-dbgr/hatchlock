Approved: 2026-12-31 (reviewer)
# Plan: setting up the sync never makes a lock wait for the folder

## Task
`SqliteVault.setUpSync` looks at the sync folder and makes the exchange folder under the vault's monitor. A folder on a share that does
not answer would block every other operation, a lock included. Before the app offers the set-up, the folder is to be checked outside
every monitor, with a time limit, and the app class (`SwitchableVault`) gets the entry point. No HTTP endpoint yet.

## Class
risky: concurrency, and the vault's lock depends on it.

## Baseline
Baseline of the branch note (`ar start`): only the 8 IPv6 tests of `InstanceFileTest` and `LocalhostServerTest` fail on this machine.

## Assumptions
- Assumption: 10 seconds are enough for a folder that works (a spun-down disk, a share that reconnects); refuted by reports of users.
  It is a constant, and the user can repeat the set-up.

## Changes at a glance
- `SqliteVault.SetUp.checkFolder(Path)`: the two checks of today in `SyncFolderCheck`, as one step without a vault object; gives the real path of the sync folder.
- `vault/SqliteVault`: `setUpSync(Path, String, String)` becomes three parts, and stays as their sequence for the join (its vault is
  not the open one yet, so nobody waits for it but the join, concept 8.2; its comment says so) and for tests:
  1. `SetUp beginSetUp(exchange, label)`, synchronized: all refusals of today that need no folder, in particular the missing local configuration,
     and a dry run of the new registry (`REGISTRY_FULL`, `NO_ROOM`, `DAMAGED_STATE`), so that those leave no exchange folder behind. `SetUp`
     holds only paths, names, label, whether the folder may hold snapshots, and the present `syncToken`: nothing computed from the state.
  2. the check of the folder, without any monitor or key.
  3. `setUpSync(SetUp, Path folder)`, synchronized: `requireSyncToken`, then everything computed **anew** from the vault as it is now (an edit or a
     merge meanwhile is kept) and the writes of today in today's order. The registry can only have grown, so what part 2 assumed about
     snapshots still holds. It does not touch the folder.
- `vault/SwitchableVault.setUpSync(Path folder, String exchange, String label)`: not synchronized; part 1, part 2 on a daemon thread with a limit
  of 10 s, part 3 under its monitor if the vault is still the current one and the app is not closed, else `RefusedException` `VAULT_STATE`.
  - Too slow: `SyncSetupException` `NO_ANSWER` (new). What the thread finds later is dropped (a `FutureTask` that nobody reads; only the
    caller goes on to part 3), but an empty exchange folder may have been made. An interrupted caller gets `NO_ANSWER` and keeps its interrupt flag.
  - What the check throws reaches the caller as it is.
  - At most 3 checks hang at a time, so another folder can be tried while a dead one hangs; a fourth is refused with `BUSY` (new: "several
    folders are still being looked at"). The checking thread gives its place back in a `finally`, the caller if the thread cannot be started.
  - Test seam: a package-private overload with the check and the limit, like `JoinSteps`.
- A first set-up wakes the schedule by its commit, and the first cycle follows. Moving a vault that syncs to another folder keeps today's
  behaviour (the next cycle follows in its time): not changed here.
- Docs: concept 8.1, DESIGN ("Set-up and device registry").

## Slices
| # | Slice | Check command | expected, and what is red before |
|---|-------|---------------|----------|
| 1 | Split in `SqliteVault`, behaviour unchanged | `mvn -B -q test-compile surefire:test@default-test -Dexec.skip=true -Dtest='SyncSetupTest,SyncJoinTest,SyncLeaveTest'` | exit 0. New tests: lock and unlock between parts 1 and 3 sets up nothing (red shown with `requireSyncToken` taken out of part 3); an edit between the parts survives; a refusal by the registry makes no folder (green today, a guard: red shown with the dry run taken out of part 1) |
| 2 | `SwitchableVault.setUpSync` | same with `-Dtest='SyncSetUpInAppTest'` (written first; seen red with the check under the monitor) | exit 0. With a check that hangs, released at the end, each with a time limit: `lockVault` returns meanwhile and the set-up is refused, also after a new unlock; `NO_ANSWER` after the limit, without effect when the check returns; another folder works meanwhile; the fourth is `BUSY`; a switch, rename or close meanwhile sets up nothing. The normal way ends with `SYNCED` and a snapshot in the folder |

## Way back
Door: two-way. No format or stored data changes; nothing calls the new method yet.

## Cleanup
none

## Risks
- Between check and write the folder can change (a link, a mount): as today between two cycles; every cycle opens the exchange folder without following links
  and `requireSyncFolder` only guards against a mistake of the user, not an attacker on this computer.
