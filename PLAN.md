# Plan: `hatch sync` on the command line

## Task
Concept folder-sync 9.4: the folder sync that the web app offers, from the terminal: `hatch sync status`, `now`,
`enable <folder>`, `join <folder>`, `leave`, `devices` and `conflicts`. Not part of it: `devices remove` (concept 7.4),
which needs a merge rule of its own in the app as well, and deciding over unlock methods and new computers, which stays
in the app; the commands say how many wait.

## Class
risky: it writes stored user data (registry, merge, snapshot) and the local sync set-up. No new rule of the sync itself:
the commands call what the web app calls.

## Baseline
See `ar report`. On this machine (no IPv6) 8 tests of `InstanceFileTest` and `LocalhostServerTest` fail before the change.

## Assumptions
- Assumption: a command runs its cycles itself, in the foreground, without `SyncSchedule`; refuted if two cycles of one
  vault could then run at once. They cannot: the vault's file lock admits one process, and the command has one thread.
- Assumption: `now`, `enable`, `join`, `leave` need a terminal, as the concept says ("writing subcommands"; a
  non-interactive `hatch` never syncs, question 9); refuted by a use the concept names. `status`, `devices`, `conflicts`
  never touch the folder and run without one.
- Assumption: `join` uses the vault name of `--vault`, as every command does, and refuses one that exists.

## Changes at a glance
- new `vault/FolderSync.java` (public; on an open `SqliteVault`): `details`, `waiting`, `now`, `enable`, `leave`,
  `leaveAtOnce`. It wraps `SyncCycle`, `SwitchableVault`'s order of the set-up (`beginSetUp`, `checkFolder`, `setUpSync`)
  and returns public records, since `SyncCycle.Report` stays package-private.
- new `cli/SyncCli.java`: the subcommands and every text; called by `VaultCli` (`case "sync"`), which keeps the unlock,
  the read-only check, the lock at the end and the exit codes.
- `cli/Commands.java`, `cli/Arguments.java` (`--at-once`, `--file`), `Main.java` (usage; `hatch sync join` runs on a
  `SwitchableVault`, whose `join` makes the vault), docs/cli.md, docs/user-guide.md, DESIGN.md.

## Slices
| # | Slice (runs on its own) | Check command | expected |
|---|-------------------------|---------------|----------|
| 1 | `status`, `enable`, `now`, `devices`, `conflicts`: two vaults with one folder take over each other's edits, a conflict is listed; refused without a terminal; a problem gives exit 1 and its reason | `mvn -B -q test-compile surefire:test@default-test -Dexec.skip=true -Dtest=SyncCliTest` | exit 0 |
| 2 | `leave` and `leave --at-once`, also with the folder gone: the vault stays, the others get the last edit | same | exit 0 |
| 3 | `join`: a new vault from the folder with its entries; wrong passphrase, existing name and an empty folder leave no vault; several states ask which one | `… -Dtest=SyncJoinCliTest` | exit 0 |
| 4 | help, docs | `… -Dtest='CommandsTest,MainTest,SyncCliTest,SyncJoinCliTest'` | exit 0 |

## Way back
Door: two-way. Revert the commit: the commands go, a vault set up by them is the same as one set up in the app.

## Cleanup
none

## Risks
- A label, a file name or a verdict comes from other computers: everything printed goes through `Printable`.
- A folder that hangs holds the command: it says what it is doing before it touches the folder, and Ctrl+C ends it. The
  vault is written in transactions, as when the app is killed.
- `leave --at-once` can strand edits: it says so and asks (unless `--yes`).
- A failed `leave` must not read as done: exit 1, and the text names `--at-once`.
