Approved: 2027-01-01 (reviewer)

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
- Assumption: a command runs its cycles itself, in the foreground; refuted if two cycles of one vault could then run at
  once. They cannot: the vault's file lock admits one process, and the command has one thread. That holds for `join` too:
  `SwitchableVault.withoutBackgroundSync` gives every vault a `SyncSchedule` that never runs a cycle, and the command runs
  the first one itself, so the other computers' changes are in and this computer's file is out when it returns.
- Assumption: what `SyncCycle` only remembers in memory is lost after each command. So (a) while this computer's own file
  cannot be read, `now` and `leave` say so and go on looking for the 2 minutes after which it may be replaced (a clone
  must be seen first), and (b) `status` never says "synced", only whether anything changed since the last file was made.
- Assumption: `now`, `enable`, `join`, `leave` need a terminal, as the concept says ("writing subcommands"; a
  non-interactive `hatch` never syncs, question 9); refuted by a use the concept names. `status`, `devices`, `conflicts`
  never touch the folder or change the vault, and run without one. Like every unlock that writes, `status` may write this
  computer's own id file, as `GET /api/sync` does.
- Assumption: `enable <folder> [<name>]` takes the sync folder (the vault's folder in it is called like the vault unless
  `<name>` is given), `join <folder>` the vault's own folder, as in the app; help and output say so. The computer's name
  comes from `--label` or is asked for.
- `enable` first says what concept 8.1 asks for (complete encrypted copies, the service keeps old ones, guessing) and then
  asks, unless `--yes`.
- A sync repeats while the cycle has more to take in, at most 16 times; files left out are named and then the result is
  not called up to date. Leftover temporary files are removed first. `enable` for the present folder sets nothing up anew;
  after a split the text names `leave --at-once`, then `enable`.
- Unexpected errors, `SyncSetupException` and `JoinChoiceException` end with exit 1 and a reason, never a stack trace.
- Assumption: `join` uses the vault name of `--vault`, as every command does, and refuses one that exists.

## Changes at a glance
- new `vault/FolderSync.java` (public; on an open `SqliteVault`): `details`, `standing`, `now`, `enable`, `leave`,
  `leaveAtOnce`. It wraps `SyncCycle`, `SwitchableVault`'s order of the set-up (`beginSetUp`, `checkFolder`, `setUpSync`)
  and returns public records, since `SyncCycle.Report` stays package-private.
- new `cli/SyncCli.java`: the subcommands and every text; called by `VaultCli` (`case "sync"`), which keeps the unlock,
  the read-only check, the lock at the end and the exit codes.
- `cli/Commands.java`, `cli/Arguments.java` (`--at-once`, `--file`), `Main.java` (usage; `hatch sync join` runs on a
  `SwitchableVault`, whose `join` makes the vault), docs/cli.md, docs/user-guide.md, DESIGN.md.

## Slices
Every simulated command in a test opens the vault anew and has its own `FolderSync`, as a process has. Each slice's tests are
seen red first (slice 2 by leaving out the step they prove).
| # | Slice (runs on its own) | Check command | expected |
|---|-------------------------|---------------|----------|
| 1 | `status`, `enable`, `now`, `devices`, `conflicts`: two vaults with one folder take over each other's edits, a conflict is listed; refused without a terminal; a problem gives exit 1 and its reason; an own file that stays unread is replaced after 2 minutes, not before; after a failed publish `status` does not claim that all is out | `mvn -B -q test-compile surefire:test@default-test -Dexec.skip=true -Dtest=SyncCliTest` | exit 0 |
| 2 | `leave` and `leave --at-once`, also with the folder gone: the vault stays, the others get the last edit | same | exit 0 |
| 3 | `join`: a new vault from the folder with its entries, and the other vault sees the new computer with its next sync; wrong passphrase, existing name and an empty folder leave no vault; several states ask which one | `… -Dtest=SyncJoinCliTest` | exit 0 |
| 4 | help (docs are read by the reviewer) | `… -Dtest='CommandsTest,MainTest,SyncCliTest,SyncJoinCliTest'` | exit 0 |

## Way back
Door: two-way for the code: revert the commit, and a vault set up by it is the same as one set up in the app. What a user
does with it is not: uploaded copies stay in the service's history and a place in the registry stays taken. Hence the
question before `enable`.

## Cleanup
none

## Risks
- A label, a file name or a verdict comes from other computers: everything printed goes through `Printable`.
- A folder that hangs holds the command: it says what it is doing before it touches the folder, and Ctrl+C ends it. The
  vault is written in transactions, as when the app is killed.
- `leave --at-once` can strand edits: it says so and asks (unless `--yes`).
- A failed `leave` must not read as done: exit 1, and the text names `--at-once`.
