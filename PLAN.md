# Plan: what this computer remembers of folder sync

## Task
Next building block of folder sync (docs/concepts/folder-sync.md 3.1, 3.3, 3.5 step 2): the local
sync configuration, the high-water file, the sequence numbers and the rule when this computer takes a
new device id. Nothing sets sync up yet, so nothing visible changes.

## Class
risky — a device counter or sequence number used twice loses an edit in a later merge; user data.

## Baseline
`mvn -B -q test-compile` exit 0, `mvn -B -q verify` exit 1. The failures: 8 tests need IPv6, which this machine lacks (CI has it).

## Assumptions
- A vault without folder sync keeps today's `sync/<sha256>.json` byte for byte, and gets no `.hw` file;
  refuted if `MergeCopyTest` needs a change.
- An older version that reads a configuration with folder sync does not understand it and takes a new
  id (safe); it then writes one without folder sync. Refuted if the 2.4.1 pattern matches the new text.

## Changes at a glance
- new `sync/FolderSetup` (pure): vault mark (hash of the sync id), sync folder, exchange name, epoch, the
  last 16 publishes, own ids to retire, `basis` (see below)
- new `sync/HighWater` (pure): device, epoch, sequence number, manifest generation; text with a checksum
- new `sync/LiveState` (pure): of the open vault: sync id, epoch, publisher block, generation
- new `vault/BackupExclusion`: the Time Machine attribute (`setxattr`), nothing on other systems
- new `sync/LocalRecord` (pure): counters plus the optional setup; text form; decides whether the
  device id may still be used; the next sequence number
- `vault/DeviceIdentity`: reads and writes both files, order as below; `SqliteVault` passes the live
  state in and reports each commit
- concept 3.3 and DESIGN 9.21 updated

Rules, only for a vault with folder sync set up:
1. New id if the `.hw` file is missing or damaged, names another id, has a larger generation than the
   vault or (same epoch) a larger sequence number than the vault holds for this id, or if the
   configuration does; or if the vault's `sync.pub.dev` is not
   this id. After a new id the vault still names the old one until the next publish: that one name
   (`basis`) is accepted. Today's exact comparison of the counters stays, with or without folder sync.
2. A setup whose vault mark is not the vault's is dropped (another vault took the name).
3. With a new id: folder and exchange name stay, publishes are cleared, the old id is kept in the list to
   retire if it published or the vault names it. A publisher that was never this computer's is not.
4. Counters: configuration on disk before the commit (as today). `.hw`: only after the commit.
   If the configuration cannot be written: delete `.hw` instead of the configuration (which would forget
   the folder); no `.hw` is written again before the configuration is up to date.
5. A publish records number and ident in the configuration, then in `.hw`, both with fsync, before it
   returns; if either fails it throws and nothing may be published. The number is one above the largest of
   vault, configuration and `.hw` in the current epoch, never above 2^53 − 1.
6. macOS: the `.hw` file carries the Time Machine exclusion before it gets its name.

Not in this change: turning sync on, the cycle, `sync/<sha256>.idx`, files following a renamed vault (such
a vault takes a new id, as today).

The comparison happens before the first commit after an unlock of any kind, also of a setting (today: before
the first edit of an entry), so that such a commit cannot raise the generation of a restored vault first. So the
configuration file is created at that commit too, for every vault, as DESIGN 9.21 already says.

## Slices
| # | Slice (runs on its own) | Check command | expected |
|---|-------------------------|---------------|----------|
| 1 | Text forms and rules (pure), with today's text unchanged | `mise x -- mvn -B -q test -Dtest=LocalRecordTest` | exit 0 |
| 2 | Files, order of writes, failures, wired into every vault commit | `mise x -- mvn -B -q test -Dtest='DeviceIdentityTest,MergeCopyTest'` | exit 0 |

## Way back
Door: two-way — nothing creates a setup yet, so no file in the new form exists; reverting is enough.

## Cleanup
This file, before the merge.

## Risks
- The id of a vault without folder sync changes more often than today: `MergeCopyTest` unchanged and green.
- A write lost between the two files: tests stop after each step and check that no number comes back.
- `.hw` in a backup: checked on macOS in CI with `tmutil isexcluded`.
