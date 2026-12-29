Approved: 2026-12-29 (reviewer)

# Plan: only the merged file goes to the trash folder

## Task
After a conflict copy was merged, the app offers to move the file to `.trash/`. A sync service can
replace the file between the merge and that click: the file moved would then hold changes nobody
merged. Also, a `-journal` file next to a copy is refused with a text for vaults ("open and unlock it
once"), which the app cannot do with a copy.

## Class
risky — it decides whether a file with stored user data is moved.

## Baseline
`mvn -q test-compile` exit 0. `mvn verify` exit 1: 8 tests need IPv6, one needs a user other than root
(`RecoveryCodeVaultTest`); none of them touched here.

## Assumptions
- Assumption: only the web app calls `/api/vault/merge*`, and it ships in the same jar, so a new required
  field breaks nobody; refuted if docs/API.md promises compatibility for other clients.

## Changes at a glance
- `VaultFileHash` (new, package-private in `vault`): SHA-256 of a file, streamed through one buffer.
- `SqliteVault.mergeCopy`: hashes the file **before** it is copied for the merge. A replacement during the
  merge then gives another hash later, so any doubt refuses the move. `MergeOutcome.file` (64 hex digits).
- `POST /api/vault/merge` answers `sha256`; `POST /api/vault/merge/trash` requires it (`400 VALUE_REQUIRED`,
  `what: "sha256"`).
- `VaultDirectory.trashConflictCopy(copy, sha256)`: compares under the lock, right before the move; another hash:
  `409 COPY_CHANGED` (`file`), nothing moved. A journal next to the copy: `409 COPY_UNFINISHED` (`file`); that of a
  real vault under another name stays `UNFINISHED_TRANSACTION`. A file above the 128 MiB a merge reads is
  `COPY_CHANGED` without being hashed; `mergeCopy` hashes after its own size check. File key, size and time are
  taken before the hashing and compared after it, right before the move.
- `/merge/trash` gets its own request record.
- Web app: passes the hash on; texts for both codes and the `VALUE_REQUIRED` variant (en, de); `COPY_CHANGED` says to merge
  the file again; mock server; API.md, DESIGN 9.21.

## Slices
One slice: the message codes must reach docs/API.md, the server and the web app in one commit, since tests on both
sides compare the lists.

| # | Slice | Check command | expected |
|---|-------|---------------|----------|
| 1 | server, API docs, web app, mock | `mvn -B -q -DskipFrontend -Dtest=RestoreAndConflictCopiesTest,MergeCopyTest,MergeApiTest,CodeTest,MessageCodesApiTest test && npm --prefix web run typecheck && npm --prefix web test` | exit 0 |

Written first and red before the change:
- a. copy replaced after the merge: `409 COPY_CHANGED`, the file stays, nothing in `.trash/` (directory and API)
- b. same bytes, new time stamp: moved
- c. `sha256` missing: `400 VALUE_REQUIRED`, `what: "sha256"`; `/merge` still refuses an unknown `sha256` field
- d. the merge gives the hash also when `changed` is false
- e. journal next to the copy: `COPY_UNFINISHED`; journal of the vault the file really is: `UNFINISHED_TRANSACTION`
  (the vault's journal is checked first: where case is ignored, both have one journal)
- f. web: the hash of the merge is sent, and the text of `COPY_CHANGED` is shown
- The test that the open vault is never moved sends that file's real hash, so the guard refuses it, not the missing field.

## Way back
Door: two-way — revert the commit; no stored data changes.

## Cleanup
`PLAN.md` goes before the pull request.

## Risks
A replacement in the instant between the last comparison and the rename is not noticed; the file then lies in
`.trash/`, nothing is deleted. A service that only touches the file (time stamps) changes no byte and
does not block the move.

## Not in this change
Merging a copy that has a journal is still refused with an uncoded English text written for the command line.
