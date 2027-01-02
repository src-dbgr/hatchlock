Approved: 2027-01-02 (reviewer)
# Plan: another computer's re-key over the API (folder sync 7.2, 7.3)

## Task
The web app can look at the re-key of another computer, take it over, or keep this computer's own one. The engine exists (`SyncCatchUp`: `preview`,
`take`, `keepOwn`); this change only makes it reachable for the page. Texts, dialog, `hatch sync` and lifting `REKEY_WHILE_SYNCING`
are later changes, so until then no vault of a user gets into this state.

## Class
risky: security (which key the vault ends up under), stored user data, concurrency (a lock during a slow request).

## Baseline
see `ar report`; the 8 tests that need IPv6 fail on this machine.

## Design
Endpoints with secret frames (empty key file fields mean the one given with `--keyfile`, as elsewhere):
- `POST /api/sync/rekey/preview`: file name or empty, key file of the other master, key file of this vault's master, the other master passphrase.
  → `FOUND` with the preview and an `id`. `POST …/keep`: the same with the `id` in the place of the file. → `KEPT`.
- `POST …/take`: a re-entry with this vault's present master first, since the vault gets another key as by a re-key; the `id`; the other key file and master. → `TAKEN`.
  The re-entry is checked before the job starts; a wrong passphrase of the other computer is told apart by `of: "rekey"`.
- `GET …/<job>`: what became of it: `RUNNING`, or the same answer or error as the request. Any job but the last: `404`, so two tabs never mix. No activity.

**What the user said yes to.** The server keeps the last preview's `Shown` under a random id, never the page. It is bound to the `Moment` (locks and
visits) of its request, read before anything waits, and dropped when a new preview starts and after a `take` or `keep`. Else `SYNC_REKEY_REFUSED`, `GONE`.

**Sessions.** `SwitchableVault.rekeyed(asked)` requires under the monitor that the moment is still the same and that the vault syncs (`SYNC_OFF`), and captures the vault,
its schedule and its sync token. `SyncCatchUp` starts only with that token, so a lock and unlock or another vault between request and
start ends it. An outcome is told only while the moment is the same, else `409 VAULT_STATE`.

**A committed take is never an error.** `syncNow` of the captured schedule cannot throw. If the engine cannot go on after the commit (`TakenOverException`, new), or a lock
followed, the answer is a bare `TAKEN` without names: from then on another passphrase opens the vault. After the next unlock it is gone.

**Slow.** The folder may hang and up to 13 Argon2id runs may follow. So each runs as a job like a join (`JoinJob`, made generic and renamed
`SlowJob`): the request waits at most 15 s, then `202 RUNNING`. One at a time (`SYNC_REKEY_RUNNING`), asked before a key file is read; a folder that never answers
blocks it until the app restarts, which the docs say. The job owns and wipes the secrets. No monitor is held while the folder is read.

**Errors.** `CatchUpRefusedException` → `409 SYNC_REKEY_REFUSED` with `problem`, `file`, `partly`. What a join passes on is passed on, the rest is a `500`.

## Changes at a glance
- `web/SlowJob.java` (from `JoinJob.java`), `web/ApiHandler.java`, `message/Code.java` (+2)
- `vault/SwitchableVault.java`: `previewRekey`, `takeOverRekey`, `keepOwnRekey`, `rekeyed`, `verifyForTakeOver`; `SyncCatchUp` with a token; `TakenOverException`
- `web/src/i18n/{de,en}/server.ts` (texts of the two codes), `docs/API.md`
- tests: `web/SyncRekeyApiTest` (new), test helper in `TestVaults`

## Slices
| # | Slice | Check command | expected |
|---|-------|---------------|----------|
| 1 | Preview, take, keep; refusals; ids; lock; slow folder | `mvn -B -q test-compile surefire:test@default-test -Dexec.skip=true -Dtest='SyncRekeyApiTest,SyncJoinApiTest,SyncApiTest,MessageCodesApiTest,CodeTest'` | exit 0 |
| 2 | Texts of the codes in the web app | `npm --prefix web run check` or the web tests of Maven | exit 0 |

## Way back
Door: two-way: revert the commit.

## Cleanup
none

## Risks
- A lock that waits for a job: test with a derivation that blocks, as for the join.
- A lock and an unlock in between; another vault; a lock right after the commit: a test each.
- A page that confirms something else than what it showed: ids, tests with an old id and after a lock.
