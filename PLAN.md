# Plan: remember the Pwned Passwords file across starts

## Task
The path of the Pwned Passwords file that *Check passwords* remembers is kept in the browser's localStorage. That
storage belongs to the page's origin, and the app gets a new port at every start, so the path is gone after a restart
and new master and export passphrases are no longer checked. The user guide says the path is remembered. Remember it on
this computer, independent of the port, and let the user forget it.

## Class
risky: it writes a new file for the user (stored user data) and concerns a security check.

## Baseline
`mvn -B -q test-compile` exit 0; `mvn -B -q verify` in the note (tests that need IPv6 fail on this machine).

## Assumptions
- Assumption: the path is no secret (it was in localStorage in the clear); refuted if SECURITY.md or DESIGN.md says so.
- Assumption: no migration from localStorage: the value never outlived the running app; refuted if the port is stable.

## Changes at a glance
- New `web/BreachFileStore`: reads and writes `settings/breach-file` in the per-user local folder, by the rules of the
  `instances` folder (`InstanceDirectory`, `PrivateFiles`): owner-only, atomic, not read if others may write it. A
  failure to read or write never fails a request; the path is then remembered only while the app runs.
- `GET /api/state` gets `breachFile` (absolute path or null); a successful `POST /api/health` remembers its file;
  new `DELETE /api/health/breach-file` forgets it. A path is checked with `BreachList.localPath` when read, so a
  network path is never handed out.
- Web: `lib/breachFile.ts` holds the value of the last state in memory instead of localStorage; *Check passwords* gets
  "Forget this file". `X-Breach-File` stays as it is; building it can no longer throw before the secret is wiped.
- Mock API, API.md, DESIGN.md, user guide.
- Call chain before: HealthDialog → localStorage → X-Breach-File. After: POST /api/health → BreachFileStore →
  GET /api/state → lib/breachFile → X-Breach-File.

## Slices
| # | Slice (runs on its own) | Check command | expected |
|---|-------------------------|---------------|----------|
| 1 | server remembers, reports and forgets the file; survives a new server | `mvn -B -q test -Dtest=BreachFileStoreTest,BreachFileApiTest` | exit 0 |
| 2 | web app uses it, forget button, mock, docs | `npm --prefix web run typecheck && npm --prefix web test -- src/test/leakCheck.test.tsx src/test/health.test.tsx` | exit 0 |

## Way back
Door: two-way. Revert the commit; the left-over file `settings/breach-file` is ignored.

## Cleanup
The localStorage key `hatchlock.breachFile` and its listeners.

## Risks
- State requests are frequent and the heap never shrinks: the file is read once per server and then cached.
- A stale path after the file moved: the request goes on, the app says that the check was skipped (as today), and the
  user can now forget the file.
