Approved: 2026-12-29 (reviewer)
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
- New `web/BreachFileStore` (synchronized): `settings/breach-file` in the per-user local folder, by the rules of the
  `instances` folder (`InstanceDirectory`, `PrivateFiles.readOwned`): owner-only, written atomically, not read if others
  may write it. Content: strict UTF-8, at most `PrivateFiles.MAX_SIZE` bytes, always an absolute path.
  - remember: `localPath(typed)`, then absolute and normalized, then `localPath` again on that text (a UNC working
    folder). Not encodable as UTF-8: not remembered at all
    (value unchanged, `breachFileSaved` false), so no answer can fail on it. Too long, or the write fails: kept in
    memory until the app stops, and the older file is removed if possible, so that it does not come back.
  - read: any problem (I/O, not private, a link, not UTF-8, not absolute, a network path, any RuntimeException) gives
    null and never fails `GET /api/state`.
  - forget: success only if no file is left (a missing one is fine); otherwise the request fails, the value stays, and
    the dialog shows the error.
- `GET /api/state` gets `breachFile` (absolute path or null) in every state, since create and recover need it. A
  successful `POST /api/health` updates the store before it answers, and the answer carries `breachFile` and
  `breachFileSaved` (false: remembered only until the app stops; the dialog says so).
  New `DELETE /api/health/breach-file` forgets it (needs the unlocked vault, like the other health routes).
- Web: `lib/breachFile.ts` holds the value in memory instead of localStorage, as a small store the passphrase fields
  subscribe to. It is set from every state answer, from the answer of the check and after forgetting. *Check passwords*
  gets "Forget this file". The value of a state request that began before the last check or forget is ignored (a counter). `X-Breach-File` stays as it is; the value now always comes out of valid UTF-8 from the
  server, so building the header can no longer throw before the secret is wiped.
- Mock API. Docs: user guide ("remembered in this browser", twice), API.md (state example and field, health, the leak
  check section, the new endpoint), DESIGN.md 6.2, 9.4 (`settings` folder) and 9.16.
- Call chain before: HealthDialog → localStorage → X-Breach-File. After: POST /api/health → BreachFileStore →
  its answer and GET /api/state → lib/breachFile → X-Breach-File.

## Slices
| # | Slice (runs on its own) | Check command | expected |
|---|-------------------------|---------------|----------|
| 1 | server remembers, reports and forgets the file; survives a new server | `mvn -B -q test -Dtest=BreachFileStoreTest,BreachFileApiTest` | exit 0 |
| 2 | web app uses it, forget button, mock, docs | `npm --prefix web run typecheck && npm --prefix web test` | exit 0 |

Tests of slice 1: a new store reads the value (also with an umlaut, also from a relative input); empty, network-path,
wrong-mode, linked, relative and non-UTF-8 files give null and state still answers 200; a failed forget is an error and
keeps the value; a lone surrogate is not remembered; a path that is too long is reported as not saved but stays in the
state. They use a folder of their own or remove their file.
Tests of slice 2: check with a file, then change the master in the same session: the header is sent; after forgetting it
is not; a failed forget is shown. The assertions of `leakCheck.test.tsx` stay; only its setup moves from localStorage to
the mock's state, and "read again on use" uses a later state answer.

## Way back
Door: two-way. Revert the commit; the left-over file `settings/breach-file` is ignored.

## Cleanup
The localStorage key `hatchlock.breachFile` and its listeners.

## Risks
- State requests are frequent and the heap never shrinks: the file is read once per server and then cached.
- Two instances (two vault folders) share the file, and each reads it once: a change in one reaches the other at its
  next start. Documented in DESIGN.md.
- A second tab learns a change with its next state answer (on focus of the vault screen); the create and recover
  screens only verify the instance on focus.
- A stale path after the file moved: the request goes on, the app says that the check was skipped (as today), and the
  user can now forget the file.
