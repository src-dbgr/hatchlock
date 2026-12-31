Approved: 2026-12-31 (reviewer)
# Plan: the folder sync in the web app

## Task
The API of the folder sync is complete, but no page uses it. The web app gets what the user needs for it (concept folder-sync 8, 9.1, 9.3):
set up, see how it goes, sync now, stop; decide on unlock methods of other computers; add a synced vault to this computer. No change of the server.

## Class
risky — the page decides which unlock methods open the vault, and types master passphrases into them.

## Baseline
See the branch note: `check` exit 0; `full-verify` fails here only for the missing IPv6 (`InstanceFileTest`, `LocalhostServerTest`), sometimes `ScryptTest` (memory).

## Assumptions
- Assumption: a dialog behind a button in the header, beside Security and Browsers, fits better than a page of its own; refuted if it gets crowded on a phone.
- Assumption: *No* needs no button (the change goes on waiting). The dialog says what to do if it was not the user, in this order, since a re-key is
  refused while syncing: stop syncing on all computers, then re-key.

## Changes at a glance
- New `components/SyncDialog.tsx`: views set up, status, stop, decide; `useHeldSlots` (asks once and when `slotNews` changes), a banner above the list.
- New `components/JoinVaultDialog.tsx`, opened from the vault menu, locked or unlocked.
- `Unlock`: says that a new master passphrase waits, and offers its key file without demanding it. `App`: says once that it applies now.
- `api/client.ts`, `api/types.ts`, texts `i18n/{en,de}/sync.ts`, mock (`MOCK_SYNC=demo`), styles; `docs/user-guide.md`, `DESIGN.md`, `web/README.md`.

## Rules
- `dropsKeyFile` is always said before a take-over. A conflict offers both sides. Names from other computers are shown as plain, cut text.
- Passphrases stay in uncontrolled inputs, are cleared once used or wrong (they stay only while the same form asks for
  something else, e.g. another folder or a choice between states), and are never in React state; frames are wiped by the client.
- While a join runs, a modal dialog keeps the user out of the present vault. Only `JOINED`, `NONE` or the error that ended the join ends the wait. No
  answer (network) or 429 says nothing: it stays and asks again. After a `POST` without an answer the join is asked for (`GET /api/sync/join`).
- A folder that never answers must not trap the user: *Cancel* uses the app's own lock, which hides the vault at once and retries until it is
  confirmed; a lock ends the join.
- At its start the page asks once for a running join and shows the same waiting dialog (a reload in between).
- `GET /api/sync`: once when the dialog opens and once after a set-up or a stop.
- A join is never repeated by itself after a choice: the user picks a state, whose `epoch` and `file` are sent.

## Not in this change
- The server has no endpoint for them yet: the notice of a new computer (5.8, 9.3; until then the dialog lists the computers with their date), *Remove
  device*, the state per computer, *Recent changes*. They stay on the list for the sync.
- Moving the sync to another folder: stop and set up again, which takes another of the 32 places; rare.

## Slices
| # | Slice | Check command | expected |
|---|---|---|---|
| 1 | Set up, status, stop, decide, lock screen | `npm --prefix web test -- syncDialog` | exit 0 |
| 2 | Add a synced vault | `npm --prefix web test -- joinVault` | exit 0 |
| 3 | Docs; every web test, types | `! grep -q "no page for the sync yet" DESIGN.md`, `npm --prefix web run typecheck`, `npm --prefix web test` | exit 0 |

Both test files are new; they include axe checks and German, and for the join: a lost answer to the `POST` and a 429 to a poll keep the dialog; a refused lock
after *Cancel* does not show the vault; a reload waits again; for the sync: the number of `GET /api/sync` after a set-up and a stop.

## Way back
Door: two-way — revert the commit; the server and the files stay as they are.

## Cleanup
"no page for the sync yet" in DESIGN.md.

## Risks
- The user confirms a change that is not theirs: "Was this you?", the computer and time, and what to do if not, stand above the field.
- A passphrase typed into the wrong vault during a join: the dialog stays modal until the outcome is known. Accepted: a second
  tab that was open already learns of the new vault only with its next look at the state; what it sends meanwhile goes to the vault that is open then.
