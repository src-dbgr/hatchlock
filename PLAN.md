Approved: 2027-01-02 (reviewer)
# Plan: decide about another computer's re-key in the web app

## Task
A synced vault that another computer re-keyed pauses here (folder-sync 7.2). The API can look at that re-key, take it over, or keep this
computer's own one (`docs/API.md`, `/api/sync/rekey/…`). Give the web app the dialog for it. The refusal to re-key a synced vault stays; the
command line and that refusal are a later step.

## Class
risky: security (the vault gets another key; a forged file must not be taken for a re-key) and stored user data. UI only: no server change.

## Baseline
`mvn -B -q test-compile` exit 0. Full verify fails here only in the tests that need IPv6 (4 in `InstanceFileTest`, 4 in `LocalhostServerTest`).

## Assumptions
- One way in for all files that pause, since the server finds the right one; the name of a file can always be given (optional field).
- A page that is loaded anew may show the vault while a take-over still runs. Unlike a join, nothing that is typed meanwhile gets lost: the
  take-over reads the vault when it writes. The outcome is told all the same (6).

## Changes at a glance
- new `web/src/components/OtherRekeyView.tsx`; changed `SyncDialog.tsx` (way in, new view), `JoinVaultDialog.tsx` (its poll loop becomes generic),
  `App.tsx` / `context.ts` / `Unlock.tsx` (a decision outlives its dialog: `trackRekey`), new `lib/rekeyRecord.ts`, `lib/slowRequest.ts`, `Vault.tsx` (list reloads after a take-over), `api/client.ts`, `api/types.ts`,
  `api/serverMessages.ts` (`SYNC_SETUP_REFUSED.REMOVED` had no text), `i18n/{en,de}/{sync,server}.ts`, `mock/server.ts`, `mock/plugin.ts` (`MOCK_SYNC=rekeyed`)
- new `web/src/test/otherRekey.test.tsx`; `docs/user-guide.md`

## Behaviour
1. **Way in.** In the section "Was this vault re-keyed on another computer?": *Look at the re-keyed vault…*, beside *Ignore…* of each file. Also while
   nothing pauses, if a file of a known computer or any other one has another key (the user may have decided against that re-key before). Not for a read-only vault, nor once this computer was removed or is leaving.
2. **Form.** The master passphrase **chosen at the re-key**, its key file (optional), this vault's own key file if it has one that was not given at the
   start, and optionally a file's name (needed for a re-key that was given up, and after `NAME_A_FILE` / `NOT_ALL_TRIED`).
3. **What was found.** Says first that all of this is what the file says about itself. Computer, time, time of the re-key, unlock methods; how many entries
   are added, added as a copy, come back; that the vault's master passphrase, recovery code and unlock methods become those of the
   re-key and this computer's open it no more. Warnings, each only if it applies: `concurrent`, `givenUp`, `formerUnknown`, `fromRemoved`, `thisComputerRemoved`,
   `unopened` / `unread` / `tooMany`, `earlier` (with the names).
4. **Decision.** With `concurrent` or `givenUp` the user picks *take over* or *keep this computer's*; neither is preset. Otherwise only the take-over
   is offered. `formerUnknown`: both need a tick, cleared with every preview, that the passphrase is really the one chosen at the re-key. Both need the
   master passphrase of this computer. The passphrase of the re-key stays in the hidden form and is sent again. Keeping says that the other computer has to
   take this one over, and that a real re-key with the same mark is given up too.
5. **Errors.** `of: "rekey"` belongs to the passphrase or key file of the re-key and leads back to the form; without it, to the re-entry.
   `ANOTHER_SNAPSHOT`, `GONE`, `CHANGED_MEANWHILE` and any other refusal of the re-key lead back to the form with the text; what was shown is forgotten. Nothing is ever sent
   again without a click. `MERGE_REFUSED` with a `title` names the entry and the way out (delete it for good; export it before), instead of the text about
   conflict copies. A wrong re-entry empties only its own field.
6. **Slow requests** (`202`): asked for every 2 s like a join; the dialog cannot be closed, the way out is *Cancel and lock*. For a take-over the hint
   says that a lock does not end it once the vault is being written.
   A decision is tracked by the app, not by the dialog: if that goes (a lock by anybody, a reload of the page), the app goes on asking. For that the vault's name and the
   job id (no secret) are in `sessionStorage` from the request until the outcome was told. Outcomes:
   - `TAKEN` with details: the summary (7), also after a reload of the page.
   - `TAKEN` without (the app locked itself or was locked; also as the first answer): a notice of its own on the lock screen, beside any other, until that vault is
     unlocked: only the master passphrase chosen at the re-key opens it.
   - no answer to the decision, a reload before its job id was known, or `404` (another tab started another one, the app was started anew): unknown. The same place says
     that it may have been taken over, and to use the passphrase of the re-key if the former one does not open the vault.
   - `KEPT`: a message. `VAULT_STATE`: a message that nothing was changed.
7. **Afterwards.** A page that stays until it is closed, not a toast: which entries were added, are second versions, came back (with their titles), how many
   were not added, which unlock methods are gone, files left out. With `rotationList` the way is the rotation list; without it, that
   the passwords of the listed entries have to be changed, and that this list is shown only now: note it down. Destroy the old recovery sheet; use the new passphrase from now on.
   The list of entries, the state and the sync details load again.

Names from files go through `printable` and `<bdi>`. Secrets: key file bytes and frames are zeroed after each request; the inputs are emptied after an outcome, a wrong
passphrase, or when the dialog closes.

## Slices
| # | Slice | Check command | expected |
|---|-------|---------------|----------|
| 1 | Look: way in, form, preview, errors, slow preview | `npm --prefix web test -- otherRekey -t "looking at"` (fails without the tests: the file is missing) | exit 0 |
| 2 | Decide: take, keep, doubts, errors, lock during a write, lost answer, summary | `npm --prefix web test -- otherRekey` | exit 0 |
| 3 | Texts of the old way out, user guide, mock preview, a11y of every view in both languages | `npm --prefix web run typecheck && npm --prefix web test` | exit 0 |

## Way back
Two-way door: revert the commit. What a user took over stays valid; the API was there before.

## Cleanup
The text "stop syncing here, add the synced vault anew, carry changes over by hand" goes, since the dialog replaces it.

## Risks
- A user takes a forged file over. The server refuses former passphrases; the dialog asks for the passphrase chosen at the re-key, tells every doubt, and presets nothing.
- The user does not learn that the key changed (lock during the write): covered by 6 and its tests.
