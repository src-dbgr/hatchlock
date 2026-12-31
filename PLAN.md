Approved: 2026-12-31 (reviewer)
# Plan: Do not overwrite a field that was changed elsewhere meanwhile

## Task
#185 made an edit of an entry's content carry the state it began with (`was`); the server answers
`409 ENTRY_CHANGED` if that was changed meanwhile. Single fields get the same protection: an open dialog must not
silently overwrite, remove or reorder what another tab (soon also a background merge) changed.

## Class
risky — concurrent changes to stored user data.

## Baseline
`mvn -B -Dtest='FieldsApiTest,FieldsTest' test` (its lifecycle also runs all web tests): exit 0, 30 Java tests.
Known on this machine only: 8 IPv6 tests of `InstanceFileTest` / `LocalhostServerTest` fail in a full `verify`.

## What is lost today, and the rule (only if the request has `was`; compared in the same synchronized step as the write)
| Operation | Lost today | 409 if |
|---|---|---|
| update | label, kind, role, value set elsewhere; a new secret value, deleted for good | the field is gone, or kind, label, role or value differ from `was`; also `secretId`, if the request replaces or drops the secret (a rename keeps it) |
| remove | a value set since the question was shown | any of these differ. Already gone: `200`, nothing written |
| reorder | an order set elsewhere (a field added or removed meanwhile is refused already, as `400`/`404`) | the ids in their order differ from `was` |
| add | nothing: it appends; a role that is taken is refused already | unchanged, no `was` |

`was` is exactly `{ kind, label, role, value, secretId }`, picked in `client.ts` (no `hint`); for reorder the list of ids.
"Already gone: 200" only after the checks of every write (unlocked, writable, entry editable); a missing entry stays 404.
As in #185, a state that is already the requested one is no conflict (a repeated request). A newly typed secret is
never compared with the stored one: with re-prompt, 200 or 409 would tell whether a guess is right. Such a repeat (its first answer lost) gets 409; `docs/API.md` says so.

**State of a secret:** `EntryDetails.fields[]` gets `secretId`, the id of the field's secret record (`null` for text
and date). It exists already, and a changed value always gets a new one (docs/vault-format-7.md 10). It is random, or in
a conflict copy derived with a key from the copy's id and the old id, never from the value: it tells *that* a value
changed, nothing about it. It is never added to a type of the browser bridge. Not the entry's `rev`: it also counts unrelated changes, and a merge
takes over the winner's `rev` (folder-sync.md 5.3), so equal `rev` can mean other content. Not `hint`: derived.

## Assumptions
- `DELETE` may carry an optional JSON body `{ "was": … }` (not the query: it can hold a text value). "No body" is decided
  as `Http.mayHaveBody` does, chunked included; then as today. Refuted if a test through real HTTP loses the body.
- No CLI change: `hatch` holds the vault lock while it asks, so nobody else writes. Refuted if it can run without it.

## Changes at a glance
- Java: `EntryField` (+`secretId`), `VaultService` / `SqliteVault` / `SwitchableVault` (overloads of `updateField`,
  `removeField`, `reorderFields` with the check, like `editEntry`), `ApiHandler` (`FieldDto`; an own request type for
  update, so that adding a field or an entry still refuses `was`). No new code, no change of the file format.
- Web: `types.ts`, `client.ts` (`was` required, as in #185), `FieldsDialog.tsx`, `KindEntryForms.tsx`, `Vault.tsx`,
  `mock/vault.ts`, `mock/server.ts`. Texts: those of #185. Docs: `docs/API.md`.
- FieldsDialog on 409: `SubmitProblem` as in the other forms: what was typed stays, Copy buttons (a hidden value, also one
  that "Show and convert" put into a text field, as a secret), the list is loaded again. The open form keeps the `was` it
  began with: a second click is refused again, only opening the entry again gives the new state.
- Secret note checkbox (`KindEntryForms`): for a field this form wrote, `was` is the field as its own last
  `addField` / `updateField` answered it: `added` holds the field, not only its id. Never from the answer to a content edit
  or a later fetch, which can carry another tab's newer secret. Unmarking a note that was secret before takes `was` from
  details fetched *before* it reads the text. Marking again refuses before its first write if the secret is another one.

## Slices
| # | Slice (runs on its own) | Check command | expected |
|---|---|---|---|
| 1 | Server: update, incl. hidden, one-time code, change of kind, re-prompt, no `was`; API.md | `mvn -B -DskipFrontend -Dtest=FieldsApiTest,FieldsTest test` | exit 0 |
| 2 | Server: remove and reorder; API.md | the same | exit 0 |
| 3 | Page: signatures in `client.ts` with all callers, `FieldsDialog`, `KindEntryForms`, mock (`DELETE` reads its body) | `cd web && npm run typecheck && npx vitest run src/test/details.test.tsx` | exit 0 |

Tests of slice 3, among others: (a) 409, the same button again: 409, the other value is still there; (b) tab A marks a note
secret and fails when it empties the notes, tab B sets another secret, A saves again: B's secret stays; (c) the same, but A
unmarks before it saves again.
Each test is seen red first. At the end the targeted commands again; full `verify` is the CI's.

## Way back
Door: two-way — revert; nothing stored changes.

## Cleanup
none (`PLAN.md` is removed before merging if the repository does not keep it).

## Risks
- A false refusal hinders the page's own next save: tests do several changes in one dialog, and a retry after half a save.
- `secretId` or a typed secret reaches a log or an error: the 409 carries the title only; a test checks the answer.
- `add` needs no `was`: it replaces nothing (the PR says so).
- Not covered: the value of a field of a later kind (the API hides it), so its removal notices only label, kind, role
  and `secretId`.
