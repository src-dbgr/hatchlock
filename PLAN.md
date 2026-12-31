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

As in #185, a state that is already the requested one is no conflict (a repeated request). A newly typed secret is
never compared with the stored one: with re-prompt, 200 or 409 would tell whether a guess is right. Such a repeat gets 409.

**State of a secret:** `EntryDetails.fields[]` gets `secretId`, the id of the field's secret record (`null` for text
and date). It exists already, is random, and a changed value always gets a new one (docs/vault-format-7.md 10), so it
tells *that* a value changed, nothing about it. Not the entry's `rev`: it also counts unrelated changes, and a merge
takes over the winner's `rev` (folder-sync.md 5.3), so equal `rev` can mean other content. Not `hint`: derived.

## Assumptions
- `DELETE` may carry an optional JSON body `{ "was": Field }` (not the query: it can hold a text value); no body works
  as today. Refuted if the server or the mock drops such a body.
- No CLI change: `hatch` holds the vault lock while it asks, so nobody else writes. Refuted if it can run without it.

## Changes at a glance
- Java: `EntryField` (+`secretId`), `VaultService` / `SqliteVault` / `SwitchableVault` (overloads of `updateField`,
  `removeField`, `reorderFields` with the check, like `editEntry`), `ApiHandler` (`FieldDto`, `was` in the requests;
  creating entries does not accept it). No new code, no change of the file format.
- Web: `types.ts`, `client.ts` (`was` required, as in #185), `FieldsDialog.tsx`, `KindEntryForms.tsx`, `Vault.tsx`,
  `mock/vault.ts`, `mock/server.ts`. Texts: those of #185. Docs: `docs/API.md`.
- FieldsDialog on 409: `SubmitProblem` as in the other forms: what was typed stays, Copy buttons (the hidden value as a
  secret), the list is loaded again; remove and reorder show the same message.
- Secret note checkbox: unmarking takes `was` from details fetched *before* it reads the text, never from the answer
  to its own content edit (that could already hold a newer secret). Both failure states keep the text, as today.

## Slices
| # | Slice (runs on its own) | Check command | expected |
|---|---|---|---|
| 1 | Server: update, incl. hidden, one-time code, change of kind, re-prompt, no `was`; API.md | `mvn -B -DskipFrontend -Dtest=FieldsApiTest,FieldsTest test` | exit 0 |
| 2 | Server: remove and reorder; API.md | the same | exit 0 |
| 3 | Page: FieldsDialog sends `was` and shows the refusal; mock | `cd web && npm run typecheck && npx vitest run src/test/details.test.tsx` | exit 0 |
| 4 | Page: marking and unmarking a secret note | the same | exit 0 |

Each test is seen red first. At the end the targeted commands again; full `verify` is the CI's.

## Way back
Door: two-way — revert; nothing stored changes.

## Cleanup
none (`PLAN.md` is removed before merging if the repository does not keep it).

## Risks
- A false refusal hinders the page's own next save: tests do several changes in one dialog, and a retry after half a save.
- `secretId` or a typed secret reaches a log or an error: the 409 carries the title only; a test checks the answer.
- Not covered: the value of a field of a later kind (the API hides it), so its removal notices only label, kind, role
  and `secretId`.
