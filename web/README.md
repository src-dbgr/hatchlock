# Web frontend

React + TypeScript + Vite. Built to static files in `web/dist`, served by the Java
backend from `/`. Follows `docs/API.md` (token bootstrap, headers, CSP).

```sh
mise x -- npm ci --ignore-scripts
mise x -- npm run dev     # dev server with in-memory mock API
mise x -- npm run build   # typecheck + vite build -> dist/
mise x -- npm test        # vitest unit tests
```

## Translations

All user-visible text lives in `src/i18n/en/*.ts` (English, the source) and `src/i18n/de/*.ts`
(German, Swiss spelling: "ss", formal "Sie"). Components call `const { t } = useI18n()` and
`t("namespace.key", { name })`; a key missing in a language or a wrong placeholder is a type error,
and `src/i18n/catalog.test.ts` checks that every catalog has the same keys and no empty text.
Plurals are `{ one, other }` objects (picked with `Intl.PluralRules`, `{count}` is the number).
All catalogs are part of the one script of the build; a dynamic import runs a catalog other than
English when its language is detected or chosen (`main.tsx` waits for it before the first render).

**One script.** The build has no code splitting (`codeSplitting: false` in `vite.config.ts`): a script
loaded later would come from whatever answers at the tab's address by then. Use `import()` only with a
literal path, to delay running code; `src/test/bundle.test.ts` builds the app and fails on anything
that would load a script after the start. Server error texts are shown as the server sends them
(English).

## Development without the Java backend

`npm run dev` starts Vite on http://localhost:5173 with a mock of the whole API
(`mock/`, dev server only, never in the build). Open:

    http://localhost:5173/#token=dev

| Variable | Default | Meaning |
|---|---|---|
| `MOCK_TOKEN` | `dev` | accepted session token |
| `MOCK_STATE` | `unlocked` | state of the vault `vault`: `unlocked` / `locked` (sample entries) or `uninitialized` |
| `MOCK_IDLE` | `600` | `idleLockSeconds` |
| `MOCK_KEYFILE` | – | `required`: sample vault protected with the dev key file (implies `MOCK_STATE=locked`); `preloaded`: same, as if started with `--keyfile` |

The mock also has the vaults `work` (locked, needs the dev key file below) and
`busy` (opening it always fails with `VAULT_IN_USE`) and `unfinished` (rename and delete answer
`409 UNFINISHED_TRANSACTION`); new vaults can be added
with the vault switcher. Master passphrase of all sample vaults: `correct horse battery staple`.
Dev key file for `MOCK_KEYFILE=required` (save it as `vault.key` to pick it in the unlock screen):

    spmk1:DEVDEVDEVDEVDEVDEVDEVDEVDEVDEVDEVDEVDEVDEVDEVDEV

More mock behaviour for testing:

- The sample vault has two *saved* (STORED) entries: `City library` (with one previous password) and `netflix.com`.
- *Import token*: tokens this mock vault did not make itself count as "made outside this vault" and answer
  `400 MASTER_REQUIRED`; the follow-up with the master passphrase adds them.
- *Import from CSV*: Bitwarden, 1Password, Chrome/Edge/Brave, Firefox and generic headers are detected; duplicates
  (same site and username, case-insensitive, also within the file) are marked. A minimal Chrome file:

      name,url,username,password,note
      github.com,https://github.com/login,octocat,secret1,
      ,https://www.reddit.com/login,redditor,secret2,

- Changing the master passphrase takes 3 s and keeps every password. Vault rename/backup/delete return
  paths under the mock directory; `busy` answers `VAULT_IN_USE`.
- *Suggest a passphrase* (`POST /api/passphrase`) draws words from the real EFF list in
  `src/main/resources/app/hatchlock/crypto/`, like the server. The strength meter (zxcvbn) runs in the page.

After *Quit* the mock refuses all API connections until the dev server restarts.

## End-to-end check of passkeys

`e2e/passkeys.mjs` drives the real app in a real Chrome with a virtual authenticator (create, unlock,
user verification off, another port, no master passphrase, removal). It is not part of the build: it
needs [Playwright](https://playwright.dev), which is no dependency of this project. How to run it is
at the top of the file. Run it after a change of the passkey ceremonies or their server-side check;
the logic is also covered by `src/test/passkeys.test.tsx`, `PasskeyApiTest` and `PasskeyAssertionTest`.
