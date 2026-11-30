# Web frontend

React + TypeScript + Vite. Built to static files in `web/dist`, served by the Java
backend from `/`. Follows `docs/API.md` (token bootstrap, headers, CSP).

```sh
mise x -- npm ci
mise x -- npm run dev     # dev server with in-memory mock API
mise x -- npm run build   # typecheck + vite build -> dist/
mise x -- npm test        # vitest unit tests
```

## Development without the Java backend

`npm run dev` starts Vite on http://127.0.0.1:5173 with a mock of the whole API
(`mock/`, dev server only, never in the build). Open:

    http://127.0.0.1:5173/#token=dev

| Variable | Default | Meaning |
|---|---|---|
| `MOCK_TOKEN` | `dev` | accepted session token |
| `MOCK_STATE` | `unlocked` | state of the vault `vault`: `unlocked` / `locked` (sample entries) or `uninitialized` |
| `MOCK_IDLE` | `600` | `idleLockSeconds` |
| `MOCK_KEYFILE` | – | `required`: sample vault protected with the dev key file (implies `MOCK_STATE=locked`); `preloaded`: same, as if started with `--keyfile` |

The mock also has the vaults `work` (locked, needs the dev key file below) and
`busy` (opening it always fails with `VAULT_IN_USE`); new vaults can be added
with the vault switcher. Master passphrase of all sample vaults: `correct horse battery staple`.
Dev key file for `MOCK_KEYFILE=required` (save it as `seed-perm.key` to pick it in the unlock screen):

    spmk1:DEVDEVDEVDEVDEVDEVDEVDEVDEVDEVDEVDEVDEVDEVDEVDEV
After *Quit* the mock refuses all API connections until the dev server restarts.
