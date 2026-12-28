# Contributing

Thanks for helping with Hatchlock. Security problems are not reported here: see
[SECURITY.md](SECURITY.md).

## Build and test

The tool versions (Java, Maven, Node) are in `mise.toml`; with [mise](https://mise.jdx.dev)
run `mise install` once, and without mise activated prefix commands with `mise x --`.

```sh
mvn verify                    # Java + frontend, all tests (what CI runs)
mvn verify -DskipFrontend     # Java only
npm --prefix web run dev      # frontend with a mock API → http://127.0.0.1:5173/#token=dev
java packaging/Package.java   # native app image for this OS → target/jpackage/image
                              # (installers only in CI, see docs/RELEASING.md)
python3 misc/architecture.py  # regenerate the architecture diagram
```

Every pull request is built and tested on Linux, macOS and Windows.

Pull request titles are Conventional Commits and are squash-merged; Release Please turns
them into versions, release notes and a release pull request, and merging that builds the
installers in CI (see below and [docs/RELEASING.md](docs/RELEASING.md)).

### What the tests cover

The tests include:
- the official vectors of RFC 9106 (Argon2id), RFC 5869 (HKDF) and RFC 4231
  (HMAC),
- known answers recomputed independently in Python,
- a chi-square test for uniformity,
- the vault format: a fixture, and files of older and newer formats left untouched,
- tampering and rollback attacks on the vault,
- the web server's security rules,
- the CSV parsers,
- frontend unit tests.

### Source layout

```
src/main/java/app/hatchlock/
├── crypto/      Argon2id, scrypt, HKDF, HMAC, key file, secret handling
├── password/    character classes, policy with exact entropy, uniform encoding
├── token/       token model and versioned text format
├── vault/       encrypted SQLite vault: data key, records, manifest, vaults, file lock
├── importer/    CSV import (Bitwarden, 1Password, Apple, Proton Pass, Chrome, Firefox) and export
├── age/         age v1 file format (passphrase/scrypt only) for encrypted exports
├── bridge/      browser bridge: pairing, sessions, the extension's requests and their limits
├── web/         local HTTP server: request guard, API, static files; the bridge socket
└── cli/         hatch commands and token mode
web/             React + TypeScript frontend (Vite)
packaging/       native installers (jpackage) and app icons
docs/API.md      HTTP API between frontend and backend
DESIGN.md        security design and reasoning
```

## Commit messages and pull request titles

Pull requests are merged with **Squash and merge**: the pull request title becomes the
single commit on `main`. Release Please builds the version number and the release notes
from these commits (see [docs/RELEASING.md](docs/RELEASING.md)), so the title must be a
[Conventional Commit](https://www.conventionalcommits.org/): `type: summary` or
`type(scope): summary`, the summary in the imperative and lower case. A check on every
pull request enforces this.

| Type | Use for | In the release notes |
|---|---|---|
| `feat` | a new feature (minor version) | Features |
| `fix` | a bug fix (patch version) | Bug Fixes |
| `security` | a security fix or hardening (patch version) | Security |
| `perf` | faster or leaner, same behaviour | Performance |
| `revert` | reverting an earlier commit | Reverts |
| `docs` | documentation only | Documentation |
| `build` | build, packaging, dependencies of the app | Build and Dependencies |
| `refactor`, `test`, `ci`, `chore` | no change for users | hidden |

A breaking change gets a `!` after the type, e.g. `feat!: new vault format`, and a
`BREAKING CHANGE: ...` paragraph in the description; it raises the major version.

Examples:

```text
feat: import KeePass CSV files
fix(web): keep the clipboard timer after a reload
security: wipe the key file buffer after unlock
docs: explain the key file backup
build(deps): bump jackson to 2.24.0
```

Dependabot pull requests already use `build(deps)` (dependencies that ship in the app, listed
in the release notes), `chore(deps-dev)` (test and build tools such as JUnit, Vite and Vitest)
and `ci(deps)` (workflow actions).

## Never commit secrets

No vaults (`*.db`), key files, exported CSV files, passwords, tokens or `.env` files in the
repository; tests create their own throwaway vaults with test passphrases. The one
exception is `src/test/resources/fixtures/`: vaults made for the format tests with published
test passphrases (its README says how), which `.gitignore` lets through. If something sensitive was pushed, tell the maintainer privately (see
SECURITY.md) instead of only deleting it in a new commit: it stays in the history.

By taking part you agree to the [Code of Conduct](CODE_OF_CONDUCT.md).
