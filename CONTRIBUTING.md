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
java packaging/Package.java --image-only   # quick native app image for this OS
```

Every pull request is built and tested on Linux, macOS and Windows.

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
exception is `src/test/resources/fixtures/`: vaults and key files made for the update tests
with published test passphrases (its README says how), which `.gitignore` lets through. If something sensitive was pushed, tell the maintainer privately (see
SECURITY.md) instead of only deleting it in a new commit: it stays in the history.

By taking part you agree to the [Code of Conduct](CODE_OF_CONDUCT.md).
