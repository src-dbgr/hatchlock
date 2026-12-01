# Security policy

## Supported versions

Only the [latest release](https://github.com/src-dbgr/hatchlock/releases/latest) gets
security fixes. Fixes are not backported; update to the newest version.

## Report a vulnerability

Please report vulnerabilities **privately**, never in a public issue, pull request or
discussion: open the repository's *Security* tab and click **Report a vulnerability**
(GitHub private vulnerability reporting). Only the maintainers see the report, and we can
work on a fix and an advisory together before anything is public.

Please include:

- the affected version (`hatch --version`) and operating system,
- what an attacker can do, and what they need for it (local access, a stolen vault file,
  a malicious web page, …),
- steps to reproduce or a proof of concept,
- if you have one, a suggested fix.

Never send real vaults, key files or passwords; create a test vault for the report.

We aim to reply within a week. Once a fix is released, the advisory credits you
unless you prefer otherwise. There is no bug bounty.

## Scope

What Hatchlock protects against, and what it deliberately does not (for example malware
already running on the computer), is described in the threat model in
[DESIGN.md](DESIGN.md) (section 1) and in the README's *Security* section. Reports about
the release process are in scope too: the release files are built only by GitHub Actions
and carry build provenance attestations (see [docs/RELEASING.md](docs/RELEASING.md)).
