# Vault fixtures of format 7

Throwaway vaults of vault format 7 (docs/vault-format-7.md, section 21). They hold no real data:
the master passphrase and the recovery code below are published on purpose. Never put a real
vault into this folder.

| Secret | Value |
|---|---|
| Master passphrase of both vaults | `fixture master passphrase` (no key file) |
| Recovery code of both vaults | `spmr1:6EHZB-KJ14Y-PTM9P-8839Y-RJ4K0-65C8X-P5F2T-4NSBR-2AMQS-G8BZS-K89C6` |

Both vaults have a master slot and a recovery slot with the default Argon2id parameters (1 GiB,
2 iterations, 4 lanes).

| File | Content |
|---|---|
| `format6.db` | a vault of format 6 as Hatchlock 2.0 wrote it (`Format6Vaults`): `github.com` (a token, a previous token and a previous stored password), `library.example` (a stored password and a previous one), and `Big notes €…`, an entry whose worst-case length in format 7 is above 16 195 bytes, so the update moves its notes into a hidden field labelled `Notes` (section 20, step 3); the state record has an unknown key with the number literals `1e2`, `1.50` and a 30-digit integer |
| `vault.db` | `format6.db` updated to format 7 by this version, then: a `login` with a TOTP field (`mail.example`), a `note` (`Shopping list`), a secret note (`Diary`, its body a hidden field with role `note.body`), a `card` and an `identity` with every built-in field, an `other` (`Router`) with a text, hidden, TOTP and date field and an attachment of 20 000 bytes (two chunks), a trashed entry (`Old router`), a tombstone (an entry deleted for good), and an entry of a later version (`Home network`: unknown kind `wifi`, a field of the unknown kind `wpa`, `ext` with number literals and a non-empty `crit`, so read-only) |
| `expected.json` | everything the app shows of both vaults: per entry (by title) kind, title, username, URLs, notes, tags, flags, `trashed`, `rev`, the instants, the password and previous passwords, every field (hidden values and TOTP URIs opened, the one-time code at `totpTime`; a field of a later kind is shown without a value, section 12, and `storedValue` is the value the entry JSON keeps for it), attachments (name, size, SHA-512 of the content), whether the notes were moved; for `vault.db` also the number of tombstones; `format6` is `format6.db` as a reader of format 6 shows it, `format6Updated` the same vault after the update to format 7 (the titles whose notes moved, and every value) |

`Format7FixtureTest` opens copies of both with real Argon2id and compares every value with
`expected.json`:

* `vault.db` without a terminal (nothing is written, the file stays byte-identical), and with an
  interactive unlock, which purges the trashed entry once it is more than 30 days in the trash
  (section 13.2; then there are two tombstones), and the recovery code opens the recover flow;
* `format6.db` read-only without a terminal, then with an interactive unlock whose update
  transaction fails just before the commit (the file stays byte-identical and opens read-only in
  format 6), then with one that updates it: every value as in `format6Updated`, the state record
  with `formatUpdates` and the backup.

A second implementation of format 7 must open both vaults with the published secrets and show
exactly the values of `expected.json`. Together with the known-answer vectors in `../../vectors/`
(`format7-vectors.json`) they pin the format.

**Made by** `Format7FixtureTest.writeTheFixtures` with this version (only while format 7 is
unreleased; ids, salts, tokens and the recovery code are random, so every run makes other files):

```sh
mvn -DskipFrontend test -Dtest=Format7FixtureTest -Dhatchlock.writeFixtures=$PWD/src/test/resources/fixtures/format7
```

It writes `format6.db` with `Format6Vaults`, updates a copy through the ordinary interactive
unlock, adds the other entries through the vault's own API (the entry of a later version through
the test hook that writes raw entry JSON), and then writes `expected.json` from what the app
shows. Afterwards update the recovery code in the table above.

The update run in a separate process that is killed at every step (section 21) is
`Format7UpdateKillTest`: it uses a format 6 vault of the same shape (a token with a previous token
and a previous stored password, a stored password, notes that move, an unknown state key) written
with the fast test KDF instead of this fixture, so that it can run the update a dozen times in CI;
after every kill the file opens as the byte-identical format 6 vault or the verified format 7 vault,
every password unchanged.
