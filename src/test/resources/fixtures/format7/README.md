# Vault fixture of format 7

A throwaway vault of vault format 7 (docs/vault-format-7.md, section 21). It holds no real data:
the master passphrase and the recovery code below are published on purpose. Never put a real
vault into this folder.

| Secret | Value |
|---|---|
| Master passphrase | `fixture master passphrase` (no key file) |
| Recovery code | `spmr1:6EHZB-KJ14Y-PTM9P-8839Y-RJ4K0-65C8X-P5F2T-4NSBR-2AMQS-G8BZS-K89C6` |

The vault has a master slot and a recovery slot with the default Argon2id parameters (1 GiB,
2 iterations, 4 lanes).

| File | Content |
|---|---|
| `vault.db` | `github.com` (a token, a previous token and a previous stored password), `library.example` (a stored password and a previous one), `Big notes €…` (its notes in a hidden field labelled `Notes`, an ordinary field), a `login` with a TOTP field (`mail.example`), a `note` (`Shopping list`), a secret note (`Diary`, its body a hidden field with role `note.body`), a `card` and an `identity` with every built-in field, an `other` (`Router`) with a text, hidden, TOTP and date field and an attachment of 20 000 bytes (two chunks), a trashed entry (`Old router`), a tombstone (an entry deleted for good), an entry of a later version (`Home network`: unknown kind `wifi`, a field of the unknown kind `wpa`, `ext` with number literals and a non-empty `crit`, so read-only), and a state record with the reserved keys `formatUpdates` and `preUpdateBackups` and an unknown key with the number literals `1e2`, `1.50` and a 30-digit integer |
| `expected.json` | everything the app shows of the vault: per entry (by title) kind, title, username, URLs, notes, tags, flags, `trashed`, `rev`, the instants, the password and previous passwords, every field (hidden values and TOTP URIs opened, the one-time code at `totpTime`; a field of a later kind is shown without a value, section 12, and `storedValue` is the value the entry JSON keeps for it), attachments (name, size, SHA-512 of the content), and the number of tombstones |

`Format7FixtureTest` opens a copy of `vault.db` with real Argon2id and compares every value with
`expected.json`: without a terminal (nothing is written, the file stays byte-identical), and with
an interactive unlock, which purges the trashed entry once it is more than 30 days in the trash
(section 13.2; then there are two tombstones), and the recovery code opens the recover flow.

A second implementation of format 7 must open the vault with the published secrets and show
exactly the values of `expected.json`. Together with the known-answer vectors in `../../vectors/`
(`format7-vectors.json`) it pins the format.

The fixture was made by Hatchlock 2.1 before its release and is never made anew: format 7 is
released, and every later version must read this very file.
