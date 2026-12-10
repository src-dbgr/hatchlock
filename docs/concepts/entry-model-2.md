# Concept: entry model 2 (vault format 7)

*Status: draft, December 2026 (revision 2: details settled by the format specification
[docs/vault-format-7.md](../vault-format-7.md); revision 1: owner decisions of section 14 applied; the findings
of one independent adversarial review folded in, section 12). Implemented in Hatchlock 2.1; DESIGN.md section 9 describes it as built.
Section numbers of the form "DESIGN 9.1" refer to [DESIGN.md](../../DESIGN.md), "F6 §8" to
the specification of vault format 6 (historical: it has since been removed; vault-format-7.md now
specifies the whole format and Hatchlock reads no older one), and "UR 15.7" to the concept
[unlock-and-recovery.md](unlock-and-recovery.md).*

*Historical note: this concept was written while Hatchlock still read and updated format 6 vaults.
Its passages on the update from format 6 describe that time; the current behaviour is in
DESIGN.md section 9 and in [docs/vault-format-7.md](../vault-format-7.md).*

Hatchlock knows one kind of entry: a login with a site, one URL, a username, notes, a password
(generated or saved) and five previous passwords. Every other password manager of note offers
more: secure notes, payment cards, identities, custom fields, one-time codes (TOTP), several
websites per entry, tags, a trash and attachments. Users who move from KeePassXC, Bitwarden,
1Password or Proton Pass lose that data on import today.

This concept adds all of it **in one change of the vault format** (format 7), so that the file
changes once, the native core and the test vectors follow once, and the folder sync is designed
for the final shape of an entry. It also changes how entries may grow later, so that most future
additions need no new format at all.

## 1. Goals and non-goals

Goals:

1. **Kinds of entry:** login, secure note, payment card, identity, and "other" (free form). A
   login without a website covers what other managers call a "password" item.
2. **Custom fields** on every entry, of four kinds: text, hidden, one-time code (TOTP) and date.
3. **Several websites** per entry (the first is the main one), the base for the domain matching
   of a browser extension.
4. **Tags** and a **favourite** flag; an **expiry date**; a per-entry flag that asks for the
   master passphrase again before a hidden value of the entry is shown, copied or changed.
5. **Trash:** a deleted entry can be restored for 30 days.
6. **Small attachments** (a scan, a key file of another program, a recovery sheet of another
   service), within limits that the memory design of the app can carry (section 7).
7. **Extensible:** later versions can add field kinds, entry kinds and optional properties
   without a new `user_version`, and without letting an older version damage what it does not
   understand (section 8).
8. **Ready for sync and the native core:** every entry carries a revision, deletions leave
   tombstones, secrets and attachments are immutable, and everything is specified precisely
   enough for a second implementation with known-answer vectors (sections 9 and 10).

Non-goals:

* **Folders.** Tags cover the same need without a second hierarchy; a folder is a saved tag
  filter in the user interface (owner decision).
* **Large files.** Hatchlock is not a document store. The JVM never frees memory (DESIGN 7.2,
  Epsilon GC), and a vault is synced as one file; section 7 explains the limits.
* **Storing passkeys.** That needs Hatchlock to act as a WebAuthn authenticator (a browser
  extension or a native credential provider). Section 8.5 shows how a later version adds a
  passkey field kind without a new format.
* **E-mail aliases, breach monitoring online, sharing through a server, delayed emergency
  access.** Each needs a service; Hatchlock makes no network requests.
* **"Last used" times.** Recording them would turn every copy of a password into a write of
  the vault file (and a sync conflict).

## 2. What stays

Everything of format 6 except the entry JSON, the schema, the manifest and two state keys:

* the file is SQLite in `journal_mode = DELETE` (never WAL, UR 15.6), `secure_delete = ON`,
  mode `600`;
* the key slots, the data key `DK`, the record key `RK`, `seal`/`open` (F6 §4–7), unchanged;
* tokens and generated passwords (F6 §12), the keyring (F6 §10);
* a password, current or previous, is a token or a secret record, exactly as in F6 §8–9.

No key, slot or token changes in the update from format 6 to 7: every password stays the same.

Conventions of this text: lengths of text are in **UTF-16 code units** after the stated
normalisation; "bytes as stored" means the escaped UTF-8 of F6 §8. All JSON in format 7 (entries,
attachment headers, tombstones, the state record) is parsed with **strict duplicate detection**:
a repeated key in any object is invalid (as the slot meta and the state record of format 6).

## 3. The entry, version 2

### 3.1 JSON

One object per entry, sealed under `RK` with the entry id as associated data, as in format 6.
**Every key is present** (none may be omitted); `null` only where the table says so. The reference
writes the keys in this order (the *canonical form*, section 3.5); readers accept any order.

```json
{"kind":"login","title":"GitHub","username":"octo",
 "urls":[{"url":"https://github.com/login"}],
 "token":"spm1:…","secret":null,"history":[…],
 "notes":"","fields":[…],"attachments":[],"tags":["work"],"favorite":false,
 "expires":null,"reprompt":false,"trashed":null,"rev":3,
 "created":"2026-12-06T10:00:00.123456Z","updated":"2026-12-07T08:30:00Z",
 "ext":{},"crit":[]}
```

| Key | Type | Rule |
|---|---|---|
| `kind` | string | `login`, `note`, `card`, `identity`, `other`; any other value matching `[a-z][a-z0-9]{0,19}` is a kind of a later version (8.3); anything else is invalid |
| `title` | string | 1 to 200 code units, trimmed (format 6 `site`) |
| `username` | string | 0 to 200, trimmed; `""` for every known kind but `login` |
| `urls` | array | 0 to 20 URL objects (3.4); the first is the main website |
| `token`, `secret` | string or `null` | the current password, as F6 §8. Known kinds: exactly one set for `login`, both `null` for the others. Unknown kinds: unconstrained, but any value set is checked and counted as a reference (section 6) |
| `history` | array | previous passwords as F6 §8, at most 5; `[]` for known kinds other than `login` |
| `notes` | string | 0 to 4 000 code units, kept as typed |
| `fields` | array | at most 50 fields (3.3) |
| `attachments` | array | at most 10 objects `{"id": attachment id}`, distinct (section 7) |
| `tags` | array of strings | at most 20 tags (3.6) |
| `favorite`, `reprompt` | boolean | |
| `expires` | string or `null` | a date (3.7) |
| `trashed` | string or `null` | the instant the entry was moved to the trash (section 5), written like `created` |
| `rev` | integer | 1 to 2^53 − 1; see 3.2 |
| `created`, `updated` | string | instants as F6 §8 |
| `ext` | object | properties of later versions (8.1) |
| `crit` | array of strings | distinct keys of this object's `ext` that a reader must understand to change the entry (8.1) |

Unknown top-level keys are **refused** (Jackson `FAIL_ON_UNKNOWN_PROPERTIES` stays on, now with
`STRICT_DUPLICATE_DETECTION`): everything a later version adds goes into an `ext` object.
Strict parsing keeps one shape for every implementation and every vector.

### 3.2 Revision

`rev` is 1 for a new entry. A writer adds 1 whenever the content of the entry changes: any key of
its JSON, a secret it refers to (a changed secret is a new secret id, so the JSON changes anyway),
an attachment added or removed, moving it to or from the trash. Sealing the same content again
(re-key, a later format update) does **not** change `rev`. The update from format 6 sets `rev = 1`
on every entry (section 10): two copies migrated independently both start at 1, so the sync must
compare content, not only `rev` (9.1).

### 3.3 Fields

```json
{"id":"7d0c…","kind":"hidden","label":"PIN","role":"card.pin","secret":"5f0c…","hint":"",
 "ext":{},"crit":[]}
{"id":"21ab…","kind":"text","label":"Customer no.","role":"","value":"A-1234","ext":{},"crit":[]}
{"id":"9e77…","kind":"totp","label":"One-time code","role":"","secret":"c3d1…","ext":{},"crit":[]}
{"id":"0b1f…","kind":"date","label":"Valid until","role":"","value":"2029-03","ext":{},"crit":[]}
```

| Key | Present for | Rule |
|---|---|---|
| `id` | all | canonical UUID, distinct within the entry, stable across edits |
| `kind` | all | `text`, `hidden`, `totp`, `date`; another value matching `[a-z][a-z0-9]{0,19}` is a field kind of a later version (8.4) |
| `label` | all | 0 to 100 code units |
| `role` | all | `""` or `[a-z]{1,15}\.[a-z]{1,24}`. Known roles are listed in 3.8; an unknown role is valid and shown like a custom field |
| `value` | text, date | text: 0 to 1 000 code units; date: 3.7 |
| `secret` | hidden, totp | id of a secret record (section 4) |
| `hint` | hidden | 0 to 4 code units; written non-empty only for the role `card.number` (the last four digits) |
| `secrets` | — | reserved for field kinds of later versions that need several secrets (8.5) |
| `ext`, `crit` | all | as on the entry |

**Reader rules.** For a known kind exactly the keys of its row are present. For an unknown kind,
`id`, `kind`, `label`, `role`, `ext` and `crit` are required and checked; `value` (any JSON string
of at most 4 000 code units), `secret` and `secrets` (an array of at most 8 ids) are optional; every
id in `secret` and `secrets` is a reference (section 6).

**Hidden and TOTP values are not in the entry JSON.** They live in secret records like saved
passwords (section 4): the entry list and the search never see them, and a value is opened only
when the user asks for it (show, copy, or a one-time code). The `hint` is the one exception: lists
show "•••• 4242" so that a user with two cards can tell them apart. Four digits are printed on any
receipt; the hint is never written for any other role, and a vault setting can turn it off.

### 3.4 Websites

A URL object is `{"url": string}` with optional `"ext"` and `"crit"` (as on the entry; absent
means empty). The URL is 1 to 2 000 code units, trimmed. Format 7 does not parse or normalise it;
matching rules arrive later in `ext` (8.1).

### 3.5 Limits and the canonical form

* **Canonical form.** The JSON the reference writes: keys in the order of 3.1 and 3.3, no white
  space, escaping as F6 §8, numbers in `ext` as their original literal (8.1).
* **Byte limit.** The canonical form of the entry with `token` and `secret` set to `null` and
  `history` set to `[]` takes at most **14 000 bytes**. With the real password references and a
  full history (at most 780 bytes) the entry stays within one record plaintext (16 320
  bytes). A writer refuses a larger entry and says which part is largest ("shorten the notes or
  remove fields"). The update from format 6 is the one exception (section 10).
* **Counts:** 50 fields, 20 websites, 20 tags, 10 attachments per entry.
* A **reader** checks the counts, the text limits and the record limit, not the byte limit.

### 3.6 Tags

A tag is 1 to 50 code units after trimming, without control characters, format characters
(Unicode category Cf) and `,`. **Writer rules only**, never checked by a reader: tags are written
in NFC; an entry holds each tag once, compared after `toLowerCase(Locale.ROOT)` of the NFC form
(the full lowercase mapping, the same as Rust's `str::to_lowercase`). This keeps readers independent of the
Unicode version of their platform.

### 3.7 Dates

A date is `YYYY-MM-DD` or `YYYY-MM`, a valid day of the proleptic Gregorian calendar (or a month),
year 0001 to 9999. It is not an instant and has no time zone. `expires` and date fields use the
same form; an expiry `YYYY-MM` means the end of that month.

### 3.8 Kinds and roles

A kind is a *template*: the built-in fields (role, field kind, label) that the user interface
offers and which top-level keys it uses. Built-in fields are ordinary fields with a role.

| Kind | Uses | Built-in fields (role → field kind) |
|---|---|---|
| `login` | `username`, `urls`, password, history | — |
| `note` | `notes` as the body; for a note marked secret, the body is a hidden field with role `note.body` | `note.body` → hidden |
| `card` | | `card.holder` → text, `card.number` → hidden, `card.expiry` → date, `card.cvv` → hidden, `card.pin` → hidden, `card.brand` → text |
| `identity` | | `id.name`, `id.email`, `id.phone`, `id.address`, `id.company` → text; `id.birthdate` → date; `id.document` → hidden |
| `other` | everything optional | — |

**Changing the kind** is allowed only among `note`, `card`, `identity` and `other`: the fields stay
as they are (roles that do not belong to the new kind show as custom fields). A `login` keeps its
kind, because its password and history have no place elsewhere; the user creates a new entry.
Marking a note as secret moves `notes` into a new `note.body` secret; unmarking it is refused if
the body is longer than 4 000 code units.

## 4. Secret records

The table `secrets` keeps its rows and rules (F6 §9): a secret record is the UTF-8 encoding of one
value, sealed under `RK` with the associated data `<entry id>/secret/<secret id>`, and **every
secret is referenced exactly once** in the whole vault (section 6). Format 7 widens what refers
to a secret:

| Referenced by | Plaintext | Length |
|---|---|---|
| current or previous password (`login`) | the password | 1 to 4 096 code units |
| hidden field | the value | 1 to 4 096 code units |
| hidden field with role `note.body` | the note | 1 to 16 000 bytes of UTF-8 |
| TOTP field | an `otpauth://totp/` URI (4.1) | 1 to 2 048 bytes |
| a field of an unknown kind | (later versions) | up to the record limit |

A changed value is a **new** secret record with a new id; the old one is deleted in the same
transaction. Secret records are therefore immutable: a sync can merge them by id.

### 4.1 One-time codes

The value is an `otpauth://totp/` URI (the Key Uri Format that authenticator apps and every
manager export use), normalised when written:

* `secret`: base32 (RFC 4648 alphabet, upper case, no padding), 16 to 128 characters. The key is
  the first `floor(5 · n / 8)` bytes of the decoded bits; the remaining `5 · n mod 8` bits must be
  zero, otherwise the secret is refused. (16 characters = 10 bytes = 80 bits, the common minimum.)
* `algorithm` `SHA1`, `SHA256` or `SHA512` (default `SHA1`); `digits` 6 to 8 (default 6);
  `period` 15 to 300 seconds (default 30). `issuer` and the label are kept as text; every other
  parameter (`image` …) is dropped when written and never fetched.
* `hotp` and vendor schemes (Steam) are refused with a clear message.

Parsing works on the bytes of the record (no `String`, no `java.net.URI`), so the secret stays in
wipeable arrays (DESIGN 7.2). The **writer** checks these rules; a **reader** checks them only when
it computes a code (an invalid value then gives an error for that field, never a refused vault).
An importer that meets an invalid TOTP skips that field with a warning in the preview instead of
failing the whole import.

**The code is computed in the backend** (RFC 6238 over the wipeable HMAC of DESIGN 7.2, with
SHA-1/256/512): the web app receives six to eight digits and the seconds left. The shared secret
passes through the page only when the user adds or edits it (typed, pasted, or read from a QR image
in the page) or explicitly asks to show it; it is never part of a list or of a code response. The
page asks for a code at most once per period while the field is visible, and **these requests do
not count as activity** (like `GET /api/state`, DESIGN 10): an open code view does not keep the vault
unlocked. `hatch totp <entry>` prints the code (`--copy` copies it).

**Same vault as the password.** A TOTP secret in the same vault as the password turns two factors
into one for anyone who opens the vault (the KeePassXC FAQ says so plainly; 1Password argues that
the codes still stop phishing reuse and replay). Owner decision: allowed. When the user adds the
first TOTP field of a vault, the app says what it costs and how to keep codes in a second vault
with its own master passphrase (Hatchlock has several vaults, DESIGN 9.4); the README gets the same
paragraph.

### 4.2 Re-prompt

`reprompt` asks for the master passphrase again (a re-entry as for the export, DESIGN 9.10: one
Argon2id run) before any password (current or previous), hidden or TOTP value of that entry is
shown, copied or exported, and before the flag is cleared, a hidden field of the entry is turned into text, or its kind is
changed. An attachment of such an entry is saved (downloaded) only after the same re-entry (owner
decision: an attachment is as sensitive as a hidden value). One re-entry opens the re-prompt entries of the vault for **two minutes** (wall clock,
ended by any lock), so that copying a card number and its CVV costs one Argon2id run, not two.
It is not encryption: the vault is open; the flag protects against someone at an unattended
session, and the help says exactly that (Bitwarden's documentation says the same of its
"master password re-prompt").

Memory: each Argon2id run leaves about 4 MiB that the Epsilon GC never frees (DESIGN 9.10); with
the grace window, a heavy day of re-prompts stays far below the heap budget.

## 5. Trash and tombstones

* **Trash.** Deleting an entry sets `trashed` to the current instant (`rev` + 1). A trashed entry
  is hidden from the list, the search and every future autofill, but keeps its secrets, attachments
  and history. *Restore* sets `trashed` back to `null` (`rev` + 1).
* **Purge.** At an **interactive** unlock (never in a non-interactive `hatch` run, UR 15.3), entries
  trashed more than 30 days ago on the wall clock are purged; *Empty trash* and *Delete for good*
  purge at once after a confirmation. A purge removes the entry row, every secret it references,
  every attachment header and every chunk of its attachments, and writes a tombstone, in one
  transaction. A clock set forward purges early (only what the user deleted); a clock set back
  delays it.
* **Tombstone.** A row in the table `tombstones`: id = the entry id, record =
  `seal(RK, "tombstone/" || entry id, JSON)` with `{"deleted": instant, "rev": the entry's last rev
  + 1, "ext": {}}`. Nothing else of the entry remains. A tombstone tells a sync that the entry was
  deleted on purpose.
* An entry and a tombstone with the same id never exist together. Writers never reuse an id; ids are
  random, and importers always assign new ones (section 11).
* **Tombstones are never dropped in format 7.** Their number grows with every purge (about 150
  bytes each). The sync concept decides when two copies can no longer diverge and how tombstones
  are dropped safely; until then they stay.

## 6. The file

```sql
CREATE TABLE vault (…);                                              -- as format 6
CREATE TABLE slots (…);                                              -- as format 6
CREATE TABLE entries     (id TEXT PRIMARY KEY, record BLOB NOT NULL);  -- section 3
CREATE TABLE secrets     (id TEXT PRIMARY KEY, record BLOB NOT NULL);  -- section 4
CREATE TABLE tombstones  (id TEXT PRIMARY KEY, record BLOB NOT NULL);  -- section 5
CREATE TABLE attachments (id TEXT PRIMARY KEY, record BLOB NOT NULL);  -- 7.2: headers
CREATE TABLE chunks      (id TEXT PRIMARY KEY, record BLOB NOT NULL);  -- 7.2: contents
```

`PRAGMA user_version = 7`. The schema rule of F6 §3 applies with these seven tables and their
automatic indexes: anything else refuses the vault.

### 6.1 Manifest

```
manifest = generation (8) || entries (4) || secrets (4) || slots (4)
           || tombstones (4) || attachments (4) || chunks (4) || digest (64)              96 bytes
digest   = SHA-512( "seed-perm-pw-mgr/v1/vault/manifest-7"
                    || SHA-512(token_salt || m || t || p)
                    || SHA-512(keyring record) || SHA-512(state record)
                    || for each slot, sorted by id: as F6 §13.1
                    || for each entry, sorted by id: id (36) || SHA-512(entry record)
                    || for each secret, sorted by id: id (36) || SHA-512(secret record)
                    || for each tombstone, sorted by id: id (36) || SHA-512(tombstone record)
                    || for each attachment, sorted by id: id (36) || SHA-512(attachment record)
                    || for each chunk, sorted by id: id (41) )
```

The label `manifest-7` replaces `manifest-slots` of format 6; everything else of F6 §13 (sealing,
generation, sorting by unsigned bytes or ASCII) applies. Chunks are covered by id only (7.3).

### 6.2 Verification on unlock

In the one read transaction of F6 §5, after the manifest:

* every id is canonical; every entry, tombstone, attachment header and slot meta opens and decodes;
* **references:** every secret is referenced exactly once, by a password, a history slot or a
  field (`secret`, `secrets`); secret records are not opened on unlock (as in format 6), so that
  the referring entry matches the secret's associated data is checked whenever a secret is opened; every attachment header is
  referenced exactly once, by the `attachments` of the entry named in its associated data; no entry
  refers to a missing secret or attachment;
* **chunks:** for each header, the chunk ids are exactly `0 … chunks − 1`, `chunks =
  ceil(size / 16 000)`; no chunk id belongs to no header;
* the format limits of 7.1 hold (per file, per vault);
* no id is both an entry and a tombstone;
* the keyring holds every foreign token's key (F6 §10).

Any failure refuses the vault as damaged, as in format 6.

## 7. Attachments

### 7.1 Limits, and why

| Limit | Value | Kind |
|---|---|---|
| per file | 1 MiB (1 048 576 bytes) | format limit |
| per vault | 32 MiB, the sum of `size` over all headers, trashed entries included | format limit |
| per entry | 10 files | format limit |
| file name | 1 to 255 code units (7.2) | format limit |

These are **limits of the format**: every writer respects them, every reader refuses a vault that
breaks them. A native app that wants larger files needs a new format, so that the Java app is never
handed a file it cannot carry. The reasons:

* **Memory.** The JVM runs with the Epsilon GC (DESIGN 7.2): nothing is ever freed. Argon2id holds
  about 1.1 GiB of the 3 GiB heap, and the server stops cleanly at 85 % (DESIGN 10). Moving a file
  through the app costs about four times its size (the rows from sqlite-jdbc, the plaintext, the
  HTTP buffers); a 1 MiB file about 4 MiB.
* **Sync.** A vault is one file that a sync service copies as a whole.
* **Unlock.** Unlock verifies the whole vault in one read transaction; attachment contents are not
  read there (7.3).

### 7.2 Records

An attachment is immutable: a changed file is a new attachment with a new id.

* **Header** (`attachments`): id = a random UUID; record =
  `seal(RK, "attachment/" || entry id || "/" || attachment id, JSON)`:

  ```json
  {"name":"passport.pdf","size":183402,"chunks":12,"digest":"<128 hex>","created":"…","ext":{}}
  ```

  `digest` is the `SHA-512` of the file's plaintext; it is inside the sealed header, and it stays
  the same when a re-key seals the chunks anew. `name`: 1 to
  255 code units after trimming; not `.` or `..`; no control or format characters (categories Cc
  and Cf, which includes bidirectional overrides); none of `/ \ : " * ? < > |`. There is no media
  type: the app never interprets the content.
* **Chunks** (`chunks`): the content in pieces of 16 000 bytes; every chunk but the last has exactly
  16 000 bytes, the last 1 to 16 000; an empty file has no chunks. Id = `<attachment id>:<n>` with
  `n` as four lower-case hex digits (`0000` to `0041`, since 1 MiB needs 66 chunks), 41 characters.
  Record = `seal(RK, "chunk/" || attachment id || "/" || n || "/" || chunks, bytes)`, `n` and
  `chunks` as decimal text.

### 7.3 Verification without reading the content

The manifest covers headers by hash, chunks by id. Unlock reads chunk ids, never chunk contents.
On download, the reader opens each chunk in order (tag, associated data with id, position and
count), checks that the lengths add up to `size`, and compares the SHA-512 of the plaintext with
the header's `digest` (constant time). Only then does anything leave.

What this gives:

* **Integrity, order, completeness:** each chunk's tag and associated data; the chunk-id check on
  unlock; `size`.
* **No swap or rollback of a chunk,** even if an attachment id ever recurred (a bug, a restored
  copy): the header's `digest`, covered by the manifest through the header's hash, pins the exact
  sealed chunks.

A damaged chunk is found on download, not on unlock: the download fails with "this attachment is
damaged", nothing is handed out, the rest of the vault stays usable. Accepted: reading 32 MiB on
every unlock under the Epsilon GC is the worse failure.

### 7.4 In the app

* **Upload** has its own endpoint with a body limit of 1 MiB plus framing (the general limit stays
  64 KiB, DESIGN 10).
* **Heap check:** before an upload, a download or an import with attachments, the server estimates
  the cost (four times the bytes involved) and refuses with a message if used heap plus that cost
  would pass **80 %**, below the 85 % stop.
* **Download:** the browser fetches the bytes with the session token (as the export, DESIGN 9.10),
  always builds `new Blob([bytes], {type: "application/octet-stream"})`, and saves it through an
  `<a download>` with the header's name. It never navigates to a `blob:` URL and never shows the
  content in the page. The response itself carries `application/octet-stream`,
  `Content-Disposition: attachment` with the name in RFC 6266 `filename*` form, and
  `X-Content-Type-Options: nosniff`.
* **Command line:** `hatch attach <entry> <file>`, `hatch attachments <entry>`,
  `hatch save <entry> <name> <path>` (writes only to the given path, never overwrites, mode `600`)
  and `hatch detach`.

## 8. Later additions without a new format

Format 6 needed a new `user_version` for any new entry key (F6 §14, rule 4). Format 7 changes that
for the entry, so that the next additions — a passkey, URL matching rules, a password policy per
site — are new versions of the *app*, not of the *file*.

### 8.1 `ext` and `crit`

`ext` exists on the entry, on every field, on every URL object, on attachment headers and on
tombstones. It is a JSON object; keys `[a-z][a-zA-Z0-9]{0,39}`; values any JSON with a nesting depth
of at most 32 and number literals of at most 100 characters. Numbers are kept **as their original
literal** (an implementation stores the literal text, never a re-formatted value). `crit` (on the
entry, fields and URL objects) lists distinct keys of the `ext` of the *same object*.

Attachment headers and tombstones have `ext` but no `crit`: they are never edited, only written
once and re-sealed; a critical property of an attachment goes into the `crit` of its entry.

Rules for a reader that writes:

1. It keeps every `ext` unchanged, literal for literal, when it rewrites the object, and counts it
   in the byte limit.
2. A key of `ext` not named in `crit` is **optional**: its feature must accept that an older writer
   keeps it unchanged while changing the rest of the object (the value may become stale). A
   property whose meaning depends on other data of the object — a matching rule that depends on the
   URL — is either named in `crit` or records what it was written for (for example the URL it
   belongs to), so that a stale value is recognisable.
3. If the `crit` of an entry, or of any field or URL object of the entry, names a key the reader
   does not understand, the entry is **read-only** for that reader: it is shown and its values can be
   copied, but it cannot be edited, trashed, restored or purged ("This entry uses a feature of a
   newer Hatchlock"). **Re-sealing** the record unchanged (a re-key, a later format update) is always
   allowed. The rest of the vault stays writable.
4. Removing a whole field or URL object is allowed unless its own `crit` names an unknown key (then
   rule 3 applies to the entry).
5. A writer never removes or adds a key of an `ext` it does not understand.
6. **`ext` never refers to records.** References to secrets and attachments exist only in the places
   of section 6.2 (`token`, `secret`, `history`, `fields[].secret`, `fields[].secrets`,
   `attachments`), so that every reader can check them.

This is the "critical extension" rule of X.509 (RFC 5280, 4.2) applied to entries.

### 8.2 Importers and `ext`

Importers never take `ext` or `crit` from a file, not even from a Hatchlock export, and always
assign new ids to entries, fields, secrets and attachments. A crafted file can therefore neither
plant a future meaning nor make entries read-only, nor recreate an id.

### 8.3 Unknown kinds

An entry whose `kind` a reader does not know is shown as "other", with its title, fields and
attachments, and is **read-only** as under 8.1, rule 3. A later kind can therefore rely on
invariants an older version cannot see.

### 8.4 Unknown field kinds

A field whose `kind` a reader does not know is shown with its label as "a field of a newer
Hatchlock", without its value, and kept unchanged; its `secret` and `secrets` count as references.
The entry stays writable for everything else, unless the field's `crit` says otherwise.

### 8.5 Example: passkeys later

A later version adds the field kind `passkey`:

```json
{"id":"…","kind":"passkey","label":"Passkey","role":"","secrets":["<private key secret id>"],
 "ext":{"passkey":{"rpId":"example.com","credentialId":"…","userHandle":"…","signCount":"0"}},
 "crit":["passkey"]}
```

A format 7 reader of today keeps the field, counts its secret, does not show a value, and treats
the entry as read-only because of `crit`. No `user_version` changes.

### 8.6 What still needs a new format

A new table, a new record type outside the entry, a change of `seal`, of the manifest, of a slot,
of the attachment limits, or of anything an older reader verifies: F6 §14 rule 4 applies unchanged.

## 9. Sync, native core, test vectors

### 9.1 What the folder sync can rely on

| Property | Where |
|---|---|
| stable ids for entries, fields, secrets, attachments | 3, 4, 7.2 |
| a revision per entry that every writer increases with every change of content | 3.2 |
| deletions are visible: trash flag, then a tombstone with its own `rev`; tombstones are kept | 5 |
| secrets and attachments are immutable: same id, same content (pinned by the header `digest`) | 4, 7.2 |
| unknown properties travel with the entry | 8.1 |

What the sync concept decides: how two revisions of the same entry are merged (whole entry or
field by field; equal `rev` with different content, as after two independent updates from format
6), how a conflict is shown, when tombstones may be dropped, how slots and the keyring are merged,
how a rollback of the whole file is noticed, and how the purge of the trash behaves on two copies
(both computers purge the same entries; the tombstones then agree). Its metadata goes into the state
record (unknown state keys are kept, F6 §11) and into `ext`.

### 9.2 Native core

The core in Rust reads formats 6 and 7 (owner decision). Format 7 adds what it must implement
exactly: the entry JSON v2 with strict duplicate detection, the canonical form for the byte limit,
`ext` kept with original number literals (an order-preserving raw JSON value type), the reference
and chunk checks of 6.2, the manifest of format 7, attachments with `digest`, tombstones, and TOTP
(RFC 6238 with the base32 rule of 4.1).

### 9.3 Specification and vectors

`docs/vault-format-7.md` is written like the format 6 specification: self-contained, with the
differences to format 6 marked. The vectors (`format7-vectors.json`) add: entry JSON v2 (every kind,
every field kind, an unknown kind, an unknown field kind with `secret` and `secrets`, an unknown role,
`ext` with number literals such as `1e2`, `1.50` and a 30-digit integer that must survive a rewrite,
`crit` on entry, field and URL, duplicate keys that must be refused), the canonical form and byte
count at the 14 000-byte limit, secret records of every reference type, a tombstone, attachment
headers with `digest` and their chunks (empty, one chunk, exactly 16 000 bytes, 16 001 bytes, 1 MiB),
the manifest of format 7, TOTP codes for the RFC 6238 vectors and for base32 secrets of every length
remainder (with valid and invalid trailing bits), and migrated entries from format 6 (an ordinary
one, one at the format 6 limits, and one that only fits with its notes moved, section 10). Fixtures:
a format 7 vault with published secrets that holds every kind, field kind, a trashed entry, a
tombstone and an attachment, and a format 6 vault before and after the update.

## 10. Update from format 6

The update follows UR 15.3 and 15.4: only an interactive unlock updates; a verified backup is
written first (`<name>-before-format-7-….db`, named by the target format like every pre-update
backup); the update runs in **one transaction** after the full verification of the format 6 vault.
A vault that is read-only because of a slot of an unknown kind is not updated.

1. Create `tombstones`, `attachments`, `chunks`.
2. Rewrite every entry: `site` → `title`, `url` → `urls` (`[]` if empty, else one object),
   `kind = "login"`, `fields`, `attachments`, `tags` `[]`, `favorite`, `reprompt` `false`,
   `expires`, `trashed` `null`, `rev = 1`, `ext = {}`, `crit = []`; `username`, `notes`, the password
   references and the history unchanged. Each record is sealed anew (new nonce, same `RK`, same aad).
3. **The writer byte limit of 3.5 does not apply to the update**; only the record limit (16 320
   bytes) does. An entry whose record would exceed it gets its `notes` moved into a hidden field
   labelled "Notes" (a new secret record, at most 4 000 code units, within the 4 096 of a hidden
   field) and `notes = ""`. That always fits: without the notes, the format 6 reader limits leave at
   most 2 400 code units of text, at most 6 bytes each when escaped (14 400), plus the password
   references and a full history (780), the field and the keys: at most 15 672 bytes (15 700 for
   a trashed entry), exact figures in the specification. A vector pins the worst case. The user is told which entries were changed this way.
4. Secrets, slots and the keyring stay as they are. The state record keeps `migratedFrom` and
   `migratedAt` of an earlier update unchanged, gets the backup in `preUpdateBackups`, and records
   the update in the new key `formatUpdates`: an array of `{"from": 6, "to": 7, "at": instant}`
   (format 7 adds this key to F6 §11; a future update appends to it). The update does **not** touch
   `recoveryCode` (the helper that updated format 5 sets it; this one must not).
5. Write the manifest of format 7 (generation + 1) and set `user_version = 7`.

**Older versions.** 2.x before this release sees format 7 as `TOO_NEW` (DESIGN 9.11): it writes
nothing and names the backup. The row `7 → <the release>` goes into `VaultFormat.FIRST_VERSION` in
the same release. Users of a synced folder update every computer (UR 15.5), as with format 6.

**Version number.** Not breaking for a user on one computer (the app updates the file and keeps a
backup), breaking for older installations reading the same file. Decided: a minor release with a
clear note in the release notes (section 14).

## 11. Threat model additions

Attacker capabilities as in DESIGN 1 and UR 12: a copy of the vault file that the attacker may
change and hand back, a local process of another user, a malicious web page in the same browser, a
malicious import file or attachment, an older Hatchlock writing to the same file, and a sync service
that restores old copies.

| Threat | Measure |
|---|---|
| Hidden values in lists, logs, the page | hidden and TOTP values only on explicit request; TOTP secrets reach the page only when added, edited or shown on request; lists carry only `hint` (cards) |
| Records swapped, rolled back, dropped, added | every entry, secret, tombstone and header in the manifest by hash; chunks by id and pinned by the header `digest`; reference checks (6.2) |
| An older or other implementation damages new data | strict keys, `ext`/`crit` on entry, field and URL (8.1); unknown kinds read-only; unknown fields kept with their references; reader rules separate from writer rules (3.3, 3.6, 4.1); `ext` never holds references |
| Imported file plants future meaning or ids | importers drop `ext`/`crit` and assign new ids (8.2) |
| Memory exhaustion | format limits for attachments (7.1); no chunk read on unlock; heap check at 80 % before transfers and imports; upload body limit; TOTP polling once per period; re-prompt grace window (4.2) |
| Malicious import file | importers bound every KDF parameter before running it (a KDBX Argon2 memory of at most 1 GiB drawn from the shared KDF pool, iterations and AES-KDF rounds bounded, as the age work factor in DESIGN 9.10), read archives with caps on entry count and total size (40 MiB) and refuse path traversal, enforce the limits of 3.5 and 7.1 before allocating, and run the heap check before the preview |
| Malicious attachment | opaque bytes; saved only as a download through an `application/octet-stream` Blob and `<a download>`; never rendered, never a `blob:` navigation; names without format characters or path syntax (7.2, 7.4) |
| Someone at an unattended session | `reprompt` guards showing, copying and exporting passwords and hidden values and the changes that would bypass it (4.2); export needs re-entry anyway |
| TOTP secret in the same vault | owner decision with an explicit notice and a documented second-vault setup (4.1) |
| Card number hint | four digits, cards only, can be turned off (3.3) |
| Trash keeps deleted data | stated in the UI; *Delete for good* purges at once; purge removes secrets, headers and chunks; `secure_delete` overwrites the freed pages |
| Sync restores a deleted entry | tombstones, never dropped in format 7 (5) |
| Rollback of the whole file | out of scope, as before (DESIGN 9.7) |

## 12. Review

### 12.1 Author's review while drafting

Checked against the attacker model of section 11, plus "a careless later developer" and "a second
implementation that reads the text literally". Resolved in revision 0:

| # | Finding | Severity | Resolution |
|---|---|---|---|
| R1 | Unknown top-level keys kept verbatim would be hard to get byte-exact in two implementations. | high | Unknown keys stay refused; extension only through `ext` and `crit` (8.1). |
| R2 | A secret referenced only by a field of an unknown kind would look orphaned. | high | Every `secret`/`secrets` counts as a reference (6.2, 8.4). |
| R3 | Hashing every chunk on unlock costs up to 32 MiB per unlock under the Epsilon GC. | medium | Chunks by id in the manifest; contents checked on download (7.3). |
| R4 | An HTML or SVG attachment opened in the app's origin could run script. | high | Download only, never rendered (7.4). |
| R5 | `rev` overflow; a writer that forgets to raise it. | low | Bound 2^53 − 1; one place in the code writes entry records; a test covers every write operation. |
| R6 | Trash purge on the wall clock. | low | Accepted (5). |
| R7 | Card hint visible in lists. | low | Cards only, four digits, can be turned off (3.3). |
| R8 | Malicious `otpauth` parameters. | medium | Bounds and normalisation on write (4.1). |
| R9 | Tombstones make the file grow. | low | About 150 bytes each; dropping is left to the sync concept (5). |
| R10 | A crash during the update. | medium | One transaction after a verified backup; the fixture test kills the process at every step (10). |

### 12.2 Independent adversarial review

One round of review of revision 0 by a reviewer who had not written it, against the format 6
specification, DESIGN.md, the update rules and the code. Every finding was checked against the code
or the text before it was accepted. All are resolved in revision 1:

| # | Finding | Severity | Resolution |
|---|---|---|---|
| A1 | Nothing in the file linked an attachment to its entry: a reader could not compute the header's associated data, per-entry limits and `rev` were undefined, a detach was invisible to a sync. | high | `attachments` in the entry JSON; every header referenced exactly once by the entry named in its aad (3.1, 6.2). |
| A2 | The update could not always fit: the format 6 byte limit counted only the field values, and entries of formats 2–5 had only the record limit; a failed update would repeat at every unlock. | high | The writer limit does not apply to the update; notes move into a hidden field when needed, with a bound that always fits and a vector (10). |
| A3 | Anticipated extensions broke the format's own reader rules (unknown roles, password keys on unknown kinds, `value`/`secret` on unknown field kinds, the passkey example's `crit`), so older readers would refuse the whole vault. | high | Reader rules stated separately and permissively for unknown kinds, field kinds and roles (3.1, 3.3); example corrected (8.5). |
| A4 | `ext` could not hold references: a later feature that pointed at a secret from `ext` would be refused as an orphan. | high | `ext` never refers to records; `secrets` on fields carries several references for later field kinds (3.3, 8.1 rule 6). |
| A5 | Chunk contents were bound to nothing the manifest covers; immutability was assumed, not enforced. | medium | Header `digest`: SHA-512 of the plaintext, checked before serving (7.2, 7.3); importers assign new ids (8.2). |
| A6 | Unlock did not check that the chunks of an attachment are complete; "the last one shorter" was wrong for exact multiples. | medium | Exact chunk set and `chunks = ceil(size / 16 000)` on unlock; last chunk 1 to 16 000 bytes (6.2, 7.2). |
| A7 | The download path did not match the app (token header, so `fetch` and Blob); `mediaType` contradicted the allow-list; names allowed `"` and bidirectional overrides. | medium | Blob always `application/octet-stream`, `<a download>`, no `blob:` navigation; no media type stored; strict name rules (7.2, 7.4). |
| A8 | Attachment limits were Java writer limits only; the native apps could write files the Java app cannot carry. | medium | Format limits for every writer and reader; larger files need a new format (7.1, 8.6). |
| A9 | The heap check at 85 % equalled the server's stop. | medium | Estimated cost plus used heap must stay below 80 % (7.4). |
| A10 | Re-prompt cost one Argon2id run per reveal; TOTP polling counted as activity and kept the vault unlocked. | medium | Two-minute grace window; TOTP requests once per period and not counted as activity (4.1, 4.2). |
| A11 | Import threats were incomplete: attacker-chosen KDF parameters in KDBX or encrypted exports, archive sizes, imported `ext`/`crit`, kept ids. | medium | Bounded KDF parameters on the shared pool, archive caps, heap check before preview, no `ext`/`crit`, new ids (8.2, 11). |
| A12 | `ext`/`crit` had gaps: no `crit` on fields and URLs, deleting an object with `ext`, a URL rule surviving a URL edit, re-key blocked by one entry, restore not covered. | medium | `crit` on fields and URLs; removal rule; dependent properties are critical or record what they belong to; re-sealing always allowed; restore listed (8.1). |
| A13 | Implementations could diverge: duplicate keys accepted by the entry codec, unbounded `ext` depth and numbers, Unicode case folding and NFC as reader checks. | medium | Strict duplicate detection everywhere (2); depth and literal limits, literals kept (8.1); tag rules are writer rules using the full lowercase mapping (3.6). |
| A14 | Re-prompt could be bypassed by clearing the flag, changing a hidden field to text or the kind, or asking for a TOTP code. | medium | Re-entry needed for all of these (4.2). |
| A15 | Tombstones dropped on the wall clock could let a stale copy resurrect entries; the purge ran on non-interactive unlocks and on two synced computers. | low | Tombstones are never dropped in format 7; purge only on interactive unlocks; double purge left to the sync concept (5, 9.1). |
| A16 | Update details: backup name, `migratedFrom` range, the format 5 helper that marks the recovery code as due, lost update history, unknown slots. | low | Name by target format; new `formatUpdates` key, `recoveryCode` untouched; no update while a slot is unknown (10). |
| A17 | TOTP: parsing through `String`, an untrue "never reaches the browser", undefined base32 trailing bits, reader checks that need decrypted secrets, one bad TOTP failing a whole import. | low | Byte-level parser; claim corrected; trailing-bit rule with vectors; reader checks only when computing; importers skip with a warning (4.1). |

The reviewer's list of ambiguities (required versus optional keys, `hint` on TOTP fields, field
`rev`, the layout of the manifest, characters versus code units, kind changes, `rev` on re-sealing,
the exact byte count, date validity, trashed attachments in the vault limit, duplicates in `crit`,
the memory estimate) is resolved in sections 2, 3.1–3.8, 5, 6.1 and 7.1.

No high or medium finding is open.

### 12.3 Review of the specification

A second independent review of the format specification (`docs/vault-format-7.md`) found 16 points
(no high, six medium), all resolved there (section 23.1).

## 13. Implementation plan (short)

1. Format 7 in the core and the command line: codec v2, secrets for fields, tombstones,
   attachments, `ext`/`crit`, the update from 6, `docs/vault-format-7.md`, the row in
   `VaultFormat`. One release.
2. Vectors and fixtures for format 7, before any second implementation reads them.
3. The web app, one change per feature: kinds; fields and websites; TOTP; tags and favourites;
   trash; expiry; attachments.
4. Importers and the full export use the new model (Bitwarden JSON, 1PUX, Proton Pass, KDBX).
5. The native core reads format 7.

## 14. Owner decisions

Decided (December 2026):

* One format change for all of it; no folders, only tags; small attachments; `ext`/`crit` for
  later additions.
* This concept comes before the folder-sync concept, which merges format 7 entries; the native
  core reads formats 6 and 7.
* TOTP in the same vault is allowed, with a notice and a documented second-vault setup.
* Format 7 ships in a minor release, with a clear note in the release notes.
* The card hint is on by default; a vault setting turns it off.
* The re-prompt grace window is two minutes.

## 15. Later or rejected

* **Folders** as their own hierarchy: rejected (owner decision); a saved tag filter in the UI.
* **Large attachments, previews in the page:** rejected for format 7 (7.1); a later format for the
  native apps, which free memory, may raise the limits.
* **Field references** (KeePass `{REF:…}`): later, as a field kind with `crit`.
* **Passkeys:** later, as a field kind (8.5), with the browser extension.
* **Markdown in notes:** a rendering question for the UI, not the format.
* **Per-site password rules and URL matching rules:** later, in `ext` of the URL object.
