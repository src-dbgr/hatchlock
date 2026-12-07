# Vault format 6: specification

*Status: the format written by Hatchlock 2.0 and later (`PRAGMA user_version = 6`). This
document describes the file independently of the Java code: everything a second
implementation (for example the planned Rust core of the native apps) needs to read, verify
and write a vault. The Java implementation is the reference; where this text and the code
disagree, that is a bug in one of them. Known-answer vectors pin every construction
(section 16). Design reasons and the threat model are in [DESIGN.md](../DESIGN.md), section 9,
and in the concept [docs/concepts/unlock-and-recovery.md](concepts/unlock-and-recovery.md).*

## 1. Conventions

* `||` is concatenation. All integers are **unsigned and big-endian** unless stated.
* Byte strings in examples and vectors are lower-case hexadecimal. `hex(x)` is the
  lower-case hex text of `x` (two characters per byte, no separator).
* Labels and associated data are ASCII byte strings, written in quotes; `\0` is the byte
  `0x00`. Labels never change. The prefix `seed-perm-pw-mgr` is the original name of the
  project and stays in every label.
* "Random" means a cryptographically secure generator (the reference uses NIST SP 800-90A
  Hash_DRBG with SHA-256, seeded by the operating system, with prediction resistance).
* An implementation that finds anything this document calls invalid refuses the vault as
  damaged (it does not try to repair it), unless a rule says that a value is to be kept as
  it is (sections 4.3, 11, 14).

## 2. Primitives

| Name | Definition |
|---|---|
| `SHA-512`, `SHA-256` | FIPS 180-4 |
| `HMAC(key, m)` | HMAC-SHA-512 (RFC 2104), 64-byte output |
| `HKDF-Extract(salt, IKM)` | RFC 5869 with HMAC-SHA-512: `HMAC(salt, IKM)`; an empty salt is 64 zero bytes |
| `HKDF-Expand(PRK, info, L)` | RFC 5869 with HMAC-SHA-512: `T(i) = HMAC(PRK, T(i-1) || info || i)`, `i` one byte from 1, output the first `L` bytes of `T(1) || T(2) || …`; `L ≤ 255 · 64 = 16 320` |
| `Argon2id(P, S, m, t, p)` | RFC 9106, version `0x13`, type Argon2id, memory `m` KiB, `t` passes, `p` lanes, secret `K` empty, associated data `X = "seed-perm-pw-mgr/v1/argon2id"`, tag length 64 |

**Argon2id parameters** come from the file and are checked **before** any run, so that a
manipulated file can make the program neither cheap nor slow. Valid: `65 536 ≤ m ≤ 2 097 152`,
`1 ≤ t ≤ 16`, `1 ≤ p ≤ 16`, `m · t ≥ 196 608` and `m · t ≤ 8 388 608`. Default for new vaults
and slots: `m = 1 048 576` (1 GiB), `t = 2`, `p = 4`.

**Passphrases** (the master passphrase) enter Argon2id as `P = UTF-8(NFC(passphrase))`:
Unicode normalisation form C, then UTF-8. An empty passphrase is invalid.

## 3. The file

A vault is a SQLite 3 database file (https://sqlite.org/fileformat.html).

* `PRAGMA user_version` (bytes 60–63 of the header) is `6`.
* The journal mode is `DELETE`, never write-ahead logging: header bytes 18 and 19 are `1`.
  A reader refuses a file in WAL mode. (Hatchlock up to 1.4 runs `PRAGMA journal_mode =
  DELETE` on any file it opens, which would convert a WAL file; format 6 and every later
  format therefore never use WAL.)
* Writers use `PRAGMA secure_delete = ON` (freed pages are overwritten with zeros) and keep
  the file readable by the owner only (mode `600` where the system has it).
* The schema contains exactly these four tables and their automatic primary-key indexes
  (`sqlite_autoindex_slots_1`, `sqlite_autoindex_entries_1`, `sqlite_autoindex_secrets_1`); no other table, index, view or trigger (the statistics tables `sqlite_stat1` and `sqlite_stat4` that `ANALYZE` adds are allowed: data only). A reader runs with
  `PRAGMA trusted_schema = OFF` and does not depend on the text of the schema, only on the
  table and column names below (a vault updated from format 5 and a new vault have different
  `CREATE` texts). A reader checks `sqlite_master` on every unlock, in the same read
  transaction as the records, and a writer before every update of the format: a trigger, view,
  index or table that is not listed here refuses the vault (`trusted_schema = OFF` keeps
  functions from running, not triggers); so does every write transaction.

```sql
CREATE TABLE vault (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    token_salt BLOB NOT NULL,          -- 32 bytes: salt of the vault's own tokens (section 12)
    kdf_memory_kib INTEGER NOT NULL,   -- m, t, p: parameters of the vault's own tokens, and the
    kdf_iterations INTEGER NOT NULL,   -- default for new master and recovery slots
    kdf_parallelism INTEGER NOT NULL,
    keyring_record BLOB NOT NULL,      -- sealed keyring (section 10)
    state_record BLOB NOT NULL,        -- sealed state (section 11)
    manifest_record BLOB NOT NULL,     -- sealed manifest (section 13)
    created TEXT NOT NULL);            -- ISO-8601 instant; informational, not authenticated
CREATE TABLE slots (
    id BLOB PRIMARY KEY,               -- 16 random bytes
    kind INTEGER NOT NULL,             -- 1 master, 2 passkey, 3 recovery, 4 device (section 4)
    params BLOB NOT NULL,              -- section 4.2
    wrapped BLOB NOT NULL,             -- seal(SK, aad, DK), section 4.4
    meta BLOB NOT NULL);               -- seal(RK, "vault-slot-meta/" || hex(id), JSON), section 4.5
CREATE TABLE entries (id TEXT PRIMARY KEY, record BLOB NOT NULL);   -- section 8
CREATE TABLE secrets (id TEXT PRIMARY KEY, record BLOB NOT NULL);   -- section 9
```

The `vault` table has exactly one row (`id = 1`). Every value is written through bound
parameters.

## 4. Key slots

The vault has one random **data key** `DK` (64 bytes). Every slot wraps the same `DK` under
a **slot key** `SK` derived from what the user holds. Opening a slot's `wrapped` record is the
check of that secret: a wrong secret fails the 512-bit tag.

### 4.1 Kinds

| `kind` | Name (in the aad) | Number per vault | Unlocks |
|---|---|---|---|
| 1 | `master` | 0 or 1 | master passphrase, optionally with a key file |
| 2 | `passkey` | 0 to 16 | WebAuthn PRF output of a passkey |
| 3 | `recovery` | exactly 1 (0 only while the recovery code is due, 4.6) | recovery code (the recover flow only) |
| 4 | `device` | 0 to 16 | device key of a native app |

`kind` is an integer from 1 to 255. A value outside that range is invalid. A kind this
document does not define is **unknown** (written by a later version of the format, section 14).

### 4.2 Parameters

`params` starts with a version byte, which is `1` in format 6, followed by fixed-length
fields; a field of variable length has a 2-byte length prefix. The encoding is exact:
no trailing bytes, no other lengths.

| Kind | `params` | Length |
|---|---|---|
| master | `01` · kek salt (32) · m (4) · t (1) · p (1) · key file flag (1: `00` none, `01` yes) · key file id (8, only if the flag is `01`) | 40 or 48 |
| passkey | `01` · credential id length n (2, 1 ≤ n ≤ 1023) · credential id (n) · prf salt (32) | 35 + n |
| recovery | `01` · recovery salt (32) · m (4) · t (1) · p (1) · sequence number (4) | 43 |
| device | `01` · platform (1: `01` macOS, `02` iOS) | 2 |

Argon2id parameters in `params` are checked as in section 2 when they are decoded, before
any run. A slot whose parameters a reader **does not understand** — an unknown kind, a
version byte other than `1`, or a platform other than 1 and 2 — is not damaged: it was
written by a later version (section 14). A slot of a defined kind with version `1` and any
other deviation (wrong length, flag other than 0 or 1, parameters out of bounds, empty
`params`) is invalid.

### 4.3 Associated data

```
aad = "vault-slot/" || kind name || "/" || hex(id) || "/" || hex(SHA-512(params))
```

For example `vault-slot/master/00112233445566778899aabbccddeeff/` followed by 128 hex
digits. The aad binds the wrapped key to the kind, the id and every public parameter: a
changed salt, credential id, key file flag or platform, or a wrap moved to another slot,
fails the tag. Slots of an unknown kind have no aad a reader could compute; they are kept as
they are and never opened.

### 4.4 Slot keys

```
master    KEK  = Argon2id(P = UTF-8(NFC(master passphrase)), S = kek salt, m, t, p)
          SK_M = KEK                                                                without key file
          SK_M = HKDF-Expand(HKDF-Extract(salt = key file key (32), IKM = KEK),
                             "seed-perm-pw-mgr/v1/vault/kek-with-keyfile", 64)       with key file
passkey   SK_P = HKDF-Expand(HKDF-Extract(salt = slot id (16), IKM = PRF output (32)),
                             "seed-perm-pw-mgr/v1/vault/slot/passkey", 64)
recovery  SK_R = HKDF-Expand(Argon2id(P = recovery secret (32 raw bytes), S = recovery salt, m, t, p),
                             "seed-perm-pw-mgr/v1/vault/slot/recovery", 64)
device    SK_D = HKDF-Expand(HKDF-Extract(salt = slot id (16), IKM = device key (32)),
                             "seed-perm-pw-mgr/v1/vault/slot/device", 64)

wrapped   = seal(SK, aad, DK)                                                         section 7
```

* **Key file.** 32 random bytes `k`. Text form, as stored in a `.key` file:
  `"spmk1:" || base64url(k || first 4 bytes of SHA-256(k))` without padding (54 characters),
  usually followed by a line break; whitespace is ignored when reading, a wrong checksum is an
  error. Its id in the master slot's parameters:
  `first 8 bytes of SHA-512("seed-perm-pw-mgr/v1/keyfile-id\0" || k)`. Before running Argon2id,
  a reader compares the id of the key file it was given with the slot's id (to say "wrong key
  file" instead of "wrong master"); the slot key still mixes in the whole key.
* **Passkey.** The PRF output of the WebAuthn PRF extension with `eval.first = prf salt`
  (32 bytes); `rp.id` is `localhost`, user verification required. The credential id is sent in
  `allowCredentials`. (Passkey slots are used from a later version on; their construction is
  fixed now.)
* **Recovery code.** The secret is 32 random bytes; the code the user writes down encodes the
  secret and a checksum (4.4.1) and is not part of the file. Argon2id gets the 32 raw bytes, not
  the text; its parameters are those of the slot (the reference writes the vault's parameters).
  The sequence number counts new codes (1 for the first code, one more for each that replaces
  it).
* **Device.** 32 random bytes kept in the platform keychain of one device, never in the file.
  (Used by the native apps.)

The plaintext of `wrapped` is exactly 64 bytes (`DK`); any other length is invalid.

#### 4.4.1 The recovery code

```
secret = 32 random bytes
check  = first 19 bits of SHA-256("spmr1" || secret)             "spmr1": 5 ASCII bytes, no colon
bits   = secret (256 bits) || check (19 bits)                    275 bits, most significant bit first
code   = 55 characters: each 5 bits of `bits`, in order, as a character of
         "0123456789ABCDEFGHJKMNPQRSTVWXYZ" (Crockford base32; no I, L, O, U)
text   = "spmr1:" || the 55 characters in 11 groups of 5, joined by "-"
```

For example the secret `0x00…00` (32 zero bytes) has a check of its own and its text starts
`spmr1:00000-…`; the vectors (section 16) give complete examples. There is no padding: 256 + 19 =
275 = 55 · 5.

**Reading** a typed code (every implementation must accept exactly these forms):

1. Leading white space is ignored; then a prefix `spmr1:` in any case is removed if present. The
   prefix needs its colon; without it the letters count as characters of the code.
2. White space and `-` are ignored anywhere. White space is exactly U+0020 (space), U+0009 (tab),
   U+000A and U+000D (line breaks); any other space character (a no-break space, U+00A0, for
   example) is an invalid character under rule 3, so that every reader accepts the same codes.
3. Letters are read in either case. `O` counts as `0`, `I` and `L` as `1` (Crockford's
   aliases). Any other character outside the alphabet, `U` included, is invalid; the group of the
   first such character is reported (the position among the characters read so far, divided by
   5, plus 1).
4. Exactly 55 characters must remain.
5. The last 19 bits must equal the check of the first 256. Otherwise the code has a typo: the
   reader tries every single substitution (each of the 55 positions with each of the 31 other
   values) and, if every candidate that passes lies in one group (1 to 11), names that group;
   otherwise none. A reader never corrects a code silently.

The checksum is checked before any key derivation, so a typo is reported without an Argon2id
run. A typed code that passes the checksum but does not open the slot is a wrong code.

**Confirming a new code.** Before a code is stored, the user types two groups the program
chooses at random (two different numbers from 1 to 11); a typed group is read like a code (case,
white space, hyphens, aliases) and compared with the group of the code.

### 4.5 Slot meta

`meta = seal(RK, "vault-slot-meta/" || hex(id), JSON)` with `RK` from section 6. The JSON is
an object; its keys, all optional:

| Key | Type | Meaning |
|---|---|---|
| `label` | string | what the user calls the slot ("iPhone"); `""` if none |
| `created` | string | when the slot was written (ISO-8601 instant, UTC) |
| `transports` | array of strings | WebAuthn transports of a passkey |

Readers ignore keys they do not know and reject a known key of another type. A meta record is
written once, with its slot, and never rewritten: a slot is replaced as a whole, with a new id.
The reference writes `{"label":"","created":"…"}` for master slots.

### 4.6 The slot set

Allowed sets: one recovery slot and a master or at least one passkey besides it — `{M, R}`,
`{M, R, P…}`, `{R, P…}` — each with any number of device slots. `{M}` (with device slots) is
allowed only while the recovery code is due (the state key `recoveryCode`, section 11): the
transient set of a vault updated from format 5, and of vaults created by the first builds of
format 6, before recovery codes existed. New vaults are created with a master and a recovery
slot in their first transaction and never have the key. A writer checks the set on every change
of the slots, in the same transaction, and removes the key `recoveryCode` in the transaction that
adds the recovery slot; a reader refuses a vault with more than one master or recovery slot.
Replacing the recovery code removes the old recovery slot and adds the new one in one
transaction; the recover flow does the same with the master slot and the recovery slot together.

## 5. Unlock

1. Read the master slot (exactly one slot of kind 1; none: the vault cannot be opened with a
   master passphrase). Decode its parameters (section 4.2) and check the key file id.
2. Derive `KEK` and `SK_M`, open `wrapped` with the aad of the slot: `DK`. A failed tag is a
   wrong master passphrase (or a wrong key file).
3. Derive `RK` and verify everything in **one read transaction** (section 13): the manifest
   must describe exactly the rows of the file. Then open every slot meta, the state record,
   the keyring and every entry, and check the references (section 13.2). Any failure: the
   unlock fails and every key is wiped.

Before the manifest has verified, everything read from the file is untrusted: it is used only to
choose the slot and to run the KDF with bounded parameters; nothing is written and nothing is
shown as trusted.

The **recovery slot** is opened the same way (the typed code read and its checksum checked as in
4.4.1, then `SK_R`, then step 3), but only to set a new master and a new recovery code: the
reference then refuses every other operation until both are written in one transaction, which
removes the old master and recovery slots (DESIGN.md 9.12). A recovery code is never accepted in
place of the master.

## 6. Data key and record key

```
DK = 64 random bytes, created once per vault
RK = HKDF-Expand(DK, "seed-perm-pw-mgr/v1/vault/record-key", 64)
```

`DK` is uniformly random, so no HKDF-Extract. While a vault is unlocked, an implementation
needs to hold `DK` and `RK` only; nothing derived from the master passphrase.

## 7. Record encryption (`seal`, `open`)

```
seal(key (64), aad, plaintext):
  nonce      = 32 random bytes, new for every seal
  k          = HKDF-Expand(key, "seed-perm-pw-mgr/v1/vault/record\0" || nonce, 128)
  encKey     = k[0..64), macKey = k[64..128)
  ciphertext = plaintext XOR HKDF-Expand(encKey, "seed-perm-pw-mgr/v1/vault/keystream", |plaintext|)
  tag        = HMAC(macKey, 0x01 || uint16 |aad| || aad || nonce || ciphertext)
  record     = 0x01 || nonce || ciphertext || tag (64)
```

* The version byte is `0x01`; the aad (at most 65 535 bytes) is authenticated but not stored.
* `open` checks the length (at least 97 bytes), the version and the tag, in constant time,
  **before** it decrypts anything.
* The plaintext has at most 16 320 bytes (255 HKDF blocks of keystream). An empty plaintext
  is allowed (the keystream is empty).

### 7.1 The records of format 6

| Record | Column | Sealed under | aad | Plaintext |
|---|---|---|---|---|
| slot wrap | `slots.wrapped` | `SK` of the slot | `vault-slot/…` (4.3) | `DK` (64 bytes) |
| slot meta | `slots.meta` | `RK` | `vault-slot-meta/` hex(id) | JSON (4.5) |
| entry | `entries.record` | `RK` | the entry id (36 ASCII characters) | JSON (8) |
| secret | `secrets.record` | `RK` | entry id `/secret/` secret id | UTF-8 of one stored password (9) |
| keyring | `vault.keyring_record` | `RK` | `vault-keyring` | binary (10) |
| state | `vault.state_record` | `RK` | `vault-state` | JSON (11) |
| manifest | `vault.manifest_record` | `RK` | `vault-manifest` | binary (13) |

## 8. Entries

**Id.** A UUID in its canonical lower-case text form (`8-4-4-4-12` hex digits, 36
characters); any other spelling is invalid. The same text is the row id and the aad.

**JSON.** One object, UTF-8, exactly these keys in this order as the reference writes them
(readers accept any order):

```json
{"site":"github.com","url":"","username":"octo","notes":"","token":"spm1:…","secret":null,
 "history":[{"token":"spm1:…","secret":null},{"token":null,"secret":"5f0c1a2b-…"}],
 "created":"2026-12-06T10:00:00.123456Z","updated":"2026-12-06T10:00:00.123456Z"}
```

| Key | Type | Rule |
|---|---|---|
| `site` | string | required, 1 to 200 UTF-16 code units after stripping surrounding white space |
| `url`, `username` | string | 0 to 2 000 and 0 to 200 code units, stripped; `""` if absent |
| `notes` | string | 0 to 4 000 code units, kept as typed |
| `token`, `secret` | string or `null` | the current password: exactly one is set. `token` is a token in its text form (section 12) for a generated password; `secret` the id of a secret record (canonical UUID) for a stored one |
| `history` | array | previous passwords, newest first, at most 5; each `{"token":…,"secret":…}` with exactly one set |
| `created`, `updated` | string | ISO-8601 instants in UTC with `Z` and 0, 3, 6 or 9 fraction digits |

* **Unknown keys are refused.** The reference rejects an entry with a key it does not know
  (Jackson `FAIL_ON_UNKNOWN_PROPERTIES`), as well as trailing data after the object. Format 6
  therefore cannot gain entry keys: a new key is a new format (rule 4 of section 14).
* **Text** must be valid UTF-16 (no unpaired surrogates). **Escaping**, as the reference
  writes it: `"` and `\` as `\"` and `\\`; `\b`, `\f`, `\n`, `\r`, `\t`; other control
  characters below `0x20` as `\u00XX` (upper-case hex digits); characters outside the Basic
  Multilingual Plane as two `\uXXXX` escapes of their surrogate pair; every other character as
  its UTF-8 bytes (`/` and `0x7F` are not escaped). Readers accept any valid JSON escaping.
* **Byte limit.** The four descriptive fields together may take at most 14 000 bytes **as
  stored**, counted with the escaping above: 1 byte per ASCII character, 2 for `"`, `\` and
  the five short escapes, 6 for other control characters, 2 or 3 for other characters of the
  Basic Multilingual Plane, 12 for a character outside it. This leaves room for a full
  history, so that a valid entry always fits into one record (16 320 bytes). A writer refuses
  a larger entry; a reader applies the character limits but not the byte limit (entries of
  earlier versions had only the record limit).

## 9. Stored passwords (secrets)

`secrets.id` is a canonical UUID; the plaintext is the UTF-8 encoding of the password (1 to
4 096 UTF-16 code units, valid UTF-16). Every secret belongs to exactly one place in exactly
one entry (its current password or one previous password); a secret no entry refers to, or two
references to one secret, make the vault invalid.

## 10. Keyring

The keys of tokens the vault cannot derive from `DK` (imported tokens, the former data key of
a re-key). Plaintext: a sequence of 102-byte entries, at most 160:

```
salt (32) || m (4) || t (1) || p (1) || key (64)
```

A key belongs to every token with this salt and these parameters; each (salt, m, t, p) occurs
once. The parameters are checked as in section 2. Every token of every entry (current and
previous) that is not the vault's own (section 12) must have its key in the keyring.
Writers drop keys no token needs any more and accept at most 159 keys of imported tokens. A writer refuses an imported token whose salt is the Argon2id salt of a slot (the master slot's kek salt, a recovery salt): the import would put that slot's key into the keyring.

## 11. State record

A JSON object: everything the vault remembers besides its entries and slots. Keys of format 6,
all optional:

| Key | Type | Meaning |
|---|---|---|
| `migratedFrom` | integer 2 to 5 | the format before the vault was updated to 6; absent for a vault created as 6 |
| `migratedAt` | string, instant | when that update ran |
| `recoveryCode` | object `{"requiredSince": instant}` | the mandatory recovery code is due since then (a vault without recovery slot); removed in the transaction that adds the recovery slot. The grace period for non-interactive runs (14 days, compared with the local wall clock) is counted from it |
| `preUpdateBackups` | array of `{"file": string, "fromFormat": integer, "created": instant}` | copies saved before an update of the format, with their absolute path |
| `rotation` | object `{"since": instant, "entries": [entry id, …]}` | the open rotation list of a re-key (used from a later version on) |

* Duplicate keys and trailing data are invalid; a known key with a value of the wrong type is
  invalid.
* **Keys a reader does not know are kept unchanged** when it rewrites the record (section 14,
  rule 3): an implementation keeps the parsed JSON values and changes only the keys it owns.
  Numbers keep their value (the reference keeps them as arbitrary-precision numbers).
* The whole record must fit into one record plaintext (16 320 bytes).

## 12. Tokens and passwords

The vault's own tokens carry `vault.token_salt` and the vault parameters (`kdf_memory_kib`,
`kdf_iterations`, `kdf_parallelism`); their password key is `DK` itself. Other tokens use the
key from the keyring. For a token with key `K`:

```
info     = "seed-perm-pw-mgr/v1/password\0" || body(token)
stream   = HKDF-Expand(K, info, …) as a byte stream (at most 16 320 bytes)
password = Encode(stream, policy)                                          DESIGN.md 2.3
body     = 01 · m (4) · t (1) · p (1) · salt (32) · seed (32) · length (1, 8..128)
           · classes (1: bit 1 lower, 2 upper, 4 digits, 8 symbols)
text     = "spm1:" || base64url(body || first 4 bytes of SHA-256(body)) without padding
```

The alphabet is the concatenation, in this order, of the selected classes:
`abcdefghijklmnopqrstuvwxyz`, `ABCDEFGHIJKLMNOPQRSTUVWXYZ`, `0123456789`,
``!#$%&()*+,-./:;<=>?@[]^_{|}~``. `Encode` takes a byte `b` and uses `alphabet[b mod n]` only
if `b < 256 − (256 mod n)`; a candidate of `length` characters that misses a selected class is
discarded as a whole and the next one is drawn from the same stream (DESIGN.md 2.3, 5).

## 13. Manifest

### 13.1 Encoding

```
manifest = generation (8) || entry count (4) || secret count (4) || slot count (4) || digest (64)   84 bytes
digest   = SHA-512( "seed-perm-pw-mgr/v1/vault/manifest-slots"
                    || SHA-512(token_salt (32) || m (4) || t (1) || p (1))
                    || SHA-512(keyring record)
                    || SHA-512(state record)
                    || for each slot, sorted by id (unsigned bytes):
                           id (16) || kind (1) || SHA-512(params) || SHA-512(wrapped) || SHA-512(meta)
                    || for each entry, sorted by id (ASCII): id (36) || SHA-512(entry record)
                    || for each secret, sorted by id (ASCII): id (36) || SHA-512(secret record) )
```

The hashes are over the **sealed** records as stored. `generation` is a signed 64-bit value
that must not be negative; it grows by one with every write transaction. The plain columns
`token_salt` and the parameters are covered directly; `created` is not covered (informational).
Slots of unknown kinds are covered like all others.

### 13.2 Verification

On unlock the manifest is opened with `RK`, and the reader recomputes it from the rows it read
**in the same read transaction**: the counts and the digest must be equal. Then:

* every entry id and secret id is canonical; every entry decodes (section 8);
* every secret is referenced exactly once (section 9);
* every foreign token's key is in the keyring (section 10);
* every slot of a defined kind has valid parameters; at most one master and one recovery slot;
* every slot meta and the state record open and decode.

Any failure: the vault is refused as damaged or tampered with. Detected this way: a removed,
inserted, swapped, edited or rolled-back slot, entry, secret, keyring or state record, records
of another vault, and changed token parameters. Not detected (out of scope): a rollback of the
whole file to an earlier consistent copy.

## 14. Writing, and rules for later versions

* **One transaction per operation.** Every write replaces the changed rows and the manifest
  (generation + 1) in one SQLite transaction; a crash leaves the previous state.
* **Slots are never rewritten.** A writer adds and removes whole slots; it never changes a slot
  in place, and never drops or rewrites a slot it does not understand.
* **A new master slot** (new or changed master, key file on, off or replaced) needs the master
  passphrase typed in that operation, a new slot id, a new meta record, and a new kek salt when
  the master changes (the reference keeps the salt when only the key file changes). The old
  master slot is removed in the same transaction.

Rules for later format changes (concept 15.7):

1. Format 6 defines all four slot kinds and the state keys of section 11 from the start, so every
   reader of format 6 reads, keeps and verifies everything later versions of format 6 write.
2. **A slot a reader does not understand** (section 4.2) makes the vault **read-only** for that
   reader: it can be unlocked through a slot it understands and read, and nothing is written.
3. **State keys a reader does not know** are kept unchanged when it rewrites the state record.
4. **Anything a reader of format 6 could damage** — a new entry key, a new record type, a change
   of an existing construction — needs a new `user_version`, with a verified backup before the
   update and a new row in the format-to-version table of the reference (`VaultFormat`).

## 15. Updating a format 5 vault

Format 5 (written by Hatchlock 1.0 to 1.5, described in DESIGN.md 9 of those versions) has the
columns `kek_salt`, `wrapped_dk` and `key_file_id` in `vault`, no `slots`, no `state_record`,
and an 80-byte manifest with the label `seed-perm-pw-mgr/v1/vault/manifest`. Its unlock key `UK`
is exactly `SK_M`. The update, after the full verification of the format 5 vault and a verified
backup, in **one transaction**:

1. Create `slots`; insert the master slot: a new random id, `params` from the old kek salt, the
   vault parameters and the key file id, `wrapped = seal(UK, aad, DK)` (no new Argon2id run,
   `DK` unchanged, no record re-encrypted), and a meta record.
2. Create the new `vault` table, copy `token_salt`, the parameters, `keyring_record` and
   `created`, write the state record (`migratedFrom`, `migratedAt`, `recoveryCode`,
   `preUpdateBackups`) and the format 6 manifest with generation + 1; overwrite `kek_salt` and
   `wrapped_dk` with zeros, drop the old table, rename the new one to `vault`; set
   `user_version = 6`.

Formats 2 to 4 are first migrated to 5 in a transaction of their own (DESIGN.md 9.9). The
backup, the conditions for an update and what happens when it cannot be done are in DESIGN.md
9.9.

## 16. Test vectors and fixtures

* `src/test/resources/vectors/format6-vectors.json`: known answers for Argon2id with NFC input
  and the program's associated data, every slot parameter encoding, associated data, `SK_M`
  with and without key file (with the key file's id and text), `SK_P`, `SK_R`, `SK_D`, the
  recovery code (secret, check and text of four secrets, typed forms with prefix, case,
  spaces and aliases, invalid codes with their problem and group, and a whole recovery slot from
  its code: parameters, Argon2id of the raw secret, `SK_R`), `RK`,
  the record encryption of every record type, a state record with an unknown key, and a
  manifest with slots of a known, a device and an unknown kind. Checked by `Format6VectorsTest`
  (Java) and recomputed, except Argon2id, by `check_format6_vectors.py` (Python standard library
  only; the recovery code's encoding, reading, typo location and `SK_R` from the Argon2id output
  independently of the Java code).
* `src/test/resources/fixtures/format6/`: two vaults of format 6 with published secrets and every
  expected password (`Format6FixtureTest`; README there).
