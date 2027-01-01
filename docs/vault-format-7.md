# Vault format 7: specification

*Status: the vault format of Hatchlock (`PRAGMA user_version = 7`). This document describes the
file independently of the Java code: everything a second implementation (for example the planned
Rust core of the native apps) needs to read, verify and write a vault. The Java implementation is
the reference; where this text and the code disagree, that is a bug in one of them. The entries
are the exact form of the concept [docs/concepts/entry-model-2.md](concepts/entry-model-2.md)
(revision 1), which gives the reasons; where the two differ, this text decides, and the choices it
had to make are listed in section 22. Design reasons for the key slots and the threat model are in
[DESIGN.md](../DESIGN.md), section 9, and in the concept
[docs/concepts/unlock-and-recovery.md](concepts/unlock-and-recovery.md). Known-answer vectors pin
every construction (section 21).*

## 1. Conventions

* `||` is concatenation. All integers are **unsigned and big-endian** unless stated.
* Byte strings in examples and vectors are lower-case hexadecimal. `hex(x)` is the lower-case hex
  text of `x` (two characters per byte, no separator).
* Labels and associated data are ASCII byte strings, written in quotes; `\0` is the byte `0x00`.
  Labels never change. The prefix `seed-perm-pw-mgr` is the original name of the project and stays
  in every label.
* "Random" means a cryptographically secure generator (the reference uses NIST SP 800-90A
  Hash_DRBG with SHA-256, seeded by the operating system, with prediction resistance).
* **Lengths of text** are counted in **UTF-16 code units** of the decoded string (a character
  outside the Basic Multilingual Plane counts 2). "Bytes" of a text means its UTF-8 encoding.
* **Readers and writers.** A *reader rule* is checked by every implementation that opens the
  vault; a value that breaks it makes the vault invalid. A *writer rule* is followed by every
  implementation that writes and is never checked by a reader. Where a rule does not say which it
  is, it is both.
* An implementation that finds anything this document calls invalid refuses the vault as damaged
  (it does not try to repair it), unless a rule says that a value is to be kept as it is or that
  only one operation fails (sections 4.2, 4.3, 10, 11.1, 12, 14.4, 16, 19).
* **Ids.** A *canonical UUID* is 36 ASCII characters
  `[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}` (any version and variant bits;
  writers use random version 4 UUIDs, except the *derived ids* of conflict copies and their secrets and
  attachments, which writers with sync compute by [docs/sync-1.md](sync-1.md), section 2; two writers
  that compute the same derived id do not reuse an id, they write the same record). Any other
  spelling, upper-case digits included, is invalid.
* **White space for trimming** (writer rule wherever a value is "trimmed"): the code points
  U+0009–U+000D, U+001C–U+0020, U+1680, U+2000–U+2006, U+2008–U+200A, U+2028, U+2029, U+205F
  and U+3000 (exactly those for which Java's `Character.isWhitespace` is true; `String.strip()`
  removes them at both ends). Readers do not trim and do not check that a value is trimmed.
* **Control characters** (category Cc, a fixed set): U+0000–U+001F and U+007F–U+009F.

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

Only for one-time codes (section 11) the format also uses:

| Name | Definition |
|---|---|
| `HMAC-SHA-1(key, m)`, `HMAC-SHA-256(key, m)` | RFC 2104 with SHA-1 (FIPS 180-4), 20-byte output, and SHA-256, 32-byte output |
| `base32` | the alphabet `ABCDEFGHIJKLMNOPQRSTUVWXYZ234567` of RFC 4648 section 6, without padding; decoding as in section 11.2 |

Neither is used for anything but the computation of a code.

## 3. The file

A vault is a SQLite 3 database file (https://sqlite.org/fileformat.html).

* `PRAGMA user_version` (bytes 60–63 of the header) is `7`. A file with any other value is not
  read as a vault of this format (section 20).
* The journal mode is `DELETE`, never write-ahead logging: header bytes 18 and 19 are `1`. A reader
  refuses a file in WAL mode.
* Writers use `PRAGMA secure_delete = ON` (freed pages are overwritten with zeros) and keep the file
  readable by the owner only (mode `600` where the system has it).
* The schema contains exactly the seven tables below and the automatic indexes SQLite creates for
  their primary keys (an index whose name begins with `sqlite_autoindex_` and whose table is one of
  the seven: `vault`, `slots`, `entries`, `secrets`, `tombstones`, `attachments`, `chunks`); no other table,
  index, view or trigger. The statistics tables `sqlite_stat1` and `sqlite_stat4` that `ANALYZE`
  adds are allowed (data only). All seven tables must exist. A reader runs with
  `PRAGMA trusted_schema = OFF` and depends only on the table and column names below, not on the
  text of the schema (two writers may spell the `CREATE` statements differently). A reader checks
  `sqlite_master` on every unlock, in the same read transaction as the records; a writer checks it
  before every update of the format and in every write transaction (`trusted_schema = OFF` keeps
  functions from running, not triggers).
  Each table has exactly the columns below (as `pragma_table_info` reports them): an extra column
  in any table refuses the vault. Anything not listed here refuses the vault.

```sql
CREATE TABLE vault (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    token_salt BLOB NOT NULL,          -- 32 bytes: salt of the vault's own tokens (section 17)
    kdf_memory_kib INTEGER NOT NULL,   -- m, t, p: parameters of the vault's own tokens, and the
    kdf_iterations INTEGER NOT NULL,   -- default for new master and recovery slots
    kdf_parallelism INTEGER NOT NULL,
    keyring_record BLOB NOT NULL,      -- sealed keyring (section 15)
    state_record BLOB NOT NULL,        -- sealed state (section 16)
    manifest_record BLOB NOT NULL,     -- sealed manifest (section 18)
    created TEXT NOT NULL);            -- ISO-8601 instant; informational, not authenticated
CREATE TABLE slots (
    id BLOB PRIMARY KEY,               -- 16 random bytes
    kind INTEGER NOT NULL,             -- 1 master, 2 passkey, 3 recovery, 4 device (section 4)
    params BLOB NOT NULL,              -- section 4.2
    wrapped BLOB NOT NULL,             -- seal(SK, aad, DK), section 4.4
    meta BLOB NOT NULL);               -- seal(RK, "vault-slot-meta/" || hex(id), JSON), section 4.5
CREATE TABLE entries     (id TEXT PRIMARY KEY, record BLOB NOT NULL);   -- section 9
CREATE TABLE secrets     (id TEXT PRIMARY KEY, record BLOB NOT NULL);   -- section 10
CREATE TABLE tombstones  (id TEXT PRIMARY KEY, record BLOB NOT NULL);   -- section 13
CREATE TABLE attachments (id TEXT PRIMARY KEY, record BLOB NOT NULL);   -- section 14.2
CREATE TABLE chunks      (id TEXT PRIMARY KEY, record BLOB NOT NULL);   -- section 14.3
```

**Rows and storage classes** (reader rules, checked in SQL before any record is read, section 18.2
step 0):

* `vault` has exactly one row, and its `id` is `1`; `typeof(vault.created)` is `'text'` and
  `length(vault.created)` at most 64 (it is informational and not covered by the manifest).
* Every table has its primary key exactly as in the schema above (`pragma_table_info` reports
  `pk = 1` for `id`); a table rebuilt without it refuses the vault, even though the distinct-id
  rule below would also catch duplicates.
* In every table the ids are distinct: `COUNT(*) = COUNT(DISTINCT id)`. The counts of the manifest
  (18.1) are `COUNT(*)` of each table.
* Every value has the storage class of its column, as `typeof()` reports it:

  | `typeof` | Columns |
  |---|---|
  | `'text'` | `id` of `entries`, `secrets`, `tombstones`, `attachments`, `chunks` |
  | `'blob'` | every record column (`record` of those five tables, `vault.keyring_record`, `vault.state_record`, `vault.manifest_record`); `slots.id`, `slots.params`, `slots.wrapped`, `slots.meta`; `vault.token_salt` |
  | `'integer'` | `slots.kind`, `vault.kdf_memory_kib`, `vault.kdf_iterations`, `vault.kdf_parallelism`, `vault.id` |

  A `TEXT PRIMARY KEY` column of SQLite still accepts `NULL` and BLOB values; these rules exclude
  them.

Writer rule: every value is written through bound parameters, ids bound as TEXT and records as
BLOB.

## 4. Key slots

The vault has one random **data key** `DK` (64 bytes). Every slot wraps the same `DK` under
a **slot key** `SK` derived from what the user holds. Opening a slot's `wrapped` record is the
check of that secret: a wrong secret fails the 512-bit tag.

### 4.1 Kinds

| `kind` | Name (in the aad) | Number per vault | Unlocks |
|---|---|---|---|
| 1 | `master` | 0 or 1 | master passphrase, optionally with a key file |
| 2 | `passkey` | 0 to 16 | WebAuthn PRF output of a passkey |
| 3 | `recovery` | exactly 1 (4.6) | recovery code (the recover flow only) |
| 4 | `device` | 0 to 16 | device key of a native app |

`kind` is an integer from 1 to 255. A value outside that range is invalid. A kind this
document does not define is **unknown** (written by a later version of the format, section 19).

### 4.2 Parameters

`params` starts with a version byte, which is `1`, followed by fixed-length fields; a field of
variable length has a 2-byte length prefix. The encoding is exact: no trailing bytes, no other
lengths.

| Kind | `params` | Length |
|---|---|---|
| master | `01` · kek salt (32) · m (4) · t (1) · p (1) · key file flag (1: `00` none, `01` yes) · key file id (8, only if the flag is `01`) | 40 or 48 |
| passkey | `01` · credential id length n (2, 1 ≤ n ≤ 1023) · credential id (n) · prf salt (32) | 35 + n |
| recovery | `01` · recovery salt (32) · m (4) · t (1) · p (1) · sequence number (4) | 43 |
| device | `01` · platform (1: `01` macOS, `02` iOS) | 2 |

Argon2id parameters in `params` are checked as in section 2 when they are decoded, before
any run. A slot whose parameters a reader **does not understand** — an unknown kind, a
version byte other than `1`, or a platform other than 1 and 2 — is not damaged: it was
written by a later version (section 19). A slot of a defined kind with version `1` and any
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
* **Device.** 32 bytes that only one device can produce, never in the file. The native apps derive
  them from Secure Enclave key agreement ([concepts/device-slot.md](concepts/device-slot.md), 4.4);
  to anyone without that device they are computationally indistinguishable from uniformly random
  bytes, as long as ML-KEM-768 or the P-256 Diffie-Hellman problem holds and HKDF is a
  pseudorandom function.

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
`spmr1:00000-…`; the vectors (section 21) give complete examples. There is no padding: 256 + 19 =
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

#### 4.4.2 Recovery shares

The recovery secret of 4.4.1 can also be written as `n` shares, any `k` of which give it back
(Shamir's secret sharing; the reasons are in the concept
[recovery-shares.md](concepts/recovery-shares.md)). Like the code, the shares are a text form of a
value that is **not in the file**: the file, the recovery slot and its parameters are the same for
a code and for shares, and a reader of the file needs nothing of this section. It fixes the
construction so that every implementation splits and combines the same shares.

**Field.** GF(2^8) as in AES (FIPS 197, section 4): bytes are polynomials over GF(2) modulo
`x^8 + x^4 + x^3 + x + 1` (`0x11B`). Addition is XOR; multiplication is shift-and-add with
reduction by `0x1B`; the inverse of `a ≠ 0` is `a^254` (and of 0, by definition, 0). For example
`{57}·{83} = {C1}` and `{53}·{CA} = {01}`. Implementations multiply without lookup tables indexed
by secret operands (the reference uses eight fixed rounds of mask-and-XOR), because the operands
are the secret, the coefficients and the share values. This concerns the field arithmetic; the
text form (alphabet lookups when a share is written or read) is treated like that of the code.

**The shared value.**

```
S  = the 32-byte recovery secret (4.4.1)
D  = first 3 bytes of SHA-256("spms1-digest" || S)          "spms1-digest": 12 ASCII bytes
V  = S || D                                                 35 bytes
```

**Splitting.** `2 ≤ k ≤ n ≤ 16`.

```
draw    setId = 2 random bytes, big-endian, & 0x7FFF        15 bits
        c_1, …, c_{k−1} = 35 random bytes each              in this order, after setId
f(x)    = V ⊕ c_1·x ⊕ c_2·x^2 ⊕ … ⊕ c_{k−1}·x^{k−1}         byte by byte in GF(2^8), Horner's rule
share i = (setId, k, x = i, y = f(i))                       i = 1 … n; y is 35 bytes
```

Every coefficient is used as drawn, zero included (also as the leading coefficient); a writer
never redraws one. `x = 0` is `V` itself and is never a share. Shares are made only together with
a new secret, never for an existing one.

**Text.**

```
check  = first 20 bits of SHA-256("spms1-share" || setId (2 bytes) || k (1) || x (1) || y (35))
bits   = setId (15) || k (5) || x (5) || y (280) || check (20)          325 bits, most significant first
chars  = 65 characters: each 5 bits of `bits`, in order, from "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
text   = "spms1:" || the 65 characters in 13 groups of 5, joined by "-"
```

`"spms1-share"` has 11 ASCII bytes. The first group is the header: three characters of set id,
then `k` and `x` as one character each (`2` … `9`, `A` … `G` for 10 … 16). Groups 2 to 12 and the
first character of group 13 are `y`; the last four characters are the check. `n` is not encoded.
There is no padding: 15 + 5 + 5 + 280 + 20 = 325 = 65 · 5.

**Reading** a typed share: rules 1 to 3 of 4.4.1 apply unchanged with the prefix `spms1:` instead
of `spmr1:` (and the group of an invalid character counted up to 13), then:

4. Exactly 65 characters must remain (`LENGTH`). Text that starts with the prefix `spmr1:` is a
   recovery code, not a share, and is refused as `LENGTH`.
5. The check must match (`CHECKSUM`). On a mismatch the reader tries every single substitution
   (65 positions × 31 other values) and, if every candidate that passes the check **and** rule 6
   lies in one group (1 to 13), names that group; otherwise none. Nothing is corrected silently.
6. `k` must be 2 to 16 (`THRESHOLD`) and `x` 1 to 16 (`INDEX`); both are reported in group 1.

**Code or share.** Where a code or a share may be typed, a prefix decides. Without one, text
whose first four characters (after aliases) are the header (set id and `k`) of a share already
entered is a share, whatever its length; otherwise 55 characters are a code, and 65 or any other
number above 55 a share, so that its length error speaks of a share (characters counted as in
rule 4, white space and hyphens not counted). Any other length is a `LENGTH` error that names
both lengths.

**Combining** up to 16 shares, each read as above. Shares are named by their position in the
order entered, counted from 1.

1. *Duplicates*: a share equal in all fields to an earlier one is dropped (and noted).
2. *Set*: every share must have the set id and `k` of the first (`OTHER_SET`, or
   `THRESHOLD_MISMATCH` when only `k` differs; both naming the first share and the differing one).
   More than 16 shares are refused first (`TOO_MANY`).
3. *Conflicts*: two shares with the same `x` and different `y` are both kept and never used
   together.
4. *Enough*: fewer than `k` distinct `x`: `NOT_ENOUGH`, with the number still needed.
5. *Fast path*: if there is no conflict, interpolate through the first `k` shares (Lagrange at 0,
   below); if its digest matches and every further share lies on the same polynomial, this is the
   only candidate.
6. *Search*: otherwise every `k`-subset with distinct `x` is interpolated, the subsets in
   lexicographic order of the positions of their shares. A value `V'` whose last 3 bytes equal
   the digest of its first 32 (compared in constant time) is a candidate; the candidate's
   *support* is the number of shares (after step 1) on its polynomial. If two subsets give the
   same value, it is one candidate with the larger support. Candidates are ranked by support,
   ties in the order of their first subset, and at most the first **three** are kept. None:
   `CONFLICT` naming the conflicting shares if step 3 found any, else `DO_NOT_COMBINE` naming none.
7. *Slot*: the candidates are tried in rank order as the secret of the recovery slot (`SK_R`,
   then the slot's tag, as for a typed code in section 5); the first that opens it wins. The
   shares not on its polynomial are *set aside* (`INCONSISTENT`; the recovery proceeds). If none
   opens: `TWO_SETS` with the shares of each candidate when there were several, otherwise the
   shares are of an older code or of another vault (a wrong recovery code, naming no share).

```
λ_i(t) = Π_{j ≠ i} (t ⊕ x_j) / (x_i ⊕ x_j)        Lagrange coefficient at t; public (indices only)
f(t)   = ⊕_i λ_i(t) · y_i                          byte by byte; t = 0 gives V', t = x tests a further share
S', D' = first 32 bytes, last 3 bytes of V'
```

The combined secret is never shown, printed, logged or put into an error: errors name shares by
position only. Its code text (4.4.1) is fixed by the vectors so that a combination can be compared
with the recovery-code vectors.

### 4.5 Slot meta

`meta = seal(RK, "vault-slot-meta/" || hex(id), JSON)` with `RK` from section 6. The JSON is
an object (JSON of section 8.1); its keys, all optional:

| Key | Type | Meaning |
|---|---|---|
| `label` | string | what the user calls the slot ("iPhone"); `""` if none |
| `created` | string | when the slot was written (ISO-8601 instant, UTC) |
| `transports` | array of strings | WebAuthn transports of a passkey |
| `protection` | string `"biometry"` or `"passcode"` | device slots: how the device key is guarded |
| `model` | string of at most 64 code units | device slots: the device family ("iPhone", "iPad", "Mac"), never a serial number or the user's device name |
| `construction` | string `"se-hybrid-1"` | device slots: how the device produces its key ([concepts/device-slot.md](concepts/device-slot.md), 4.4) |

Readers ignore keys they do not know (their values follow the depth and number rules of 8.1) and
reject a known key of another type. **`protection`, `model` and `construction`** have writer rules
only: a reader accepts any JSON value under them (within the rules of 8.1) and shows a value of
another type, or a string it does not expect, as unknown; the rule *reject a known key of another
type* does not apply to them, and a reader has no bound on the length of `model` (it may cut what it
shows). A missing or unknown `protection` is shown as unknown, never as biometric.
**`created`**: a reader tolerates there any instant that Java's `Instant.parse` accepts (slot
metas are written once and never rewritten, so a value stays as its writer wrote it); writers write the *instant* grammar of 8.2. A meta record is written
once, with its slot, and never rewritten: a slot is replaced as a whole, with a new id. The
reference writes `{"label":"","created":"…"}` for master slots. **Writers with sync**
([docs/sync-1.md](sync-1.md), 10.5) always write `created`, at least 1 ms after the `created` of every
slot the new one replaces; it is shown to the user and never decides anything.

### 4.6 The slot set

Allowed sets: one recovery slot and a master or at least one passkey besides it — `{M, R}`,
`{M, R, P…}`, `{R, P…}` — each with any number of device slots. New vaults are created with a
master and a recovery slot in their first transaction. A writer checks the set on every change of
the slots, in the same transaction; a reader refuses a vault with more than one master or recovery
slot. Replacing the recovery code removes the old recovery slot and adds the new one in one
transaction; the recover flow does the same with the master slot and the recovery slot together.

## 5. Unlock

1. Before reading any slot, check in SQL the slot bounds of 18.2 step 0 (storage classes,
   distinct ids, the lengths of `id`, `params`, `wrapped` and `meta`) and the `vault` row bounds of
   section 3; a failure refuses the vault as damaged. Then read the master slot (exactly one slot
   of kind 1; none: the vault cannot be opened with a master passphrase), decode its parameters
   (section 4.2) and check the key file id. Everything read here is untrusted until step 3, which
   reads the slots again inside its verifying transaction and uses only what it read there.
2. Derive `KEK` and `SK_M`, open `wrapped` with the aad of the slot: `DK`. A failed tag is a
   wrong master passphrase (or a wrong key file).
3. Derive `RK` and verify everything of section 18.2 in **one read transaction**, starting with the
   bounds checked in SQL (18.2 step 0): the manifest must describe exactly the rows of the file,
   and every record that section names must open and decode.
   Any failure: the unlock fails and every key is wiped.
4. After a successful verification, an **interactive** unlock of a writable vault purges the trash
   (section 13.2). A non-interactive unlock never writes.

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
* The plaintext has at most **16 320 bytes** (255 HKDF blocks of keystream; the *record limit*),
  so a record has at most 97 + 16 320 = **16 417 bytes**. An empty plaintext is allowed (the
  keystream is empty). A reader checks `length()` of the column in SQL before it fetches a record
  (section 18.2 step 0, 14.4): `open` refuses a record longer than 16 417 bytes before it is read.

### 7.1 The records

| Record | Column | Sealed under | aad | Plaintext |
|---|---|---|---|---|
| slot wrap | `slots.wrapped` | `SK` of the slot | `vault-slot/…` (4.3) | `DK` (64 bytes) |
| slot meta | `slots.meta` | `RK` | `"vault-slot-meta/" \|\| hex(id)` | JSON (4.5) |
| entry | `entries.record` | `RK` | the entry id (36 bytes) | JSON (9) |
| secret | `secrets.record` | `RK` | entry id `\|\| "/secret/" \|\|` secret id (80 bytes) | bytes of one value (10) |
| tombstone | `tombstones.record` | `RK` | `"tombstone/" \|\|` entry id (46 bytes) | JSON (13.3) |
| attachment header | `attachments.record` | `RK` | `"attachment/" \|\|` entry id `\|\| "/" \|\|` attachment id (84 bytes) | JSON (14.2) |
| chunk | `chunks.record` | `RK` | `"chunk/" \|\|` attachment id `\|\| "/" \|\| dec(n) \|\| "/" \|\| dec(chunks)` | 1 to 16 000 bytes (14.3) |
| keyring | `vault.keyring_record` | `RK` | `vault-keyring` | binary (15) |
| state | `vault.state_record` | `RK` | `vault-state` | JSON (16) |
| manifest | `vault.manifest_record` | `RK` | `vault-manifest` | binary, 96 bytes (18) |

`dec(x)` is the decimal text of `x` in ASCII digits without leading zeros (`0` for zero).

## 8. JSON in format 7

Every JSON plaintext of format 7 — entries, attachment headers, tombstones, slot metas and the
state record — follows these rules.

### 8.1 Parsing (reader rules)

* The plaintext is one JSON text (RFC 8259) in UTF-8 without byte order mark, whose value is an
  object. Insignificant white space (U+0020, U+0009, U+000A, U+000D) is accepted around tokens;
  anything else after the object (trailing data) is invalid. Comments, `NaN`, `Infinity`, single
  quotes, unquoted keys and invalid UTF-8 are invalid.
* **Strict duplicate detection:** a key that occurs twice in the same object, at any depth
  (inside `ext` included), is invalid. Keys are compared as sequences of code points after
  unescaping: `{"a":1,"\u0061":2}` has a duplicate key.
* **Strings** must decode to valid UTF-16: an unpaired surrogate, raw or as a `\u` escape, is
  invalid. Any valid JSON escaping is accepted.
* Readers accept the keys of an object in any order.
* **Undefined values.** A JSON value this specification does not define — `ext` (8.3), the value
  of a state key a reader does not know and of an unknown key in an item of `preUpdateBackups` or
  `formatUpdates` (16), the value of a slot-meta key a reader does not know (4.5) — follows
  two rules:
  * **Depth:** the undefined value counts as depth 1 (for `ext`, the `ext` object itself); an
    array or object directly inside it as depth 2, and so on. No array or object may be at a depth
    greater than 32.
  * **Numbers** anywhere inside it are RFC 8259 number literals of at most 100 characters. An
    implementation keeps the **literal text** of every number (`1e2`, `1.50`, a 30-digit integer
    stay exactly as written) and never re-formats it when it rewrites the value.

### 8.2 Values used in format 7

| Name | Form (reader rule) |
|---|---|
| *id* | a JSON string holding a canonical UUID (section 1) |
| *instant* | a JSON string `YYYY-MM-DDTHH:MM:SS[.F]Z`: year `0001`–`9999`, a valid date of the proleptic Gregorian calendar, hour `00`–`23`, minute and second `00`–`59`, `F` 1 to 9 digits, upper-case `T` and `Z`, UTC. Writers write 0, 3, 6 or 9 fraction digits (Java `Instant.toString()`: none if the nanoseconds are zero, else the shortest of 3, 6, 9 that is exact). The `created` of a slot meta has its own rule (4.5) |
| *date* | a JSON string `YYYY-MM-DD` (a valid day of the proleptic Gregorian calendar) or `YYYY-MM` (month `01`–`12`), year `0001`–`9999`. No time and no time zone. A year is a leap year if it is divisible by 4 and not by 100, or divisible by 400 |
| *integer* | a JSON number written `0` or `[1-9][0-9]*` (no sign, fraction or exponent), within the bounds the rule states; `1.0`, `1e0` and `-0` are invalid |
| *boolean* | `true` or `false` |

### 8.3 `ext` and `crit` (form)

* `ext` is a JSON object. Its keys match `[a-z][a-zA-Z0-9]{0,39}`; its values are any JSON values.
  Keys of objects nested inside the values are any JSON strings (duplicates still invalid).
* **Depth and numbers:** `ext` is an undefined value (8.1): the `ext` object counts as depth 1,
  nothing is deeper than 32, every number literal has at most 100 characters and keeps its literal
  text.
* `crit` is a JSON array of distinct strings, each of which is a key of the `ext` object **of the
  same JSON object**. A `crit` that names a key not present in that `ext`, or names one twice, is
  invalid. `crit` strings are compared with each other and with the keys of `ext` as sequences of
  code points after unescaping.
* This specification defines **three keys of `ext`**, `passwordSet` (12.1) and `rotationDone` (12.2) on
  the entry, and `sync` (12.3) on the entry and on tombstones. The meaning
  of `ext` keys and the rules for keeping them are in section 12.

### 8.4 Canonical form

The *canonical form* of a JSON value is what the reference writes:

* no insignificant white space;
* objects of this specification with their keys in the order of their tables (sections 9.1, 9.3,
  9.4, 9.5, 13.3, 14.2); an optional key that is absent or (only where a rule says so) empty is
  omitted;
* objects and arrays inside `ext` and inside every other undefined value (8.1) with their members
  in the order in which they were read (an implementation needs an order-preserving JSON value
  type);
* numbers inside undefined values (8.1) as their original literal; integers of this specification
  as in 8.2;
* strings escaped exactly so: `"` and `\` as `\"` and `\\`; U+0008, U+000C, U+000A,
  U+000D, U+0009 as `\b`, `\f`, `\n`, `\r`, `\t`; every other code point below U+0020 as `\u00XX`
  with upper-case hex digits; a code point outside the Basic Multilingual Plane as two `\uXXXX`
  escapes of its surrogate pair, upper-case hex digits; every other code point, `/` and U+007F
  included, as its UTF-8 bytes.

So the canonical form of a string costs, per code point: 1 byte for U+0020–U+007F other than `"`
and `\`; 2 bytes for `"`, `\` and the five short escapes; 6 bytes for the other code points below
U+0020; 2 bytes for U+0080–U+07FF; 3 bytes for U+0800–U+FFFF (surrogates excluded); 12 bytes for
U+10000–U+10FFFF; plus 2 bytes for the quotes.

## 9. Entries

**Id.** A canonical UUID; the same text is the row id and the aad. Writers never reuse an id: a new
entry gets a new random id, and no entry may have the id of a tombstone (section 13.3).

### 9.1 The entry object

One object per entry. **Every key is present**; `null` only where the table allows it. Unknown keys
are **invalid** (everything a later version adds goes into an `ext`, section 12). Canonical key
order is the order of the table.

```json
{"kind":"login","title":"GitHub","username":"octo",
 "urls":[{"url":"https://github.com/login"}],
 "token":"spm1:…","secret":null,"history":[{"token":null,"secret":"5f0c1a2b-…"}],
 "notes":"","fields":[],"attachments":[],"tags":["work"],"favorite":false,
 "expires":null,"reprompt":false,"trashed":null,"rev":3,
 "created":"2026-12-06T10:00:00.123456Z","updated":"2026-12-07T08:30:00Z",
 "ext":{},"crit":[]}
```

| Key | Type | Reader rule | Writer rule |
|---|---|---|---|
| `kind` | string | matches `[a-z][a-z0-9]{0,19}`; `login`, `note`, `card`, `identity`, `other` are known, any other matching value is an *unknown kind* (9.6) | one of the five known kinds |
| `title` | string | 1 to 200 code units | trimmed |
| `username` | string | 0 to 200 code units; `""` for `note`, `card`, `identity`, `other` | trimmed |
| `urls` | array | 0 to 20 URL objects (9.4); the first is the main website | |
| `token` | string or `null` | `null` or a token in its text form (section 17) | |
| `secret` | string or `null` | `null` or an id: a reference to a secret record (section 10) | |
| `history` | array | 0 to 5 password references (9.2), newest first | |
| `notes` | string | 0 to 4 000 code units | kept as typed (not trimmed) |
| `fields` | array | 0 to 50 field objects (9.3) | |
| `attachments` | array | 0 to 10 objects `{"id": id}` (9.5), the ids distinct | |
| `tags` | array | 0 to 20 tags (9.7) | |
| `favorite` | boolean | | |
| `expires` | string or `null` | `null` or a *date* (8.2); `YYYY-MM` means the end of that month | |
| `reprompt` | boolean | | |
| `trashed` | string or `null` | `null` or an *instant*: when the entry was moved to the trash (section 13) | |
| `rev` | integer | 1 to 2^53 − 1 (9 007 199 254 740 991); section 9.8 | |
| `created`, `updated` | string | *instants* | |
| `ext` | object | 8.3 | section 12 |
| `crit` | array | 8.3 | section 12 |

**Password rules by kind** (reader rules):

| Kind | `token`, `secret` | `history` |
|---|---|---|
| `login` | exactly one is not `null` | 0 to 5 items |
| `note`, `card`, `identity`, `other` | both `null` | `[]` |
| unknown kind | each `null` or valid; any combination, both set included | 0 to 5 items |

A token is valid if it decodes as section 17: prefix, checksum, version, bounded Argon2id
parameters, length and classes. Every id in `secret` and in the history is a reference
(section 10.1) and every token's key must be available (section 15), whatever the kind.

### 9.2 Password references (history items)

A history item is an object with exactly the keys `token` and `secret` (both present, canonical
order `token`, `secret`), each a string or `null`, **exactly one** of them not `null`: `token` a
token in its text form, `secret` an id. Both keys must be present.

### 9.3 Fields

```json
{"id":"7d0c…","kind":"hidden","label":"PIN","role":"card.pin","secret":"5f0c…","hint":"","ext":{},"crit":[]}
{"id":"21ab…","kind":"text","label":"Customer no.","role":"","value":"A-1234","ext":{},"crit":[]}
{"id":"9e77…","kind":"totp","label":"One-time code","role":"","secret":"c3d1…","ext":{},"crit":[]}
{"id":"0b1f…","kind":"date","label":"Valid until","role":"","value":"2029-03","ext":{},"crit":[]}
```

Keys in canonical order, and for which field kinds they are present:

| Key | `text` | `hidden` | `totp` | `date` | unknown kind | Rule |
|---|---|---|---|---|---|---|
| `id` | yes | yes | yes | yes | required | an id, distinct among the fields of the entry; writers keep it across edits |
| `kind` | yes | yes | yes | yes | required | `[a-z][a-z0-9]{0,19}`; `text`, `hidden`, `totp`, `date` are known |
| `label` | yes | yes | yes | yes | required | string, 0 to 100 code units; writers trim it |
| `role` | yes | yes | yes | yes | required | `""` or matches `[a-z]{1,15}\.[a-z]{1,24}` (lower-case ASCII letters, no digits; 9.6) |
| `value` | yes | — | — | yes | optional | `text`: string of 0 to 1 000 code units, kept as typed; `date`: a *date*; unknown kind: string of 0 to 4 000 code units |
| `secret` | — | yes | yes | — | optional | an id: a reference to a secret record (section 10) |
| `secrets` | — | — | — | — | optional | array of 0 to 8 ids, each a reference; reserved for later field kinds |
| `hint` | — | yes | — | — | — | string, 0 to 4 code units (9.3.1) |
| `ext` | yes | yes | yes | yes | required | 8.3, section 12 |
| `crit` | yes | yes | yes | yes | required | 8.3, section 12 |

**Reader rules.** For a known field kind, exactly the keys marked "yes" in its column are present,
none other. For an unknown field kind, the required keys are present, the optional ones may be,
and no other key is; `secret` and `secrets`, when present, are never `null`. An unknown field
kind is *kept* (section 12.3). Hidden and TOTP values are not in the entry: they are secret
records.

**Later field kinds and roles** (rule for later versions, section 19 rule 4). A field kind added
without a new format uses only the keys of the unknown-kind column, with their types: `value` a
string of at most 4 000 code units, `secret` an id, `secrets` an array of at most 8 ids. Anything
else needs format 8 (section 19 rule 5). A later role must fit the grammar of `role` above.

#### 9.3.1 The card number hint

`hint` holds what lists show of a hidden value ("•••• 4242"). Writer rules: it is `""` unless the
field is a `hidden` field with role `card.number` and the vault setting `cardNumberHint` (section 16) is not `false`;
then it is the last four ASCII digits (`0`–`9`) of the value, taken in order from the digits of
the value (other characters skipped), or `""` if the value has fewer than four digits. A reader
checks only the length (0 to 4 code units) and does not check the content or the role.

### 9.4 URL objects

`{"url": string}` with the optional keys `ext` and `crit` (canonical order `url`, `ext`, `crit`).

* `url`: 1 to 2 000 code units (reader rule); trimmed (writer rule). Format 7 neither parses nor
  normalises it.
* `ext`, `crit`: as 8.3. An absent `ext` means `{}`, an absent `crit` means `[]`. Writers omit
  each of them when it is empty and write it otherwise. A `crit` may name only keys of the URL
  object's own `ext`.
* No other key is allowed.

### 9.5 Attachment references

An object with exactly the key `id`: the id of an attachment header (section 14.2). The ids in
one entry's `attachments` are distinct. Each one is a reference (section 14.5). Order: as the user
arranged them (writers append new ones).

### 9.6 Kinds and roles

A kind is a template of the user interface: which top-level keys it uses and which *built-in
fields* (ordinary fields with a role) it offers. Known roles:

| Kind | Uses | Built-in fields (role → field kind) |
|---|---|---|
| `login` | `username`, `urls`, `token`/`secret`, `history` | — |
| `note` | `notes` as the body; a note marked secret has its body in a hidden field with role `note.body` and `notes = ""` | `note.body` → hidden |
| `card` | | `card.holder` → text, `card.number` → hidden, `card.expiry` → date, `card.cvv` → hidden, `card.pin` → hidden, `card.brand` → text |
| `identity` | | `id.name`, `id.email`, `id.phone`, `id.address`, `id.company` → text; `id.birthdate` → date; `id.document` → hidden |
| `other` | everything optional | — |

* **Reader rules.** A role that matches the grammar of 9.3 but is not in this table is an
  *unknown role*: valid, shown like a custom field. The combination of role, field kind and entry
  kind is not checked: a known role on another field kind or on another entry kind is shown like
  a custom field. `urls` are allowed on every kind.
* **Writer rules.** A writer writes a known role only with the field kind of this table and at most
  once per entry. Changing the kind is allowed only among `note`, `card`, `identity` and `other`;
  fields stay as they are. A `login` never changes its kind. Marking a note secret moves `notes`
  into a new `note.body` hidden field (a new secret record) and sets `notes = ""`; unmarking moves
  the body back into `notes` and deletes the secret, and is refused if the body has more than
  4 000 code units.

**Unknown kinds.** An entry whose `kind` is unknown is valid under the rules above, shown as
`other` and **read-only** (section 12.2).

### 9.7 Tags

* **Reader rules:** each tag is a string of 1 to 50 code units without a control character
  (section 1) and without `,`.
* **Writer rules:** a tag is trimmed, in Unicode normalisation form C, and contains no character
  of category Cf (format characters); an entry holds each tag once, compared after
  `toLowerCase(Locale.ROOT)` of the NFC form (the locale-independent full lower-case mapping of
  Unicode, with the final-sigma rule; the Rust core uses `str::to_lowercase`, which applies the
  same mappings). Readers never check normalisation, Cf or uniqueness, so that no reader depends
  on the Unicode version of its platform. The lower-case mapping, and so the equality of two
  tags, is the same in two implementations only for the same Unicode version; as uniqueness is a
  writer rule only, a difference is harmless: at worst one writer keeps two tags that another
  would have taken as one, and the vault stays valid.

### 9.8 Revision

* `rev` is `1` for a new entry.
* A writer adds exactly 1 whenever the **content** changes: any key of the entry JSON (fields,
  URLs, tags, flags, `trashed` and `kind` included), a secret it refers to (a changed secret is a
  new secret id, so the JSON changes anyway), an attachment added or removed (the `attachments`
  array changes). `updated` is set to the time of that change.
* **Re-sealing** the same content (a re-key, a later format update) changes neither `rev` nor
  `updated`.
* **`ext.sync` alone** (12.3) is not content: writing only it changes neither `rev` nor `updated`. A
  conflict copy made by a merge keeps the `rev`, `created` and `updated` of the version it copies
  instead of starting at `rev` 1 (docs/sync-1.md, 6.5).
* A writer refuses a change that would raise `rev` above 2^53 − 1, and a purge of an entry whose
  `rev` is 2^53 − 1 (its tombstone could not hold `rev + 1`).

### 9.9 Limits and the byte count

* **Counts** (reader rules): 50 fields, 20 URLs, 20 tags, 10 attachments, 5 history items per
  entry; the text limits of 9.1–9.7; the record limit (16 320 bytes of plaintext).
* **Byte count.** The byte count of an entry is the number of bytes of the canonical form
  (8.4) of its JSON after replacing the values of the **top-level** keys `token` and `secret` of
  the entry object with `null` and the value of the top-level `history` with `[]`; everything
  else — the `secret` and `secrets` of fields, `ext` and `crit` at every level and `trashed`
  included — is counted as it is.
* **Byte limit (writer rule):** a writer refuses a write that changes any of `title`, `username`,
  `urls`, `notes`, `fields`, `attachments`, `tags`, `expires`, or an `ext` or `crit` at any level,
  if after it the byte count is greater than **14 000** and greater than before the write (a write
  that shrinks an entry above the limit, or leaves its count unchanged, is allowed). The refusal
  says which part is largest. Writes that change only `kind`, `token`, `secret`, `history`, `favorite`,
  `reprompt` or `trashed` (and with them `rev` and `updated`) are not refused for the byte limit,
  so that an entry above it (which a reader accepts, below) can still be trashed, restored or get a
  new password. Every writer checks the record limit on every write.
* A reader **does not** check the byte limit.
* Why it fits: the password references and a full history add at most 780 bytes to the byte count
  (a token reference costs 134 bytes in the history, the current one 106 more than `null`), and
  the writes that are not refused for the byte limit add at most 28 (a `trashed` instant of 9
  fraction digits instead of `null`), 15 (a 16-digit `rev`), 10 (an `updated` of 9 fraction
  digits instead of none) and 4 (`kind` `identity` instead of `note`), so an entry within the byte
  limit takes at most 14 000 + 780 + 28 + 15 + 10 + 4 = **14 837** < 16 320 bytes.
* **`ext.sync`** (12.3, top-level `ext` of the entry only) is left out of the byte count by writers with
  sync. It takes at most 1 204 bytes with its key and separator (docs/sync-1.md, section 15), so an entry
  still fits: 14 837 + 1 204 = **16 041** < 16 320. A writer without sync counts it and may therefore
  refuse an edit of an entry close to the limit; that is the only effect.

## 10. Secret records

`secrets.id` is a canonical UUID; the record is `seal(RK, entry id || "/secret/" || secret id,
value)` where the entry id is that of the entry that refers to the secret (section 10.1). A secret
holds one value:

| Referenced by | Plaintext | Length (checked when opened) |
|---|---|---|
| `token`/`secret` or a history item of an entry (current or previous password) | UTF-8 of the password | 1 to 4 096 code units, valid UTF-16 |
| `secret` of a `hidden` field whose role is not `note.body` | UTF-8 of the value | 1 to 4 096 code units, valid UTF-16 |
| `secret` of a `hidden` field with role `note.body` | UTF-8 of the note | 1 to 16 000 bytes, valid UTF-8 |
| `secret` of a `totp` field | the normalised `otpauth://totp/` URI (11.1) | 1 to 2 048 bytes |
| `secret` or `secrets` of a field of an unknown kind | defined by a later version | 0 to 16 320 bytes, not interpreted |

* The UTF-8 of a password or value is well-formed (no encoded surrogates, no overlong forms).
* **Immutable.** A changed value is a new secret record with a new random id; the old record is
  deleted in the same transaction. A secret record is never rewritten with other content under the
  same id.
* Secret records are **not opened on unlock**. A reader checks the plaintext of a
  secret (open under the aad of its referring entry, then the length rule of its row) whenever it
  opens it — to show, copy or export a value, to compute a code, or to re-seal it. A failure there
  refuses that operation as damaged data. Re-sealing a secret of an unknown field kind copies its
  bytes unchanged.

### 10.1 References

A *secret reference* is an id in one of exactly these places of an entry: `secret`, the `secret`
of a history item, `fields[].secret`, an element of `fields[].secrets`. The entry that holds it is
the *referring entry*. Reader rules, over the whole vault:

* every reference names a row of `secrets`;
* every row of `secrets` is named by **exactly one** reference in the whole vault (no secret
  without reference, no two references to one secret, also not within one entry).

Nothing inside `ext` is a reference (section 12, rule 6).

## 11. One-time codes

The secret record of a `totp` field holds an `otpauth://totp/` URI (the Key Uri Format) in the
normalised form of 11.1.

### 11.1 The normalised URI (stored form)

```
uri       = "otpauth://totp/" label "?secret=" key32
            [ "&issuer=" issuer ] "&algorithm=" alg "&digits=" digits "&period=" period
label     = pct(label text)                      may be empty
issuer    = pct(issuer text)                     present only if the issuer text is not empty
key32     = 16 to 128 characters of A-Z and 2-7 (11.2)
alg       = "SHA1" / "SHA256" / "SHA512"
digits    = "6" / "7" / "8"
period    = dec(p) with 15 <= p <= 300
pct(text) = the UTF-8 bytes of text; each byte that is not A-Z, a-z, 0-9, "-", ".", "_" or "~"
            written as "%" and two upper-case hex digits
```

The label text and the issuer text are valid UTF-8 without control characters (section 1). The
whole URI has at most 2 048 bytes. All five parameters are written in this order, the defaults
(`SHA1`, `6`, `30`) included.

**Normalising input (writer rules).** A writer accepts a URI typed, pasted, read from a QR image
or imported, and normalises it:

1. The scheme `otpauth` and the type `totp` are compared without regard to ASCII case. The type
   `hotp`, any other type, and vendor schemes (`steam://`, or `otpauth` with an `encoder`
   parameter, whatever its value) are refused with a message. A `#` anywhere refuses the URI (a
   fragment is never cut off and dropped).
2. The label is the text between `otpauth://totp/` and `?` (or the end), percent-decoded: `+`
   stays `+` (it is not a space), and a `%` not followed by two hex digits refuses the URI. It
   must decode to valid UTF-8 without control characters. A writer that has only a key (no URI)
   uses an empty label.
3. The query is split at `&` into `name=value` pairs; names are compared exactly (lower case).
   `secret`, `issuer`, `algorithm`, `digits` and `period` may each occur at most once, otherwise
   the URI is refused; any `encoder` parameter refuses it (step 1); every other parameter
   (`image`, `counter`, …) is dropped and never fetched. Values are percent-decoded as the label:
   `+` stays `+`, and a `%` not followed by two hex digits refuses the URI.
4. `secret` is required. U+0020 and trailing `=` are removed, `a`–`z` are upper-cased; the result
   must satisfy 11.2.
5. `algorithm`, compared without regard to ASCII case, is `SHA1`, `SHA256` or `SHA512`
   (default `SHA1`); `digits` is the decimal text `6`, `7` or `8` (default `6`); `period` is a
   decimal text without sign or leading zero, 15 to 300 (default 30). Anything else is refused.
6. The issuer text is kept (an empty issuer is omitted). If the label has the form
   `issuer:account`, it is kept as one text; the writer does not split it.

An importer that meets an invalid TOTP value skips that field with a warning instead of failing
the whole import. Parsing works on the bytes of the record, so that the key stays in wipeable
arrays (an implementation note, DESIGN 7.2).

**Reading (reader rules, only when a code is computed).** The value must begin with
`otpauth://totp/`, contain `?`, and its query must consist of `name=value` pairs in which
`secret` occurs exactly once and each of `issuer`, `algorithm`, `digits`, `period` at most once;
other parameters are ignored. `secret` must be a `key32` (11.2), and `algorithm`, `digits`,
`period`, when present, must have the forms of the grammar above; absent ones take their
defaults. A value that breaks these rules is an **error for that field** (no code is shown); it
never refuses the vault.

### 11.2 The key

`key32` is a string of `n` characters of the base32 alphabet (upper case, no padding),
16 ≤ n ≤ 128. Each character is 5 bits (its index in the alphabet), most significant bit first;
the `5n` bits are concatenated. The **key** is the first `floor(5n / 8)` bytes of these bits. The
remaining `5n mod 8` bits must be zero; otherwise the secret is refused (by a writer) or the field
is in error (for a reader). Every `n` from 16 to 128 is allowed, also those that RFC 4648 padding
would never produce (`n mod 8` = 1, 3 or 6), as long as the trailing bits are zero.

| `n mod 8` | trailing bits |
|---|---|
| 0 | 0 |
| 1 | 5 |
| 2 | 2 |
| 3 | 7 |
| 4 | 4 |
| 5 | 1 |
| 6 | 6 |
| 7 | 3 |

16 characters give a 10-byte (80-bit) key; 128 characters an 80-byte key.

### 11.3 The code (RFC 6238)

```
s         = the current time in whole seconds since 1970-01-01T00:00:00Z (UTC), s >= 0
T         = floor(s / period)
h         = HMAC-<alg>(key, T as 8 bytes, unsigned big-endian)        SHA-1, SHA-256 or SHA-512
o         = h[len(h) - 1] AND 0x0f
bin       = (h[o] AND 0x7f) << 24 | h[o+1] << 16 | h[o+2] << 8 | h[o+3]
code      = bin mod 10^digits, as `digits` decimal characters with leading zeros
remaining = period - (s mod period)                                    seconds the code stays valid
```

The HMAC key is the key of 11.2 as it is (RFC 2104 hashes a key longer than the block). The code is
computed in the backend; a code response carries `code` and `remaining` only.

### 11.4 What the format does not decide

Whether codes are kept in the same vault as the passwords is a user decision (concept 4.1). The
`reprompt` flag (section 9.1) asks for the master passphrase before a password (current or previous),
hidden or TOTP value of the entry is shown, copied, exported or used for a code, and before the flag is cleared, a hidden field
turned into text, or the kind changed; one re-entry opens all re-prompt entries for two minutes.
It is a rule of the app, not encryption: the file is the same with or without it.

## 12. Extensions: `ext` and `crit`

`ext` exists on the entry, on every field, on every URL object (optional there), on attachment
headers and on tombstones. `crit` exists on the entry, on every field and on every URL object
(optional there), not on headers or tombstones. Their form is section 8.3. A reader *understands*
a key of `ext` if the version of the specification it implements defines it. Format 7 defines three,
all added to format 7 under rule 4 of section 19: `passwordSet` (12.1) and `rotationDone` (12.2) on the
entry, and `sync` (12.3) on the entry and on tombstones. A reader of format 7 that predates one keeps it
unchanged and treats it as below.

Rules for every implementation that writes:

1. **Kept unchanged.** When it rewrites an object, it keeps every `ext` unchanged: the same keys in
   the same order, every value with the same structure, strings with the same content, numbers with
   the same literal text. The `ext` and `crit` count in the byte count (9.9).
2. **Optional keys.** A key of `ext` that is not named in the `crit` of the same object is
   optional: the feature that writes it must accept that an older writer keeps it unchanged while
   it changes the rest of the object (the value may become stale). A property whose meaning depends
   on other data of the object is either named in `crit` or records what it was written for (for
   example the URL it belongs to), so that a stale value is recognisable.
3. **Read-only entries.** An entry is *read-only* for a reader if its `kind` is unknown, or if the
   `crit` of the entry, of any of its fields or of any of its URL objects names a key the reader
   does not understand. For a format 7 reader that is every entry with a non-empty `crit` anywhere.
   A read-only entry is shown and its values can be copied, but the reader does not edit, trash,
   restore or purge it, does not change its `kind`, and does not change its `hint` (section 16).
   **Re-sealing** its records unchanged (a re-key, a later format update) is always allowed. A merge
   with sync may also adopt a read-only entry (section 19), write its `ext.sync`, and make a conflict
   copy of it that differs only in its id, the ids of its secrets and attachments, and `ext.sync`
   (docs/sync-1.md, 6.5); and it may apply a peer's tombstone that dominates a read-only entry
   (docs/sync-1.md, 7.2), deleting the entry and its records as a purge does (13.2). Nothing else of a
   read-only entry is changed. The rest of the vault stays
   writable.
4. **Removing objects.** Removing a whole field or URL object (with its `ext`) is allowed, unless
   its own `crit` names a key the writer does not understand (then rule 3 applies to the entry
   anyway). Removing a field removes its references: the secrets it names are deleted in the same
   transaction.
5. **No partial changes.** A writer never removes or adds a key of an `ext` it does not understand,
   and never changes a `crit`.
6. **No references.** Nothing inside `ext` refers to a record. References to secrets and
   attachments exist only in the places of sections 10.1 and 14.5, so that every reader can check
   them.

**Unknown field kinds** (9.3): the field is kept unchanged, at its position, with all its keys; it
is shown with its label as "a field of a newer Hatchlock", without a value, and an export leaves
out its `value` and its secret records (the reference names the field instead); its `secret` and
`secrets` are references. The entry stays writable unless rule 3 applies. Writing it again uses the
canonical form (8.4) with the optional keys in the order `value`, `secret`, `secrets`.

### 12.1 `passwordSet`: when the current password was set

An optional key of the **entry's** `ext` (never in `crit`): when the current password (`token` or
`secret`) was set, so that a report can name passwords that were not changed for a long time.
Entry-level `updated` cannot say this: a new tag changes it too.

* **Value:** `{"at": instant, "ref": string}` in this canonical order: `at` an *instant* (8.2), `ref`
  16 lower-case hex digits, the first 8 bytes of SHA-256 over the UTF-8 of `t:` followed by the
  `token`, or `s:` followed by the `secret` id in its canonical form (9.1). `ref` names the password
  reference the value was written for; it is not a reference (rule 6) and says nothing about the
  password.
* **Reading:** the time is known only if the value has this form, the entry has a current password
  and `ref` matches it; otherwise it is *unknown*. A value for another reference is *stale*: a
  writer that does not understand the key (one that predates it) changed the password and kept
  `ext`, as rule 2 requires. Entries without the key — written by such a writer or by an import —
  have an unknown time: `created` is not a substitute, as the password
  may be much older than the entry.
* **Writing** (writers that understand it): a write that changes the current password reference,
  or creates an entry with one (not an import), sets the key to `{"at": <updated of the write>,
  "ref": <of the new reference>}` in place of an earlier value, or at the end of `ext` if there was
  none. A write that would then break the byte limit (9.9) — which a password change must never
  do — removes the key instead (time unknown). A write that leaves the entry with no current
  password removes it. All other writes keep it unchanged. Its position among the other keys of
  `ext` and every other key stay as they are (rules 1 and 5); `crit` is never touched. Importers
  do not write it.
* **Size:** the key adds at most 80 bytes to the byte count; it is part of `ext` and counted there.

### 12.2 `rotationDone`: checked off the rotation list of a re-key

An optional key of the **entry's** `ext` (never in `crit`): when the user confirmed, after a re-key, that the
entry's secrets were changed at their source ("Changed at the site", section 16, `rotation`).

* **Value:** `{"at": instant}`. It records only its time, which is all its meaning depends on (rule 2): it
  checks the entry off the rotation list of a re-key whose `since` is not after `at`, and of no later one. For
  an entry that sync carried over the re-key, `at` must not be before `ext.sync.rekey` either (section 16).
* **Reading:** a malformed value, and one that the entry's `crit` names, counts as absent (the entry is open).
* **Writing:** checking an entry off sets it (in place of an earlier value, else at the end of `ext`), `rev` + 1;
  it is a content change (9.8) and subject to the byte limit (9.9). The forget step of the re-key removes it
  from every entry together with `rotation` (section 16). Read-only entries (rule 3) are not checked off.
* **Size:** at most 46 bytes in the byte count.

### 12.3 `sync`: the version of an entry for sync

An optional key of the **entry's** and the **tombstone's** `ext` (never in `crit`), written by versions
with sync: version vector, bases and the `rev` it was written for, on conflict copies also `copy` and
`rekey`. Its form, its canonical form and how it is merged are [docs/sync-1.md](sync-1.md), section 3.

* **Reading:** a reader without sync keeps it unchanged (rule 1); a malformed value is not damage
  (sync treats it as absent).
* **Writing:** writing it alone is not a content change (9.8); it is left out of the byte count by
  writers with sync (9.9). Its position among the other keys of `ext` is kept; a writer that adds it
  appends it.
* A writer without sync that edits the entry keeps it, and `rev` moves past `ext.sync.rev`: sync counts
  that edit to the device whose live vault it is (docs/sync-1.md, 6.2).

**Importers** never take `ext` or `crit` from a file (not even a Hatchlock export): they write
`{}` and `[]` (and omit them on URL objects). They always assign new random ids to entries, fields,
secrets and attachments.

## 13. Trash, purge and tombstones

### 13.1 Trash

* **Move to trash:** `trashed` = the current instant, `rev` + 1, `updated` = that instant. A trashed
  entry keeps its secrets, attachments and history; it is not shown in the list or search and is
  never offered for autofill.
* **Restore:** `trashed = null`, `rev` + 1, `updated` = the current instant.
* A trashed entry still counts everywhere: references, the attachment limits of the vault, the
  manifest.

### 13.2 Purge

* **When.** (a) At an **interactive** unlock (never at a non-interactive one, never on a read-only
  vault), every entry whose `trashed` lies more than 30 days (2 592 000 seconds) before the current
  wall-clock time is purged; all such entries in one transaction. (b) *Delete for good* of one
  trashed entry and *Empty trash* purge at once, after a confirmation.
* Entries that are read-only for the writer (12, rule 3) are never purged by it. A merge with sync that
  applies a peer's tombstone dominating such an entry (docs/sync-1.md, 7.2) is not a purge by this
  writer: it deletes the entry, its secrets, headers and chunks, and takes over the peer's tombstone.
* An entry whose purge is refused (read-only, or `rev` at its maximum, 9.8) is skipped and stays in
  the trash; the purge of the other entries proceeds.
* **What**, in **one transaction** per purge operation: delete the entry row; delete every secret
  row it references (10.1); delete every attachment header it references and every chunk of those
  attachments; insert a tombstone (13.3) with the same id; update the keyring (section 15): drop
  the keys no remaining token needs any more; write the manifest (generation + 1).

### 13.3 Tombstones

Row id = the entry id; record = `seal(RK, "tombstone/" || entry id, JSON)`:

```json
{"deleted":"2027-01-08T09:00:00Z","rev":4,"ext":{}}
```

| Key | Type | Rule |
|---|---|---|
| `deleted` | string | *instant* of the purge |
| `rev` | integer | 1 to 2^53 − 1; writers write the entry's last `rev` + 1 |
| `ext` | object | 8.3; writers of format 7 write `{}` |

Every key is present; no other key (no `crit`). Canonical order as the table.

* An entry and a tombstone with the same id never exist together (reader rule).
* Tombstones are **never removed** in format 7 and never rewritten except by re-sealing, and by a
  merge with sync, which may set or rewrite their `ext.sync` (12.3; docs/sync-1.md, section 7). Writers
  with sync write a tombstone's `ext` with `sync` (the purged entry's with this device's member + 1);
  writers without sync write `{}`.

## 14. Attachments

### 14.1 Format limits

These are reader and writer rules: a reader refuses a vault that breaks them.

| Limit | Value |
|---|---|
| per file (`size`) | 0 to 1 048 576 bytes |
| per vault | the sum of `size` over all attachment headers, trashed entries included, at most 33 554 432 bytes (32 MiB) |
| per entry | 10 attachments |
| name | 1 to 255 code units (14.2) |
| chunk | 16 000 bytes; 66 chunks at most per attachment |

### 14.2 Header

Row id = the attachment id, a random canonical UUID; record =
`seal(RK, "attachment/" || entry id || "/" || attachment id, JSON)`, the entry id being that of the
entry whose `attachments` names it.

```json
{"name":"passport.pdf","size":183402,"chunks":12,"digest":"<128 hex digits>","created":"2026-12-06T10:00:00Z","ext":{}}
```

| Key | Type | Rule |
|---|---|---|
| `name` | string | see below |
| `size` | integer | 0 to 1 048 576: the number of bytes of the file |
| `chunks` | integer | exactly `ceil(size / 16 000)` (0 to 66) |
| `digest` | string | 128 lower-case hex digits: `hex(SHA-512(content))`, the SHA-512 of the file's plaintext (the concatenated chunk plaintexts); for an empty file the SHA-512 of the empty string. It lies inside the sealed header, so it reveals nothing to someone with the file |
| `created` | string | *instant* the attachment was added |
| `ext` | object | 8.3; writers of format 7 write `{}` |

Every key is present; no other key. Canonical order as the table.

**Name.** Reader rules: 1 to 255 code units; not `.` and not `..`; no control character
(section 1); none of `/ \ : " * ? < > |`. Writer rules, in addition: the name is trimmed and contains
no character of category Cf (format characters, which include the bidirectional overrides). There
is no media type: the content is opaque. When a reader offers a file for saving, it replaces
every control character and every character of category Cf in the suggested name by `_`, so
that a name from a writer with an older Unicode version cannot carry a bidirectional override
into a file name.

An attachment is **immutable**: a changed file is a new attachment with a new id; header and chunks
are deleted together. Re-sealing (a re-key) re-seals the chunks and the header with everything unchanged:
the `digest` is over the plaintext and stays the same, so "same id, same content" holds across
re-keys (for the sync).

### 14.3 Chunks

* The content is cut into pieces of 16 000 bytes: chunk `n` holds bytes `16 000·n` to
  `min(16 000·(n+1), size) − 1`. Every chunk but the last has exactly 16 000 bytes, the last 1 to
  16 000; an empty file has no chunk.
* Id = attachment id `|| ":" ||` four lower-case hex digits of `n` (`0000` to `0041`): 41 ASCII
  characters, matching `<canonical UUID>:[0-9a-f]{4}`.
* Record = `seal(RK, "chunk/" || attachment id || "/" || dec(n) || "/" || dec(chunks), bytes)`.
  For example chunk 11 of 12: aad `chunk/<attachment id>/11/12`.

### 14.4 Download (reader rules)

Chunk records are **not read on unlock**. Before an attachment's content is handed out, the reader:

1. reads and opens the chunk records `0 … chunks − 1` in order, each with its aad, after checking
   in SQL that its `length(record)` is at most 16 097 bytes (97 + 16 000) before it is fetched;
   checks that every chunk but the last has 16 000 bytes and the last 1 to 16 000, and that the
   lengths add up to `size`;
2. compares `SHA-512` of the concatenated plaintext with the header's `digest`, in constant time.

Any failure refuses **that download** ("this attachment is damaged"); nothing is handed out, the
rest of the vault stays usable. A download is always offered as opaque bytes
(`application/octet-stream`); the content is never interpreted or rendered.

### 14.5 References

An *attachment reference* is an id in the `attachments` array of an entry. Reader rules: every
reference names a row of `attachments`; every row of `attachments` is named by exactly one
reference in the whole vault; the header opens under the aad formed with the referring entry's id.

## 15. Keyring

The keys of tokens the vault cannot derive from `DK` (imported tokens, the former data key of
a re-key). Plaintext: a sequence of 102-byte entries, at most 160:

```
salt (32) || m (4) || t (1) || p (1) || key (64)
```

A key belongs to every token with this salt and these parameters; each (salt, m, t, p) occurs
once. The parameters are checked as in section 2. Every token of every entry (current and
previous) that is not the vault's own (section 17) must have its key in the keyring; "every
entry" includes the entries of unknown kinds and trashed entries. Writers drop keys no token
needs any more (the keys of a purged entry's tokens are dropped when no other token needs them)
and accept at most 159 keys of imported tokens. A writer refuses an imported token whose salt is
the Argon2id salt of a slot (the master slot's kek salt, a recovery salt): the import would put
that slot's key into the keyring.

## 16. State record

A JSON object (section 8.1), sealed with aad `vault-state`: everything the vault remembers besides
its entries and slots. Keys, all optional:

| Key | Type | Meaning |
|---|---|---|
| `migratedFrom` | integer 2 to 5 | reserved |
| `migratedAt` | instant | reserved |
| `recoveryCode` | object `{"requiredSince": instant}` | reserved; `requiredSince` is optional inside the object, other keys inside it are kept and ignored |
| `preUpdateBackups` | array of `{"file": string, "fromFormat": integer, "created": instant}` | reserved |
| `rotation` | object `{"since": instant, "entries": [id, …]}` | the open rotation list of the last re-key (see below) |
| `formatUpdates` | array of `{"from": integer, "to": integer, "at": instant}` | reserved; `from` and `to` integers from 2 to 2^31 − 1 with `from < to` |
| `cardNumberHint` | boolean | the vault setting for the card number hint (9.3.1); absent means `true` |
| `browserAccess` | boolean | the vault setting "browser access" of the app's browser bridge; absent means `true`. It is a rule of the app, not of the format: `false` makes an app answer every request of a browser extension for this vault with a refusal |

* **Reserved keys** (`migratedFrom`, `migratedAt`, `recoveryCode`, `preUpdateBackups`,
  `formatUpdates`): no writer of format 7 sets them. A reader checks their types as the table
  gives them and keeps them unchanged when it rewrites the record.
* Duplicate keys and trailing data are invalid; a known key with a value of the wrong type is
  invalid. Inside the items of `preUpdateBackups` and `formatUpdates`, the listed keys are required
  with their types; other keys in an item are kept unchanged.
* The values of keys a reader does not know, and of unknown keys in items, are undefined values
  (8.1): depth at most 32, number literals of at most 100 characters.
* **Keys a reader does not know are kept unchanged** when it rewrites the record, with their
  position and the literal text of their numbers (8.1): an implementation keeps the parsed JSON
  values and changes only the keys it owns.
* The record must fit into one record plaintext (16 320 bytes).
* **`rotation`** (written by versions after 2.2.0; the re-key itself is not part of the format, section 19). `since` is
  when the re-key was made. The rotation list is **derived**, not stored: an entry is open if its `created` is not
  after `since` and its `ext` has no `rotationDone` (12.2) whose `at` is at or after `since`; besides, every id in
  `entries` that names an entry without `rotationDone` is open. Writers write `entries` as `[]`: a list of entry
  ids (39 bytes each) would not fit into the 16 320 bytes of the state record for a vault of more than about 400
  entries. A writer that finds ids there keeps them. A new re-key sets `since` anew, which puts every entry back
  on the list: `since` is later than every `created` and every `rotationDone.at` (one that is no instant of 8.2
  counts as absent). The exception is the latest instant of 8.2, `9999-12-31T23:59:59.999999999Z`: if an entry
  carries it, `since` is that time as well, and so is every check mark made for this re-key. What is checked off
  at that time stays off the list of a further re-key before the forget step. The forget step removes
  `rotation`. An entry carried over a re-key by sync has `ext.sync.rekey` (12.3): while `rotation` is present,
  it is also open if that instant is later than its `rotationDone.at`, or if it has no `rotationDone`. A
  released version without sync does not know this rule and shows a carried entry whose `created` is after
  `since` as checked off. That is not damage: the former key stays in the keyring while a token needs it
  (section 15), and sync notices a forget step such a version runs (it records `forgot`,
  docs/sync-1.md, 9.4).
* **`sync`** (written by versions with sync): the sync state of this vault — sync id, epochs, device registry,
  removed slots, last-writer-wins counters, the publisher block. Its form and merge are
  [docs/sync-1.md](sync-1.md), section 8; a reader without sync keeps it as an unknown key.
* **Changing `cardNumberHint`** (writer rule): setting it to `false` sets `hint = ""` on every
  field with a non-empty hint; setting it to `true` (or removing it) writes the hint of every
  `hidden` field with role `card.number` from its secret (9.3.1). Both happen in the same
  transaction as the setting, `rev` + 1 for each changed entry. An entry for which the change is
  refused — by the byte limit (9.9), `rev` at its maximum (9.8), a damaged secret (10) or because
  it is read-only (12, rule 3) — is skipped and left as it is; the user is told which entries were
  skipped (by title).

## 17. Tokens and passwords

The vault's own tokens carry `vault.token_salt` and the vault parameters (`kdf_memory_kib`,
`kdf_iterations`, `kdf_parallelism`); their password key is `DK` itself. Other tokens use the
key from the keyring (section 15). For a token with key `K`:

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

## 18. Manifest

### 18.1 Encoding

The manifest plaintext is exactly **96 bytes**:

| Offset | Length | Content |
|---|---|---|
| 0 | 8 | generation (signed 64-bit, must not be negative) |
| 8 | 4 | number of rows in `entries` |
| 12 | 4 | number of rows in `secrets` |
| 16 | 4 | number of rows in `slots` |
| 20 | 4 | number of rows in `tombstones` |
| 24 | 4 | number of rows in `attachments` |
| 28 | 4 | number of rows in `chunks` |
| 32 | 64 | digest |

The counts are `COUNT(*)` of each table.

```
digest = SHA-512( "seed-perm-pw-mgr/v1/vault/manifest-7"                       36 bytes, no terminator
                  || SHA-512(token_salt (32) || m (4) || t (1) || p (1))
                  || SHA-512(keyring record)
                  || SHA-512(state record)
                  || for each slot, sorted by id (unsigned bytes):
                         id (16) || kind (1) || SHA-512(params) || SHA-512(wrapped) || SHA-512(meta)
                  || for each entry, sorted by id (ASCII):      id (36) || SHA-512(entry record)
                  || for each secret, sorted by id (ASCII):     id (36) || SHA-512(secret record)
                  || for each tombstone, sorted by id (ASCII):  id (36) || SHA-512(tombstone record)
                  || for each attachment, sorted by id (ASCII): id (36) || SHA-512(header record)
                  || for each chunk, sorted by id (ASCII):      id (41) )
```

* The hashes are over the **sealed** records as stored; ids are their ASCII bytes (slot ids the
  16 raw bytes). Sorting is by unsigned byte values; with canonical ids that is the order of the
  lower-case text, so the chunks of one attachment are consecutive in the order of `n`.
* `m` is `kdf_memory_kib` as 4 bytes, `t` and `p` one byte each. The plain columns `token_salt`
  and the parameters are covered directly; slots of unknown kinds are covered like all others.
* Chunks are covered **by id only**; their content is pinned by the header's `digest`, which the
  manifest covers through the header's hash.
* The manifest is sealed under `RK` with aad `vault-manifest`. `generation` grows by one with
  every write transaction. `created` of the `vault` table is not covered (informational).

### 18.2 Verification on unlock

In one read transaction (section 5), first step 0 (after the schema of step 1, which reads only
`sqlite_master`, `pragma_table_info` and the header):

0. **Bounds, before any other value is read.** Check in SQL that `vault` has one row with `id = 1`
   and that `length(manifest_record)` is 193 (97 + 96); read and open the manifest record. Then,
   before any other value is read, check in SQL:
   * the storage classes and distinct ids of section 3;
   * `COUNT(*)` of each table equals its count in the manifest;
   * `length()` of every record column is 97 to 16 417 bytes (97 + 16 320), that of
     `chunks.record` 97 to 16 097 (97 + 16 000); `length(slots.wrapped)` and `length(slots.meta)`
     included;
   * `length(slots.params)` is within 4.2 for a slot of a defined kind (1 to 4) whose first
     byte of `params` is `01`: 40 or 48 (master), 36 to 1 058 (passkey), 43 (recovery), 2 (device);
     for any other slot (an unknown kind or version) at most 16 320 bytes, so that no row is read
     unbounded;
   * every id has its exact length: 36 bytes in `entries`, `secrets`, `tombstones`,
     `attachments`; 41 in `chunks`; 16 in `slots`; and `length(vault.token_salt)` is 32.

Then read the `vault` row, every row of `slots`, `entries`, `secrets`, `tombstones` and
`attachments`, and **only the ids** of `chunks`, and check, in this order or any order with the
same result:

1. **Schema** (section 3) and `user_version = 7`.
2. **Ids:** entry, secret, tombstone and attachment ids are canonical UUIDs; chunk ids match 14.3.
3. **Manifest:** open it; its length is 96; recompute counts and digest from the rows read; all
   seven values must be equal and the generation not negative.
4. **Slots** of a defined kind have valid parameters; at most one master and one recovery slot;
   every slot meta opens and decodes; the state record opens and decodes (section 16).
5. **Entries** open (aad = id) and decode (section 9), the reader rules of 9.1–9.9 included.
6. **Tombstones** open (aad `"tombstone/" || id`) and decode (13.3); no id is both an entry and a
   tombstone.
7. **Secret references** (10.1): every reference names an existing secret; every secret is named
   exactly once.
8. **Attachment references** (14.5): every reference names an existing header; every header is
   named exactly once; each header opens with the aad of its referring entry and decodes (14.2).
9. **Chunks:** every chunk id's attachment id is a header; for each header the chunk ids are exactly
   `0 … chunks − 1`; no other chunk exists.
10. **Limits** (14.1): the sum of `size` over all headers is at most 33 554 432.
11. **Keyring:** every token of every entry that is not the vault's own has its key in the keyring
    (section 15).

Any failure refuses the vault as damaged or tampered with. Not checked on unlock:
the plaintext of secret records (10) and the chunk records (14.4). Detected: a removed, inserted,
swapped, edited or rolled-back slot, entry, secret, tombstone, header, chunk row, keyring or state
record (a changed chunk record on download, through `digest`), records of another vault, changed
token parameters. Not detected (out of scope): a rollback of the whole file to an earlier
consistent copy.

## 19. Writing, and rules for later versions

* **One transaction per operation.** Every write replaces the changed rows and the manifest
  (generation + 1) in one SQLite transaction; a crash leaves the previous state.
* **Concurrent writers** (writer rule). Every write transaction begins with `BEGIN IMMEDIATE`,
  re-reads `vault.manifest_record` and aborts, writing nothing, unless it is byte-identical to the
  manifest record this writer last verified or wrote. This check is the format's guard against
  concurrent writers. The lock files of the reference (in a per-user local folder, never next to
  the vault; DESIGN.md 9.4) are an application convention, not part of the format.
* **Slots are never rewritten.** A writer adds and removes whole slots; it never changes a slot
  in place, and never drops or rewrites a slot it does not understand.
* **A new master slot** (new or changed master, key file on, off or replaced) needs the master
  passphrase typed in that operation, a new slot id, a new meta record, and a new kek salt when
  the master changes (the reference keeps the salt when only the key file changes). The old
  master slot is removed in the same transaction.
* **New vaults** are created with all seven tables, `user_version = 7`, a master and a recovery
  slot (4.6), an empty keyring, the state record `{}` and the manifest with generation 0.
* **Entry records.** Every write of an entry checks the reader rules of section 9 and the writer
  rules of 9.1–9.9, writes the canonical form (8.4), and applies 9.8 for `rev`.
* **Adoption by a merge with sync** (docs/sync-1.md): a merge may put a peer's sealed record into the
  vault byte for byte when it has the same id and is sealed under the same `RK` (the same aad), and only
  if its plaintext is already in the canonical form (8.4), so that the rule above still holds; otherwise
  the merge writes the plaintext anew in the canonical form. An adopted entry keeps its `rev`, `updated`
  and `ext`.
* **Secrets, headers and chunks are immutable** (10, 14.2). A write that drops a reference deletes
  the record it named in the same transaction (a removed field, a password moved out of the
  history, a removed attachment with all its chunks). Nothing is ever orphaned, even for a moment
  between transactions.
* **Re-key** (a new `DK`) is not a part of the format: the concept
  [unlock-and-recovery](concepts/unlock-and-recovery.md) (section 9) and DESIGN.md 9.20 describe the
  reference's. A re-key writes a valid file of this format in one transaction: a new `token_salt`, every slot
  replaced, the former `DK` in the keyring under the former token salt and parameters (section 15) while a
  token needs it, the state with `rotation` (section 16), and every record sealed anew under the new `RK`. This
  rule fixes what re-sealing must keep: entries and tombstones with the same JSON (`rev` and `updated`
  unchanged), secrets and chunks with the same bytes, headers with the same JSON (the `digest` is over the
  plaintext); read-only entries too.
* A vault that is read-only for a reader (a slot it does not understand, rule 2) is not written at
  all: no purge, no setting, no update of the format.

Rules for later format changes:

1. Format 7 defines all four slot kinds and the state keys of section 16; every reader of format 7
   reads, keeps and verifies what later versions of format 7 write in those places.
2. **A slot a reader does not understand** (section 4.2) makes the vault **read-only** for that
   reader: it can be unlocked through a slot it understands and read, and nothing is written.
3. **State keys a reader does not know** are kept unchanged (section 16), and so is every other
   undefined value (8.1: unknown keys in items of `preUpdateBackups` and `formatUpdates`, `ext`),
   with the literal text of its numbers; depth and number literals are bounded as in 8.1.
4. **Without a new format**, a later version may add: entry kinds and field kinds (matching the
   grammar of 9.1 and 9.3), roles (matching the grammar `[a-z]{1,15}\.[a-z]{1,24}` of 9.3: no
   digits), keys of `ext` on any object, with `crit` where a reader must understand them
   (section 12), state keys, keys of a slot meta with writer rules only (as `protection`, `model`
   and `construction` of 4.5), and parameters of the TOTP URI that a reader may ignore. A later field
   kind uses only the keys of the unknown-kind column of 9.3, with their types (`value` a string of
   at most 4 000 code units, `secret` an id, `secrets` an array of at most 8 ids); field kinds that
   need several secrets use `secrets`. **Writer rule:** the plaintext of every secret record that a
   field of a later kind names (through `secret` or `secrets`) begins with the byte `0xFF`, which
   never occurs in UTF-8, so that a reader that takes it for text by mistake refuses it as damaged
   (section 10: "not valid UTF-8") instead of showing or exporting it. Such a record is therefore
   at least 1 byte long. Readers of format 7 never interpret these records (10, 12.3); they do not
   check this byte.
5. **A new `user_version`** (format 8) is needed for anything a reader of format 7 could damage or
   refuses: a new table or record type; a change of `seal`/`open`, of any aad, of the manifest, of
   a slot, of the keyring or of tokens; a new key outside `ext` in the entry, in a history item, in
   a field of a known kind, in a URL object, in an attachment reference, a header or a tombstone;
   in a field of an unknown kind any key or type beyond the unknown-kind column of 9.3; a role
   outside the grammar of 9.3; a change of a reader
   rule (a bound, a count, a grammar, the attachment limits or the chunk size); a change of what
   counts as a reference. Such a change needs a verified backup before the update and a new row in
   `VaultFormat.FIRST_VERSION` of the reference. A reader of format 7 treats the new format as in
   section 20.

## 20. Files of other formats

The format of a file is its `PRAGMA user_version`. A reader reads it, and the write-ahead-logging
flags (bytes 18 and 19), from the database header itself before it opens a SQLite connection
(DESIGN.md 9.11), so that opening a file it does not read changes nothing: no journal is rolled
back, no `journal_mode` is set, no `-wal` or `-shm` file is created.

* `user_version = 7`: a vault of this specification.
* **A larger `user_version`** (format 8 or later, section 19 rule 5) was written by a later
  version. A reader of format 7 neither unlocks nor writes it and leaves the file byte-identical;
  it says that a newer Hatchlock is needed.
* **A smaller `user_version`** is not a vault this specification describes: a reader refuses the
  file and writes nothing to it.

Every later format keeps `journal_mode = DELETE`, so that a reader of format 7 recognises it from
the header alone.

## 21. Test vectors and fixtures

* `src/test/resources/vectors/format7-vectors.json`, checked by `Format7VectorsTest` (Java) and
  recomputed by `check_format7_vectors.py` (Python standard library only), with:
  * **entry JSON v2**: one entry of every known kind, every known field kind, an unknown kind, an
    unknown field kind with `secret` and `secrets`, an unknown role; `ext` with the number literals
    `1e2`, `1.50` and a 30-digit integer that must survive a rewrite byte for byte; `crit` on the
    entry, on a field and on a URL object (each making the entry read-only); the example entry of
    9.1 (with full ids and token), and the same entry with a non-empty `crit`; invalid inputs that
    must be refused: duplicate keys (top level, in a field, inside `ext` as `{"a":1,"a":2}`, and
    as `{"a":1,"a":2}`), an unknown top-level key, a `crit` naming an absent key, `ext`
    deeper than 32, a number literal of 101 characters, an unpaired surrogate escape;
  * **canonical form and byte count**: an entry at exactly 14 000 bytes and one at 14 001, with
    their canonical bytes and counts, including characters of every escaping cost of 8.4;
  * **secret records** of every reference type (password, hidden value, `note.body`, TOTP URI, a
    field of an unknown kind), with aad and sealed record for a fixed nonce. The two records of a
    field of an unknown kind (random bytes, and an empty one) are reader vectors: a reader opens
    them and re-seals them unchanged, and does not check the first byte. Their plaintexts do not
    follow the writer rule of section 19 rule 4 (first byte `0xFF`);
  * **tombstones** (JSON, aad, sealed record), one with `ext.sync` (12.3);
  * **state records**: `formatUpdates` with one and with two items; a state record with
    `formatUpdates` and an unknown key holding the number literals `1e2` and `1.50`, which must
    survive a rewrite byte for byte; a state record with the key `sync` (16), kept byte for byte by a
    writer without sync; invalid: a `formatUpdates` item with `from` not less than `to`;
  * **entry rewrites**: a writer keeps `ext` unchanged when it changes the title and when it
    moves an entry to the trash, and keeps an `ext.sync` (12.3) byte for byte when it renames the entry;
  * **attachment headers** with `digest` and their chunks for files of 0 bytes, 1 chunk, exactly
    16 000 bytes, 16 001 bytes and 1 048 576 bytes (aad of every chunk, `digest`). The content of
    the 1 MiB file is generated, not listed: SHA-512 in counter mode, block `i` =
    `SHA-512(seed || uint32 i)` for `i` = 0, 1, …, concatenated and truncated to the size
    (16 384 blocks for 1 048 576 bytes), with seed the ASCII bytes
    `seed-perm-pw-mgr/v1/test/attachment-1mib`;
  * the **manifest** of a vault with every record type, a slot of a known, a device and an unknown
    kind, and chunks of two attachments (ordering);
  * **TOTP**: the test vectors of RFC 6238 appendix B (SHA-1, SHA-256, SHA-512, 8 digits) and
    codes for base32 keys of every remainder `n mod 8`, each with valid and with invalid trailing
    bits; normalisation of input URIs (case, padding, spaces, dropped parameters, duplicates,
    `hotp`, Steam, `+` in the label and in values, a `%` without two hex digits, an `encoder`
    parameter, a `#` fragment) to their stored form or their refusal.
* `src/test/resources/vectors/format6-vectors.json`, named after the format that introduced these
  constructions, checked by `Format6VectorsTest` (Java) and recomputed, except Argon2id, by
  `check_format6_vectors.py` (Python standard library only): known answers for the constructions
  of sections 2, 4, 6 and 7 — Argon2id with NFC input and the program's associated data, every
  slot parameter encoding, associated data, `SK_M` with and without key file (with the key file's
  id and text), `SK_P`, `SK_R`, `SK_D`, the recovery code (secret, check and text of four
  secrets, typed forms with prefix, case, spaces and aliases, invalid codes with their problem and
  group, and a whole recovery slot from its code: parameters, Argon2id of the raw secret, `SK_R`),
  `RK` and the record encryption. Its Argon2id outputs are recomputed by `check_crypto_vectors.py`.
* `src/test/resources/vectors/recovery-shares-vectors.json`, checked by `RecoverySharesVectorsTest`
  (Java) and recomputed by `check_recovery_shares_vectors.py` (Python standard library only): the
  recovery shares of 4.4.2 — products and inverses of the field, splits for given coefficients
  (`k = 2` with `n = 2` and `n = 16`, `k = 16` with `n = 16`, the secrets `00…00` and `FF…FF`,
  coefficients of zeros, the example of the concept), the draw order from a generated random
  stream, combinations (typed forms, duplicates, extra and inconsistent shares, a conflict, forged
  consistent sets and the order in which candidates are tried against a slot), refused
  combinations with their problem and the shares named, refused shares with their problem and
  group, and telling a code from a share. Every secret that is also a recovery-code vector of
  `format6-vectors.json` has the same code text there.
* `src/test/resources/vectors/crypto-vectors.json`, checked by `CryptoVectorsTest` (Java) and recomputed
  by `check_crypto_vectors.py` (Python with the `cryptography` package; `requirements.txt` and the
  README in that folder): the primitives under the format — Argon2id with the program's associated
  data from the floor of section 2 to the default parameters (1 GiB) and parameters that must be
  refused, HKDF with HMAC-SHA-512 and HMAC-SHA-256 (RFC 5869 vectors, the longest output), scrypt,
  tokens and their passwords (section 17) from a master passphrase and from `DK`, with the bytes
  and candidates `Encode` uses, token texts that must be accepted or refused, and age export files
  (scrypt recipient) for fixed file key, salt and nonce, with files that must be refused. The
  same script recomputes the cryptographic part of `bridge-vectors.json`.
* `src/test/resources/vectors/rekey-vectors.json`, checked by `RekeyVectorsTest` (Java) and
  recomputed by `check_crypto_vectors.py`: the steps of a re-key (section 19) applied to the vault
  of `format7-vectors.json` — `RK` and `RK'`, the keyring that keeps the imported keys still needed
  and adds the former `DK` under the former token salt and parameters (section 15), the state with
  `rotation` (section 16), an entry, a secret, a tombstone, an attachment header and a chunk sealed
  anew, the passwords of tokens from before and after, and an entry with `rotationDone` (12.2).
* `src/test/resources/vectors/device-vectors.json`, checked by `DeviceVectorsTest` (Java) and
  recomputed by `check_crypto_vectors.py`: how the native apps produce the device key of a device
  slot (concept device-slot, 4.4: P-256 ECDH and ML-KEM-768, combined by HKDF), `SK_D`, the wrap and a
  meta record with `protection`, `model` and `construction` (4.5), and the record the device keeps
  (concept 5.2), with invalid points and records.
* `DeviceSlotsTest`: a vault with three device slots whose meta holds a value this version does
  not know, an unknown key, `protection: 7`, a 500-character `model` and a `construction` of the
  wrong type opens, stays writable and lists them; only device slots of version 1 are removed.
* `src/test/resources/fixtures/format7/` (`Format7FixtureTest`; README there): a format 7 vault
  with published secrets that holds every kind, every field kind, a trashed entry, a tombstone and
  an attachment.

## 22. Choices made by this specification

Details the concept leaves open or ambiguous, and the rule chosen here:

1. **Instants:** readers accept 1 to 9 fraction digits and `Z` only (year 0001–9999, seconds
   00–59); writers write 0, 3, 6 or 9 (8.2).
2. **Integers** of this specification (`rev`, `size`, `chunks`, state integers) must be plain
   integer literals; `1.0` or `1e0` are invalid (8.2).
3. **Depth and number literals** of every undefined value (`ext`, unknown state keys, unknown
   slot-meta keys, unknown item keys of `preUpdateBackups`/`formatUpdates`): the value itself (the
   `ext` object) is depth 1, nothing deeper than 32; literals of at most 100 characters, kept
   verbatim (8.1).
4. **`ext` keys** grammar applies to the top-level keys of `ext` only; nested keys are any strings.
   Strings in `ext` are kept by content and re-escaped canonically; only numbers keep their literal.
   Member order of `ext` objects is kept as read (8.3, 8.4).
5. **`crit` naming a key absent from the same `ext`** is invalid (8.3).
6. **Format 7 defines no `ext` key that may be named in `crit`** (`passwordSet`, 12.1, and `rotationDone`, 12.2, never are),
   so any non-empty `crit` makes the entry read-only (12).
7. **URL objects:** writers omit `ext`/`crit` when empty; a present empty one is accepted and
   dropped on rewrite (9.4).
8. **History items** must have both keys `token` and `secret` present (9.2).
9. **Unknown kinds:** history items still need exactly one of `token`/`secret`; `token` and `secret`
   may both be set (9.1).
10. **Unknown field kinds:** `secret`/`secrets` are never `null` when present; `secrets` holds 0 to
    8 ids; on rewrite optional keys are ordered `value`, `secret`, `secrets` (9.3, 12).
11. **Role/kind combinations and `urls` on non-login kinds** are not reader-checked (9.6).
12. **Field labels** are trimmed by writers; text field values and notes are kept as typed (9.3).
13. **Trimming** uses the fixed white-space set of Java's `Character.isWhitespace`; readers never
    trim or check trimming (1).
14. **Tags:** readers check count, 1–50 code units, no Cc, no `,`; NFC, Cf and uniqueness are writer
    rules; the comparison is Java `toLowerCase(Locale.ROOT)` / Rust `str::to_lowercase`, equal only
    for the same Unicode version, which is harmless for a writer rule (9.7).
15. **Attachment names:** Cf is a writer rule only (Unicode-version dependent); readers check
    length, `.`/`..`, Cc and the nine ASCII characters (14.2).
16. **Card hint:** reader checks length only; writer derives it from the ASCII digits of the value,
    for `hidden` fields with role `card.number` only; the setting is the state key
    **`cardNumberHint`** (boolean, absent = `true`); turning it off clears every hint, turning it
    on fills them, in one transaction; entries for which the change is refused (byte limit, `rev`
    maximum, damaged secret, read-only) are skipped and named (9.3.1, 16).
17. **Byte limit scope:** the writer refuses only writes that change `title`, `username`, `urls`,
    `notes`, `fields`, `attachments`, `tags`, `expires`, `ext` or `crit` and end above 14 000
    bytes and above the count before the write; kind, password, flag and trash changes are not
    refused for it (9.9). Otherwise an entry above the limit, which a reader accepts, could not
    even be trashed, nor shrunk.
18. **`rev` at its maximum:** further changes and the purge are refused (9.8); tombstone `rev` is
    reader-checked as 1 to 2^53 − 1 (13.3).
19. **`updated`** changes with `rev`; re-sealing changes neither (9.8).
20. **Secret records are not opened on unlock**; their length rules and the aad binding to the
    referring entry are checked whenever they are opened (10).
21. **Secret length for unknown field kinds:** 0 to 16 320 bytes, uninterpreted (10).
22. **Note body rule** depends on field kind and role only (`hidden` + `note.body`), not on the
    entry kind (10).
23. **TOTP stored form:** all of `algorithm`, `digits`, `period` always written; `issuer` only if
    non-empty; label and issuer percent-encoded with upper-case hex except unreserved characters;
    `:` in the label encoded too; unknown parameters dropped by writers and ignored by readers;
    duplicate known parameters refused (11.1).
24. **Base32 lengths** with `n mod 8` = 1, 3, 6 are accepted if their trailing bits are zero, as the
    concept's rule implies (11.2).
25. **Purge:** all due entries of one unlock in one transaction; 30 days = 2 592 000 seconds;
    read-only entries are never purged; entries whose purge is refused are skipped, the rest
    proceeds; the keyring drops keys no token needs any more (13.2).
26. **Tombstones** have no `crit` (13.3); **headers** have no `crit` (14.2).
27. **Attachment `digest`** is the SHA-512 of the plaintext, so re-sealing (a later re-key) keeps
    the header JSON unchanged (14.2, 19).
28. **`formatUpdates` items:** `from`/`to` integers 2 to 2^31 − 1 with `from < to`; extra keys in
    items of `formatUpdates` and `preUpdateBackups` are kept (16).
29. **Schema:** any `sqlite_autoindex_*` index of one of the seven tables (`vault` included) is
    accepted; an extra column in any table refuses the vault (3).
30. **`recoveryCode`:** `requiredSince` is optional inside the object, other keys inside it are
    kept and ignored (16).

## 23. Problems found, and how they were resolved

Points where the concept was incomplete or risky. Resolutions by the author of the concept are
marked **Resolved**.

1. **Concept 6.2 vs. secrets not opened on unlock.** The concept says every secret is referenced
   "by … the entry named in its associated data". That can only be checked by opening every
   secret on unlock, which costs memory. This specification checks the reference structure on
   unlock and the aad when a secret is opened (choice 20). An attacker cannot exploit the gap (the
   manifest covers every secret record), but a buggy writer's mistake shows only later.
   **Resolved:** accepted; the concept says so (concept 6.2).
2. **The concept's writer byte limit would block trashing.** "A writer refuses a larger entry"
   applies to every write; an entry above 14 000 bytes (which a reader accepts) could then not be
   trashed, restored or get a new password. **Resolved:** choice 17 confirmed.
3. **Unicode-version dependence in names and tags.** Cf (bidirectional overrides) in attachment
   names is a writer rule only here; a vault written by a buggy or older-Unicode writer could carry a
   bidi override into a download file name. Consider a fixed, version-independent list of
   forbidden format characters (for example U+061C, U+200B–U+200F, U+202A–U+202E, U+2060–U+2064,
   U+2066–U+206F, U+FEFF) as a reader rule, or sanitising at download. **Resolved:** names are
   sanitised when offered for saving (14.2).
4. **Number literals in the Java reference.** Jackson's tree model does not keep number literals
   (`1e2` reads back as `1E+2` with `BigDecimal`); `ext` needs a raw-literal value type in Java as
   in Rust. Not a format problem, but the first vector will fail without it. **Resolved:** an
   implementation requirement of the reference.
5. **Re-sealing and "same id, same content".** A `digest` over the sealed chunks would change
   whenever the chunks are re-sealed (a later re-key), so the header of an attachment would change
   although its id and file do not, against the sync concept's "secrets and attachments are
   immutable". **Resolved** by the plaintext digest: `digest` is the SHA-512 of the plaintext, so
   re-sealing leaves the header JSON unchanged (14.2, choice 27).
6. **Concept figures.** The full history costs 780 bytes, not "about 750". It still fits; the
   vectors should pin the exact values. **Resolved:** concept corrected; vectors pin the values.
7. **Attachment headers have no `crit`.** A later property of an attachment that an older writer
   must not ignore can only be made critical through the entry's `crit`. Acceptable while headers
   are never edited (only re-sealed), but worth stating in the concept. **Resolved:** stated in the
   concept (8.1).
8. **Card hint and read-only entries.** Turning the hint setting off cannot clear hints in entries
   that are read-only for the writer (12 rule 3), so four digits may stay in such entries; the UI
   should say so. **Resolved:** such entries are skipped and named to the user (16).
9. **Purge vs. read-only entries.** A trashed entry that is read-only for this reader (written by
   a newer version) is never purged by it; on a computer that runs only the older version it stays
   in the trash indefinitely. **Resolved:** accepted; updating that computer purges it.
10. **"Simple lowercase mapping" (concept 3.6) is not what `toLowerCase(Locale.ROOT)` does:** Java
    applies the full mapping (U+0130 becomes two code points, a final capital sigma becomes `ς`).
    This specification follows the named Java call; the concept's wording should be corrected or
    the rule changed to a per-code-point simple mapping. **Resolved:** the concept now names the
    full lowercase mapping of `toLowerCase(Locale.ROOT)` and Rust `str::to_lowercase`.

### 23.1 Second review

A second independent review of this specification found 16 points (no high, six medium), all
resolved in this text. Those that concern the format as it is now:

| # | Finding | Resolution |
|---|---|---|
| F1 | Storage classes, row count of `vault` and distinct ids were not reader rules. | `typeof` of every column, one `vault` row with `id = 1`, distinct ids, counts as `COUNT(*)`; writers bind ids as TEXT and records as BLOB (3, 18.2). |
| F2 | Oversized rows were read before anything bounded them. | Step 0: manifest first, then counts, record, params and id lengths checked in SQL before any other value is read; `open` refuses records over 16 417 bytes; chunk length checked before fetching (7, 14.4, 18.2). |
| F3 | Concurrent writers were guarded only by the reference's lock file. | `BEGIN IMMEDIATE` and a byte-identical manifest re-read in every write transaction; the lock file is an application convention (19). |
| F5 | The byte count's replacements could be read as applying to fields. | Only the top-level `token`, `secret` and `history` are replaced (9.9). |
| F6 | The re-key rule implied a defined re-key and slots re-sealed in place. | Re-key is not defined by format 7; the rule fixes only what re-sealing keeps (19). |
| F7 | Depth and literal rules covered only `ext`. | The rules cover every undefined value, with the literal text of numbers kept; vector added (8.1, 16, 19 rule 3, 21). |
| F8 | Key and `crit` comparison was not defined for escaped strings. | Compared as code points after unescaping; duplicate-key vectors in `ext` (8.1, 8.3, 21). |
| F9 | The byte limit blocked shrinking an entry above it. | Refused only if the count ends above 14 000 and above its value before (9.9). |
| F10 | The "why it fits" sum missed `updated` and `kind` and undercounted `trashed`. | 14 000 + 780 + 28 + 15 + 10 + 4 = 14 837 < 16 320 (9.9). |
| F11 | Changing `cardNumberHint` could fail on one entry; hints were not limited to hidden fields. | Refused entries are skipped and named; hints only on `hidden` fields with role `card.number` (9.3.1, 16). |
| F12 | One refused purge stopped all; the keyring was not updated. | Refused entries are skipped; the purge drops keys no token needs (13.2). |
| F14 | Files newer than this format were underspecified. | `user_version` > 7 is neither unlocked nor written (20). |
| F15 | Percent-decoding, `+`, `encoder` and fragments in TOTP URIs were open. | `+` stays `+`; a bad `%`, any `encoder`, a `#` refuse the URI; vectors (11.1, 21). |
| F16 | What later field kinds and roles may add without format 8 was open. | Only the unknown-kind keys with their types; roles fit the grammar without digits; history items and unknown field kinds listed in rule 5 (9.3, 19). |
