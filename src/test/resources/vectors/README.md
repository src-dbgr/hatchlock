# Known-answer vectors

Language-independent test vectors: JSON files that fix every cryptographic construction and every
binary or text format of Hatchlock, so that a second implementation (the planned Rust core, the
browser extension, a recovery script) can prove that it computes exactly the same bytes. Each file
is checked by a Java test (with the production code) and recomputed by a Python script that does
not use the Java code at all.

| File | What it fixes | Java test | Python check |
|---|---|---|---|
| `crypto-vectors.json` | Argon2id, HKDF, scrypt, tokens and their passwords, age export files (below) | `CryptoVectorsTest`; the 1 GiB Argon2id vector `Argon2idDefaultVectorTest`, in a JVM of its own | `check_crypto_vectors.py` (needs `cryptography`) |
| `rekey-vectors.json` | the cryptographic steps of a re-key: `RK` before and after, the keyring with the former `DK`, the state with `rotation`, records sealed anew, passwords of tokens from before and after, an entry with `rotationDone` (below) | `RekeyVectorsTest` | `check_crypto_vectors.py` |
| `format6-vectors.json` | key slots (parameters, aad, `SK_M` with and without key file, `SK_P`, `SK_R`, `SK_D`), key file id and text, recovery code, `RK`, record encryption | `Format6VectorsTest` | `check_format6_vectors.py` (standard library; its Argon2id outputs by `check_crypto_vectors.py`) |
| `format7-vectors.json` | entries, canonical JSON and byte count, secret records, tombstones, state records, attachments and chunks, manifest, TOTP | `Format7VectorsTest` | `check_format7_vectors.py` (standard library) |
| `device-vectors.json` | the device slot of the native apps: the hybrid derivation of the device key (P-256 ECDH and ML-KEM-768), `SK_D`, the wrap and the meta record, the record binding and the enrollment record on the device, invalid points and records (below) | `DeviceVectorsTest` | `check_crypto_vectors.py` |
| `passkey-vectors.json` | the passkey slot: PRF output of an authenticator from the PRF salt, parameters, aad, `SK_P`, the wrap and the meta record; which assertions the server refuses, and why (below) | `PasskeyVectorsTest`, `PasskeyAssertionVectorsTest` | `check_passkey_vectors.py` (standard library) |
| `recovery-shares-vectors.json` | the k-of-n recovery shares: field, split, draw order, share text and reader, the combine procedure with its candidate order, refused combinations and shares (below) | `RecoverySharesVectorsTest` | `check_recovery_shares_vectors.py` (standard library) |
| `sync-merge-vectors.json` | the merge of folder sync: hashes and derived ids, materialisation, entries and conflict copies, tombstones, the state record, keyring, held slot changes, sequence numbers, epochs and the catch-up, the snapshot envelope and its `unlock` block, the largest values (below) | `SyncMergeVectorsTest` | `check_sync_vectors.py` (standard library; loads `check_format7_vectors.py` for JSON) |
| `bridge-vectors.json` | browser bridge protocol; format in `bridge-vectors.md` | `BridgeVectorsTest` | the extension's own tests; the cryptographic part also by `check_crypto_vectors.py` |

The specifications are `docs/vault-format-7.md` (section 21 lists the vault vectors; 4.4.2 the recovery shares), `docs/sync-1.md`
(section 16 lists the sync vectors), `DESIGN.md`
(section 2.3: passwords from tokens) and `docs/API.md` ("Browser bridge"). The age files follow the
age v1 specification (C2SP), scrypt recipient only.

## Running the checks

Java (part of the build): `mvn verify`, or only these tests:
`mvn test -Dtest='CryptoVectorsTest,Argon2idDefaultVectorTest,RekeyVectorsTest,DeviceVectorsTest,PasskeyVectorsTest,PasskeyAssertionVectorsTest,Format6VectorsTest,Format7VectorsTest,RecoverySharesVectorsTest,BridgeVectorsTest,SyncMergeVectorsTest'`.

Python 3.10 or later (the oldest version the pinned packages are resolved for), from the root of the repository:

```sh
python3 -I src/test/resources/vectors/check_format6_vectors.py
python3 -I src/test/resources/vectors/check_format7_vectors.py
python3 -I src/test/resources/vectors/check_passkey_vectors.py
python3 -I src/test/resources/vectors/check_recovery_shares_vectors.py
python3 -I src/test/resources/vectors/check_sync_vectors.py

python3 -m venv .venv
.venv/bin/pip install --require-hashes --only-binary :all: -r src/test/resources/vectors/requirements.txt
.venv/bin/python -I src/test/resources/vectors/check_crypto_vectors.py
```

`requirements.txt` pins every package with its hashes, so pip installs exactly the reviewed wheels.
It is generated from `requirements.in` (the direct dependency) with
`uv pip compile --generate-hashes --universal --python-version 3.10 requirements.in -o requirements.txt`
in this folder; Dependabot keeps it up to date.

`check_crypto_vectors.py` reads the files from its own folder (or from the folder given as its
argument) and loads `check_format7_vectors.py` from there for the entry and state reader rules.
Each script exits with 0 and prints the number of vectors it checked, or prints every mismatch and
exits with 1. `check_crypto_vectors.py` takes about a second (Argon2id with 1 GiB included) and
needs about 1.4 GB of memory. A mismatch is a finding: either the Java code or the specification
(or the script) is wrong, and the vectors are never written anew to make it go away. The
constructions are released; a change would make existing vaults, tokens or exports unreadable.

## `crypto-vectors.json`

All byte strings are lower-case hex; text is given as it is (JSON strings). Every random value of a
construction is an input of its vector, so every output is exact. `m`, `t`, `p` are the Argon2id
memory (KiB), passes and lanes.

| Key | Each item | Rule |
|---|---|---|
| `argon2id` | `name`, `passphrase` (optional), `input`, `salt`, `x`, `m`, `t`, `p`, `output` | `output = Argon2id(P = input, S = salt, m, t, p)`, version `0x13`, no secret, associated data `x` = `seed-perm-pw-mgr/v1/argon2id`, 64 bytes. With `passphrase`: `input = UTF-8(NFC(passphrase))`. Without: raw bytes (a recovery secret). The parameters range from the floor (64 MiB, `t` 3) to the default of new vaults (1 GiB, `t` 2, `p` 4) |
| `argon2idParametersInvalid` | `name`, `m`, `t`, `p` | must be refused before any run (format 7, section 2: `65 536 ≤ m ≤ 2 097 152`, `1 ≤ t ≤ 16`, `1 ≤ p ≤ 16`, `196 608 ≤ m·t ≤ 8 388 608`) |
| `hkdf` | `name`, `hash` (`sha512` or `sha256`), `salt`, `ikm`, `info`, `length`, `prk`, `okm` or `okmSha512` | RFC 5869: `prk = HKDF-Extract(salt, ikm)` (an empty salt is a block of zeros of the hash length), `okm = HKDF-Expand(prk, info, length)`; long outputs are given as `SHA-512(okm)`. Includes RFC 5869 A.1 and A.3 and the longest output (255 blocks) |
| `hkdfInvalid` | `name`, `hash`, `prk`, `info`, `length` | longer than 255 blocks: refused |
| `scrypt` | `name`, `passphrase`, `salt`, `logN`, `r`, `p`, `length`, `output` | RFC 7914 with `N = 2^logN`; the first is the RFC's own vector |
| `tokens` | see below | a token, its text and its password |
| `tokenTexts` | `name`, `text`, `canonical` | a text a reader accepts and the token it reads, in its canonical text |
| `tokensInvalid` | `name`, `text`, `problem` | a text a reader refuses, and the problem it names: `prefix`, `characters`, `length`, `checksum`, `version` or `parameters` |
| `age` | see below | a passphrase-encrypted age file |
| `ageInvalid` | `name`, `passphraseUtf8`, `file`, `reason` | a file that must not decrypt, and the reason: `NOT_AN_AGE_FILE`, `AGE_UNSUPPORTED`, `AGE_WORK_FACTOR_TOO_HIGH`, `WRONG_EXPORT_PASSPHRASE` or `AGE_DAMAGED` |

### `tokens`

`name`, `keySource`, `master` (if `keySource` is `master`), `key`, `m`, `t`, `p`, `salt`, `seed`,
`length`, `classes`, `alphabet`, `body`, `text`, `info`, `password`, `bytesConsumed`, `candidates`.

```
body     = 01 · m (4) · t (1) · p (1) · salt (32) · seed (32) · length (1) · classes (1)
text     = "spm1:" || base64url(body || first 4 bytes of SHA-256(body)), no padding
key      = Argon2id(UTF-8(NFC(master)), salt, m, t, p)       keySource "master" (a token outside a vault)
key      = the 64-byte key given                             keySource "dataKey" (the vault's DK, or a keyring key)
info     = "seed-perm-pw-mgr/v1/password\0" || body
stream   = HKDF-Expand(key, info, …) with HMAC-SHA-512, read byte by byte
password = Encode(stream, length, classes)
```

`classes` is a bit set: 1 lower case, 2 upper case, 4 digits, 8 symbols; `alphabet` is the
concatenation of the selected classes in that order. `Encode` draws characters `alphabet[b mod n]`
for each byte `b < 256 − (256 mod n)` (other bytes are skipped) until it has `length` of them, and
discards the whole candidate and draws the next one from the same stream if a selected class is
missing. `bytesConsumed` is the number of stream bytes read until the password was complete,
`candidates` the number of candidates drawn (the last one is the password). A token is valid only
if its parameters are (Argon2id bounds, `8 ≤ length ≤ 128`, at least one and only known classes,
at least 64 bits of entropy: log2 of the number of passwords the policy allows).

### `age`

`name`, `passphrase`, `passphraseUtf8`, `logN`, `fileKey`, `salt`, `nonce`, `plaintext` or
`plaintextGenerated` (`seed`, `length`), `wrapKey`, `header`, `fileLength`, `fileSha256`, `file`
(short files only).

The file is what the export writes for these values of its random source, drawn in the order file
key (16 bytes), scrypt salt (16), payload nonce (16):

```
wrapKey = scrypt(passphraseUtf8, "age-encryption.org/v1/scrypt" || salt, 2^logN, r 8, p 1, 32 bytes)
header  = "age-encryption.org/v1\n-> scrypt " || base64(salt) || " " || logN || "\n"
          || base64(ChaCha20-Poly1305(wrapKey, nonce 0, fileKey)), in lines of 64, the last shorter
          || "\n---"
file    = header || " " || base64(HMAC-SHA-256(HKDF-SHA-256(fileKey, salt "", "header"), header)) || "\n"
          || nonce || STREAM chunks of 64 KiB: ChaCha20-Poly1305(HKDF-SHA-256(fileKey, salt nonce, "payload"),
             11-byte big-endian counter || 01 for the last chunk else 00, chunk)
```

base64 is the standard alphabet without padding. The passphrase is used exactly as typed: not
normalised (the third vector has a decomposed character). A generated plaintext is
`SHA-512(seed || uint32 i)` for `i` = 0, 1, …, concatenated and cut to `length` (as in
`format7-vectors.json`). `header` is the part of the file the MAC covers.

## `rekey-vectors.json`

A re-key (DESIGN.md 9.20; format 7, section 19) gives the vault a new data key `DK'` and token salt
and seals every record anew. The former vault is the one of `format7-vectors.json` (its `DK` and
records). All byte strings are hex; every record is `seal` of format 7, section 7, with the nonce
given.

| Key | Content |
|---|---|
| `former` | `dataKey` (`DK`, that of `format7-vectors.json`), `recordKey` (`RK`), `tokenSalt`, `m`, `t`, `p` (the vault's parameters, unchanged by the re-key) |
| `new` | `dataKey` (`DK'`), `recordKey` (`RK'`), `tokenSalt`, `tokenHeaderDigest` = `SHA-512(tokenSalt \|\| m (4) \|\| t \|\| p)` (the first hash of the manifest digest, section 18.1) |
| `keyring` | `formerPlaintext` and `formerRecord` (under `RK`, `formerNonce`): an imported key still needed (`importedSalt`, `importedKdf`, `importedKey`) and one no token needs any more (`droppedSalt`); `newPlaintext` and `newRecord` (under `RK'`, `newNonce`): the kept keys in their order, then the former `DK` under the former token salt and parameters (entries of section 15: `salt (32) \|\| m (4) \|\| t (1) \|\| p (1) \|\| key (64)`); aad `vault-keyring` |
| `state` | `since`, `json` = `{"rotation":{"since":…,"entries":[]}}`, `aad`, `nonce`, `record` under `RK'` |
| `resealed` | an entry, a secret, a tombstone, an attachment header and a chunk: `table`, `aad`, `plaintext`, `formerNonce`, `formerRecord` (as in `format7-vectors.json`, under `RK`), `newNonce`, `newRecord` (under `RK'`, same aad and plaintext). Neither record opens under the other key |
| `tokens` | `name`, `text`, `keyFrom`, `password`: a token of the former vault and an imported one take their key from the new keyring (looked up by salt and parameters) and keep their password; a token made after the re-key has no keyring key and uses `DK'` |
| `rotationDone` | `entryId`, `json` (the entry of `resealed`, checked off the rotation list: `ext.rotationDone.at` at or after `since`, `rev` + 1), `nonce`, `record` under `RK'` |

The re-key transaction itself (new master and recovery slots, rows, manifest) draws its random values
inside the vault and is tested by `RekeyTest`; these vectors fix each cryptographic step it consists of.

## `device-vectors.json`

The device slot of the native apps ([docs/concepts/device-slot.md](../../../../docs/concepts/device-slot.md),
sections 4.4, 5.1 and 5.2). The vault sees an ordinary device slot of format 7 (section 4.4); the device key
behind it is derived on the device from two Secure Enclave keys. The Java app never creates or opens such a
slot: `DeviceVectorsTest` holds the reference of the device side, which the native apps' core must reproduce.
All byte strings are hex; points are uncompressed (`04 || x || y`), ML-KEM values in the encodings of FIPS 203.

```
Q_se       = d_E · G                         Q_e = e · G
ss_ec      = x(e · Q_se) = x(d_E · Q_e)      32 bytes, big-endian
(ct, ss_kem) = ML-KEM-768.Encaps(ek_se; m)   ek_se from the key-generation seed d || z (64 bytes)
ikm        = "seed-perm-pw-mgr/v1/device/se-hybrid\0" || ss_kem || ss_ec || ct || Q_e || Q_se || ek_se
device key = HKDF-Expand(HKDF-Extract(salt = slot id, ikm), "seed-perm-pw-mgr/v1/device/key", 32)   HKDF-SHA-512
SK_D       = HKDF-Expand(HKDF-Extract(salt = slot id, device key), "seed-perm-pw-mgr/v1/vault/slot/device", 64)
binding    = first 32 bytes of HMAC-SHA-512(RK, "seed-perm-pw-mgr/v1/device/record-binding\0" || slot id)
record     = "HLDV" · 01 · platform · access policy (01 biometry, 02 passcode) · slot id (16) · binding (32)
             · Q_se (65) · ek_se (1184) · Q_e (65) · ct (1088) · len_E (2) · blob_E · len_K (2) · blob_K
             · SHA-256 of everything before (32)
```

| Key | Content |
|---|---|
| `inputs` | `dE` (the Secure Enclave P-256 scalar), `mlkemSeed` (`d \|\| z`), `e` (the ephemeral scalar), `m` (the encapsulation message), `slotId`, `dataKey` (`DK`), `platform` (2, iOS), `wrapNonce`, `metaNonce` |
| `secureEnclave` | `qSe`, `ekSe` |
| `enrollment` | `qE`, `ssEc`, `ct`, `ssKem` (decapsulating `ct` with the key of `mlkemSeed` gives it too) |
| `mlkemRejection` | `byte`, `bit`, `ct` (the ciphertext with that bit changed), `ssKem` = `SHAKE256(z \|\| ct, 32)`: FIPS 203's implicit rejection, which decapsulation must give instead of an error |
| `ikm`, `ikmSha512`, `deviceKey` | the whole `ikm`, its SHA-512, and the device key |
| `slot` | `params`, `aad` (text), `slotKey` (`SK_D`), `wrapped` = `seal(SK_D, aad, DK)`, `recordKey` (`RK` of `DK`), `metaJson` with `protection`, `model` and `construction`, `metaAad` (text), `meta` = `seal(RK, metaAad, metaJson)` |
| `binding` | `label` (text, `\0` for the zero byte), `binding`; `otherRecordKey` and `otherBinding`: the binding under another vault's `RK` differs |
| `record` | `fileName` (`hex(slot id) + ".hdev"`), `accessPolicy`, `blobE`, `blobK` (placeholders for the Secure Enclave key blobs), `checksum`, `record` |
| `pointsInvalid` | `name`, `point`: refused by the validating decoder before any key operation (not on the curve, the point at infinity, compressed, a coordinate not below p, 64 or 66 bytes) |
| `bitFlips` | `field` (`slotId`, `qE`, `qSe`, `ct`, `ekSe`), `byte`, `bit`, `deviceKey`: one changed bit of an input of the derivation (with the same shared secrets) gives another device key, so the slot's tag fails |
| `recordsInvalid` | `name`, `fileName`, `record`, `problem`: a record the reader refuses, with the first problem in this order: `magic`, `version`, `platform` (not the reader's own; the reader here is iOS), `accessPolicy`, `length` (any other length), `blobLength` (a blob of 0 or more than 4 096 bytes), `checksum`, `fileName` (the slot id differs from the file name). Except for `checksum`, each record has a correct checksum, so that it shows one problem only |

The JDK draws the ML-KEM key-generation seed `d || z` and the encapsulation message `m` in one portion
each; `DeviceVectorsTest` checks this, and Bouncy Castle's ML-KEM gives the same `ct` and `ss_kem` from
`ek_se` and `m`. `check_crypto_vectors.py` derives `ek_se` from the seed and decapsulates `ct` with
pyca/cryptography (it has no encapsulation with a given `m`), recomputes both ECDH directions, every derivation,
the wrap, the meta record, the binding and the record, and applies the reader rules to every record.

## `passkey-vectors.json`

The passkey slot of format 7 (`docs/vault-format-7.md`, 4.2 to 4.5) with the authenticator in front of it. All byte
strings are hex; aads and JSON values are text.

```
hmacSecretSalt = SHA-256("WebAuthn PRF" || 0x00 || prf salt)            the browser (WebAuthn Level 3, prf extension)
PRF output     = HMAC-SHA-256(CredRandom, hmacSecretSalt)               the authenticator (CTAP2 hmac-secret)
SK_P           = HKDF-Expand(HKDF-Extract(salt = slot id, PRF output), "seed-perm-pw-mgr/v1/vault/slot/passkey", 64)
```

| Key | Content |
|---|---|
| `slots` | `name`; `inputs`: `credRandomWithUserVerification` and `credRandomWithoutUserVerification` (the two secrets an authenticator keeps per credential), `prfSalt`, `credentialId` (1, 64 and 1 023 bytes), `slotId`, `dataKey` (`DK`), `wrapNonce`, `metaNonce`, `metaJson`; then `hmacSecretSalt`, `prfOutput`, `prfOutputWithoutUserVerification` (does not open the slot), `params`, `aad`, `slotKey` (`SK_P`), `wrapped` = `seal(SK_P, aad, DK)`, `recordKey` (`RK`), `metaAad`, `meta` = `seal(RK, metaAad, metaJson)` |
| `assertions` | the `origin` and the open `challenge` of the server; `cases`: `name`, `authenticatorData`, `clientDataJSON`, `fails` (the `what` of `PASSKEY_CHECK_FAILED`, docs/API.md "Passkey assertion"; `null` if accepted) |

Platform authenticators may compute the PRF output in another way of their own; the vault only needs that it is the
same every time.

## `recovery-shares-vectors.json`

The recovery shares of `docs/vault-format-7.md`, 4.4.2: the 32-byte recovery secret `S` and its
digest `D = SHA-256("spms1-digest" || S)[0:3]` shared as `V = S || D` over GF(2^8) with the AES
polynomial. Positions count the shares of a list as entered, from 1. A slot is simulated by
`opens`: it opens for that secret only.

| Key | Each item | Fixes |
|---|---|---|
| `gf256` | `mul`: `a`, `b`, `product` (FIPS 197's `57·83 = C1` and `53·CA = 01` among them); `inverse`: the inverse of every byte (0 → 0), 256 bytes | the field (the Python script also compares all 65 536 products with a table reference) |
| `splits` | `name`, `secret`, `digest`, `value`, `setId`, `setIdText`, `threshold`, `count`, `coefficients`, `shares` (`index`, `y`, `check`, `text`), `codeText` | split and text for given coefficients |
| `draws` | `name`, `seed`, `secret`, `threshold`, `count`, `setId`, `coefficients`, `shares` (texts) | the draw order: the random bytes are `SHA-512(seed \|\| uint32 i)` for `i` = 0, 1, …, concatenated (as in `format7-vectors.json`); `setId` is the first 2 bytes `& 0x7FFF`, then the coefficients of 35 bytes each |
| `combines` | `name`, `typed`, `opens`, `candidates` (`secret`, `onPolynomial`: at most three, in the order tried), `duplicates` (`[dropped, earlier]`), `secret`, `codeText`, `setAside`, `trials` | the combine procedure, steps 1 to 7 |
| `combinesInvalid` | `name`, `typed`, `opens` (or null), `problem`, `shares`, and `needed` or `groups` | `TOO_MANY`, `OTHER_SET`, `THRESHOLD_MISMATCH`, `NOT_ENOUGH`, `CONFLICT`, `DO_NOT_COMBINE`, `TWO_SETS`, and `WRONG_RECOVERY_CODE` (no candidate opens the slot) |
| `sharesInvalid` | `name`, `typed`, `problem`, `group` (or null), `recoveryCode` | the reader: `LENGTH`, `CHARACTER`, `CHECKSUM` with and without a group, `THRESHOLD`, `INDEX`; a recovery code typed as a share |
| `forms` | `name`, `typed`, `headers` (of shares already entered), `form` (`CODE`, `SHARE` or `LENGTH`) | telling a code from a share |

Every secret of `splits` and `combines` that is also in `recoveryCode` of `format6-vectors.json`
has the same `codeText` there, so that share, secret, code and slot are chained by vectors.

## `sync-merge-vectors.json`

The rules are `docs/sync-1.md`; section numbers below are its own. Records are given as their JSON text
(entries, tombstones, attachment headers, state records), so that number literals stay as written;
byte strings are hex. `kSync` at the top is `K_sync` of every vector unless a vector names its own.

| Key | Each item | Rule |
|---|---|---|
| `derivedIds` | `name`, `purpose`, `inputs`, `id` | `derived(purpose, inputs…)` under `kSync` (section 2) |
| `contentHashes`, `valueHashes` | `json` and `hash`; `json` (a JSON value or `null` for absent) and `v` | `H` and `V` (section 2) |
| `merge` | `name`, `input`, `result` | the merge (section 5), see below |
| `catchUp` | `name`, `input` (`kSync`, `localDevice`, `now`, `former`, `formerVault`, `authority`), `result` | section 13.4: `entries`, `tombstones`, `secrets`, `attachments`, `copies` as for a merge, and `carried`, `listedTombstones`, `discardedSlots`, `keyring`, `formerKeyNeeded`, `slots`, `removedSlots`, `state` |
| `epochs` | `ownVault`, `ownChain`, `peerVault`, `peerChain`, `opensOwnMaster`, `verdict` | section 13.3 |
| `epochAppend` | `chain`, `epoch`, `result` | the chain after a re-key (13.1) |
| `sequences` | `peer`: `seenSeq`, `seenIdent`, `seq`, `ident`, `verdict`; `own`: `lastPublished`, `publishes`, `seq`, `ident`, `verdict` | sections 11.1 and 11.2 |
| `slotChanges` | `newCreated` (`now`, `replaced`, `created`), `recordRemoval` (`removedSlots`, `id`, `result` or `refused`), `confirm` (`live`, `removedSlots`, `change`, `slot`, `slots` and `resultRemovedSlots` or `refused`), `rekeyState` (`state`, `localDevice`, `epoch`, `slots`, `since`, `result`) | sections 10.5, 10.4, 10.3, 13.1 |
| `envelope` | `recordKey`, `snapshotKey`, `dev`, `seq`, `ident`, `unlock`, `payload`, `epoch`, `tag`, `file` | section 14.1: `K_snap` from `RK`, the header around the `unlock` block, the tag, the whole file |
| `envelopeInvalid` | `snapshotKey`, `file`, `reason` | the first refusal of section 14.3 |
| `unlockMatch` | `unlock`, `payload` (`tokenSalt`, `m`, `t`, `p`, `slots`), `matches` | section 14.4 |
| `unlockCandidates` | `files` (`name`, `epoch`, `slotId`, `params`), `registered` (or `null` when joining), `candidates` | section 14.5 |
| `limits` | `extSync`, `extSyncBytes`, `entryBytes`, `syncState`, `syncStateBytes` | section 15 (L1) |

A merge `input` has `kSync`, `localDevice`, `now`, `vault` (`tokenSalt`, `m`, `t`, `p` of the live
vault), `live`, `peers` and optionally `index` (`seq`, `generation`, `entries`: id → `vv`, `base`;
section 7.4). Each vault has `device`, `epoch`, `seq`, `ident` (peers only), `generation`, `entries`,
`tombstones` (id → JSON text), `secrets` (id → hex), `attachments` (id → header JSON text), `slots`
(`id`, `kind`, `params`, `created`), `keyring` (`salt`, `m`, `t`, `p`, `key`) and `state` (JSON text).

A merge `result` has `refused` (a reason of section 5.4, or `null`) and `excluded` (`device`, `seq`,
`reason`; section 5.2); unless refused also `entries` and `tombstones` (id → JSON text), `secrets`
(id → `entry`, `aad`, `value`), `attachments` (id → `entry`, `aad`, `header`, `chunkAads`), `copies`
(`id`, `of`, `why`), `keyring`, `state`, `slots` (`live`, `candidate`, `removedSlots`, `pending` with
`change`, `id`, `kind`, `from`, and `decision`; section 10.2) and `notices` (section 5.3).

The vectors are built from fixed labels by `SyncMergeVectorsTest` (`-Dhatchlock.writeVectors=<path>`
writes them); the test also checks, for each case, the property the specification states (the winner,
the number of copies, a refusal), so that a change of the reference that keeps Java and Python in
agreement but breaks a rule still fails.
