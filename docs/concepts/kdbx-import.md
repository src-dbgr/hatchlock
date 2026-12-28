# Concept: import of KeePass databases (KDBX 4)

*Status: decided, December 2026, with the owner decisions of section 11; built in December 2026
(`importer/KdbxImport` and its classes; the web API and the measured numbers are in docs/API.md, "KeePass
database", with the jobs of 7.2 as `POST /api/import/keepass`, and DESIGN.md 9.10). Built as planned, except
that one pass over 2 000 entries with history measured 15 MiB rather than the estimated 10 MiB, and that the UTF-8
of protected values is decoded by a strict decoder of the reader's own. It compares
a library with a reader of our own, states the limits and the attacker review a reader must meet,
maps KeePass data to format 7 and plans the implementation. The plan reuses the attachment import
of the 1PUX import (1Password). Section numbers of the form "DESIGN 9.10" refer to [DESIGN.md](../../DESIGN.md),
"F7 §9.1" to [docs/vault-format-7.md](../vault-format-7.md) and "EM2 11" to the concept
[entry-model-2.md](entry-model-2.md). Sources are listed in section 12; `[n]` cites them. The
numbers in section 5 come from a throwaway prototype that is not part of the repository.*

KeePass and KeePassXC users can move to Hatchlock today only through a CSV export. That export
holds the password, but no custom fields, previous passwords, attachments or one-time codes, and it
leaves a plain-text file of every secret on the disk. A `.kdbx` file is what those users have. It is
encrypted, the user already has its password, and the import would read it directly. EM2 11 already
requires bounded KDF parameters for KDBX. This concept decides how the file is read.

## 1. Goals and non-goals

Goals:

1. Import a **KDBX 4.0 or 4.1** file (KeePass 2.35 and later, KeePassXC 2.3 and later) with its
   password, its key file, or both, from the import dialog and from `hatch import`.
2. Take over what format 7 can hold: logins, custom fields with their protection, one-time codes,
   tags and groups, the newest five previous passwords, and attachments within the format limits.
   Everything else is named in the preview, as the Bitwarden and Proton Pass imports do.
3. Keep a hostile file from causing harm. The KDF cost, the memory, the decompression and the XML
   parser are all bounded, and nothing decrypted is used before its HMAC has been verified.
4. Keep secrets as `char[]` and `byte[]` that are wiped after use, never as `String` (DESIGN 7).

Non-goals:

* Writing KDBX (export to KeePass). Hatchlock's export stays the Bitwarden-compatible JSON.
* KDBX 3.1 and older, and KeePass 1 `.kdb` files. They are refused with advice (section 7.1).
  KDBX 3.1 is added only if users ask for it (section 11).
* Hardware challenge-response (YubiKey or OnlyKey in KeePassXC). The response cannot be computed
  without the device (section 9.3).
* Resolving entry references `{REF:…}` and placeholders (`{USERNAME}`, `{S:…}`). Section 9.3
  explains why.
* Keeping or syncing a link to the KeePass file. The import is one-way and runs once.

## 2. What exists today

* **Importers** (`importer/`): CSV, Bitwarden JSON (plain and password-protected), this app's own
  export (plain and age), and Proton Pass (JSON, ZIP, PGP). Every import first builds a
  **preview**, then runs a separate **import**. Each step decrypts the file again, so no decrypted
  content is kept between the two requests (DESIGN 9.10).
* **House style for hostile input.** `OpenPgpSymmetric` and `ZipArchive` were written for Proton Pass
  as the smallest reader of exactly what the producer writes, using Bouncy Castle's primitives.
  Every length and count is checked before anything is allocated. KDF parameters are bounded
  before the KDF runs, and no plaintext is returned before the MDC or AEAD tag matches.
  `SecretJson` reads with Jackson's streaming parser and copies each value straight into an owned
  `char[]`. The parser's own buffers remain, as DESIGN 7.3 states.
* **KDFs.** `crypto/ForeignKdf` runs PBKDF2 and Argon2id (16 MiB to 1 GiB, 2 to 10 passes,
  parallelism 1 to 16) on the blocks of the shared pool `KdfMemory`. The pool's lock is held while
  the KDF runs, and a heap check at 80 % comes first. It has no Argon2d and no AES-KDF.
* **Memory.** The heap is 3 GiB under the Epsilon GC (nothing is ever freed). Argon2id holds about
  1.1 GiB of it, and the server stops at 85 %. `vault/HeapCheck` refuses a transfer when the used
  heap plus 4 times its size would pass 80 %.
* **Runtime.** The jlinked runtime already contains `java.xml`, because `java.sql` requires it
  (`packaging/Package.java`). The JDK's StAX parser therefore adds nothing to the download.
* **Attachments** exist in format 7 (F7 §14: at most 1 MiB per file, 10 per entry and 32 MiB per
  vault). The 1PUX import (1Password) brings them in. Each `ImportItem` carries its
  `ImportItem.Attachment`s, and `SqliteVault.importAll` writes entries and attachments in one
  transaction. `VaultService.attachmentRoom()` gives the room left at the preview, and
  `ImportFile.plan(…, attachmentRoom)` passes it to the reader. The files of a duplicate that the
  import skips are not read. If the vault has filled up by the time of the import, the result is
  `400 ATTACHMENTS_FULL` and nothing is imported. The shared `ItemBuilder` turns an item's values
  into fields within the vault's limits: long text becomes hidden, long hidden values are split,
  and long notes go into hidden fields.

## 3. KDBX 4 in brief

```
outer header   signature 03 D9 A2 9A 67 FB 4B B5, version (u16 minor, u16 major = 4),
               fields (u8 id, u32 length, data) until id 0:
               2 cipher UUID, 3 compression (u32: 0 none, 1 GZip), 4 master seed (32),
               7 encryption IV (16 for AES/Twofish-CBC, 12 for ChaCha20),
               11 KDF parameters (VariantDictionary), 12 public custom data (VariantDictionary)
SHA-256 of the header (32)   – corruption check, no key
HMAC-SHA-256 of the header (32), block index 2^64−1
blocks         HMAC-SHA-256 (32) ‖ u32 size ‖ ciphertext; size 0 ends the stream
               block key = SHA-512(u64 index ‖ K_hmac); MAC over u64 index ‖ u32 size ‖ data
payload        decrypt (AES-256-CBC, ChaCha20 or Twofish-CBC) → GZip if flag → inner header → XML
inner header   (u8 id, u32 length, data) until id 0: 1 inner stream id (2 Salsa20, 3 ChaCha20),
               2 inner stream key (64), 3 binary (u8 flags ‖ bytes; flag 1 = protected)
XML            <KeePassFile><Meta>…</Meta><Root><Group>…</Group><DeletedObjects/></Root></KeePassFile>
```

Keys: the composite key is `SHA-256(SHA-256(password) ‖ key-file key)`, with either part left
out when it is not used. The KDF maps the composite key to `T`. Then `K_enc = SHA-256(seed ‖ T)`
and `K_hmac = SHA-512(seed ‖ T ‖ 0x01)` [1][2][3]. KDFs are identified by UUID: Argon2d
`ef636ddf-…`, Argon2id `9e298b19-…`, AES-KDF `7c02bb82-…` (KDBX 4) [3]. Their parameters are
`S`, `M` (bytes), `I`, `P`, `V` (0x10 or 0x13), and optionally `K` and `A` for Argon2, or `S` and
`R` for AES-KDF.

Protected values (`<Value Protected="True">`) are Base64 strings that were XORed with the inner
stream. A ChaCha20 inner stream uses `SHA-512(key)`: bytes 0–31 are the key and bytes 32–43 the
nonce. Salsa20 uses `SHA-256(key)` and a fixed nonce. The stream is consumed in **document order**
across every protected value, including those in history entries and in the recycle bin, and those in
elements the reader does not use.

Key files [4]: XML version 1.0 (`<Data>` holds Base64 of 32 bytes) and 2.0 (`<Data Hash="…">`
holds hex, and the hash is the first 4 bytes of the key's SHA-256). Any other file counts as raw
32 bytes if it has exactly 32 bytes, or as hex if it has exactly 64 hex characters. Otherwise the
key is the SHA-256 of the whole file.

KeePassXC writes KDBX 4 with **Argon2d** by default: 64 MiB, parallelism
`min(cores, 4)`, and as many passes as take 1 s (100 ms to 5 s on its slider). Its spin boxes allow
up to 1 TiB of memory, parallelism 128 and 10^9 passes [5]. KeePass 2 writes KDBX 4 when Argon2
or ChaCha20 is chosen, and KDBX 3.1 otherwise [1].

## 4. Options

| | A. KeePassJava2 3.1.0 | B. kotpass 0.13.0 | C. openkeepass 0.8.1 | **D. Own reader, JDK StAX (chosen)** | E. Own reader, own XML subset parser |
|---|---|---|---|---|---|
| Maintenance | active, release Oct 2026 [6] | last release Sep 2025 [8] | last release May 2018 [9] | ours | ours |
| Licence (GPL-3.0 compatible) | Apache-2.0, yes | MIT, yes | Apache-2.0, yes | — | — |
| New runtime dependencies | Guava, commons-codec, bcpkix + bcutil, jackson-dataformat-xml, Woodstox, stax2-api | kotlin-stdlib, okio | Simple XML | none (Bouncy Castle, `java.util.zip`, `java.xml` are already shipped) | none |
| Added to the shaded jar | about 7.3 MB | about 2.6 MB | about 0.5 MB | about 60 KB of own classes (estimate) | about 70 KB |
| KDBX 4 ciphers | AES-256, ChaCha20; no Twofish | AES, ChaCha20, Twofish | none (KDBX 3.1 only) | AES-256 (JCE), ChaCha20, Twofish (BC) | same as D |
| KDFs | AES-KDF, **Argon2d only**; the Argon2id UUID is not registered, so KeePassXC files with Argon2id fail [7] | AES-KDF, Argon2d/id with its own Kotlin Argon2 | AES-KDF | AES-KDF, Argon2d, Argon2id on the BC blocks of `KdfMemory` | same as D |
| KDF bounds | none: `M` and `I` are used as given (`M` cast to `int`) [7] | none (`M` cast to `int`) | — | yes, before the KDF runs (section 7.2) | same as D |
| Lengths from the file | allocated as read (attachment length + 1, VariantDictionary key and value lengths); GZip not bounded [7] | not checked against limits | — | every length checked against what is left and against the caps | same as D |
| XML parser | Jackson XML on Woodstox; the whole document becomes an object tree, with a `JsonNode` tree per value | DOM (vendored kotlin-xml-builder) | Simple XML, XXE in 2.7.1 [10] | StAX streaming, DTD off, no entity replacement, own depth and count caps | own code of about 400 lines |
| Key-file XML | default `DocumentBuilderFactory` (DTDs and external entities on), XPath, key data as a `String` [7] | DOM | — | the same hardened StAX, key data as a `char[]` | own parser |
| Secrets in memory | protected values in a `SealedObject` (key in a direct buffer), handed out as `char[]`; unprotected values `String` [7] | an XOR-masked value class | `String` | plaintext only in owned buffers, wiped; StAX buffers see protected values only as inner-stream ciphertext (section 6) | all buffers owned and wiped |
| Memory for 7.2 MiB of XML (section 5) | about 4 × XML for the tree alone (≥ 29 MiB), plus a `String` per value and a `SealedObject` per protected value | ≥ 4 × XML (DOM) | — | about 0.2 MiB of parser garbage plus the drafts | about the drafts |
| Fits the house style | no: a second XML stack, KDF and allocation bounds would need patches | no: a second crypto implementation | no | yes, like `OpenPgpSymmetric` and `SecretJson` | yes, but more of our own code to review |

KeePassDX (GPL-3.0) [11] was also considered. It is an Android application whose KDBX code is
bound to Android and calls a native Argon2 through JNI, so it cannot run on this JVM.

**A** is maintained and close to complete. Using it would still mean adding six libraries to a
password manager that so far ships five, in order to parse one file format. It would also mean
patching three things this import cannot do without: KDF bounds, Argon2id and a hardened key-file
parser. The object tree costs four times the XML or more under a collector that never frees
anything. **B** brings its own Argon2, ChaCha and Twofish in Kotlin, a second crypto implementation
beside Bouncy Castle that nobody here reviews. **C** cannot read KDBX 4.

**D against E.** With inner-stream protection, the XML parser sees protected values (passwords and
fields marked "protect in memory") only as Base64 of inner-stream ciphertext. Their plaintext
exists only in buffers the reader owns and wipes. What StAX sees in clear text is what KeePass
does not protect, such as titles, usernames, URLs and notes. Hatchlock keeps those as `String` in
the entry JSON anyway (F7 §9.1). StAX is in the JDK, so it is maintained with the runtime and
receives its security fixes without a new dependency. Once DTDs are refused (section 8), the part
of it in use is small. E would also make the leftover unprotected text wipeable, at the cost of
about 400 more lines of parser to review and fuzz. That gain is small, so E remains the fallback
if StAX ever proves a problem.

## 5. Measurements

A throwaway prototype, run outside the repository on JDK 25 and Bouncy Castle 1.87 on a 2023 Apple
laptop, measured allocations with `ThreadMXBean.getThreadAllocatedBytes`. Each value is the second
of two runs, so the JIT was warm.

| What | Result |
|---|---|
| Argon2d, 64 MiB, 1 pass, p = 4 | 41 ms, 66 MiB allocated (the blocks) |
| Argon2d, 64 MiB, 10 passes, p = 4 | 315 ms (about 31 ms per 64 MiB pass) |
| Argon2id, 256 MiB, 4 passes, p = 4 | 611 ms |
| Argon2d, 1 GiB, 2 passes, p = 4 | 1.46 s |
| AES-KDF on JCE `AES/ECB` (two blocks per round) | 10^7 rounds in 153 ms, about 65 million rounds/s |
| StAX, 2 000 entries each with 5 history entries (7.2 MiB, 266 000 elements), text copied into one reused `char[]` | about 30 ms, **0.2 MiB** allocated (0.03 × XML) |
| The same with 10 000 entries (35.9 MiB) | about 115 ms, 0.9 MiB allocated |
| DOM, standing in for a library's object tree, on the same 7.2 MiB / 35.9 MiB | 29 MiB / 147 MiB allocated (**4.1 × XML**) |
| Deflate ratio of that XML (history repeats each entry) | 36 : 1 |
| StAX with `SUPPORT_DTD = false`, `IS_SUPPORTING_EXTERNAL_ENTITIES = false`, `IS_REPLACING_ENTITY_REFERENCES = false` on a billion-laughs document, an external entity (`file:///etc/passwd`) and an undeclared entity | each reported as a `DTD` or `ENTITY_REFERENCE` event, nothing expanded, no file read; the reader refuses on these events |

**Memory of an import with D**, as estimated from these numbers. Take a typical file of 1 MiB with
2 000 entries, no attachments and 7 MiB of XML after inflating. The cost is the file (1 MiB), one
block buffer (KeePass writes blocks of 1 MiB), inflater and StAX buffers (under 0.5 MiB), StAX
garbage (0.2 MiB) and the entry drafts (about 3 KiB each, so about 6 MiB). That makes
**about 9 MiB** per pass, twice for preview and import, plus Bouncy Castle's per-run Argon2 index
array of 4 MiB (DESIGN 9.10). The Argon2 blocks come from the shared pool, which unlocking has
already filled to 1 GiB, so a file with up to 1 GiB costs no new blocks. The same file read through
A would cost at least 30 MiB per pass for the tree alone. Attachments add 4 × their size (the
`HeapCheck` factor), at most 4 × 32 MiB.

## 6. Decision

**Write our own KDBX 4 reader (option D).** It uses Bouncy Castle and JCE primitives for the
crypto, `java.util.zip.Inflater` for GZip, and the JDK's StAX with DTDs refused for the XML. It
reads only what the import needs, streams, and bounds everything.

Reasons:

1. **No new supply chain.** Option A adds six libraries and about 7.3 MB to a password manager.
   D adds nothing that is not already shipped.
2. **Bounds belong in the reader.** The KDF parameters, lengths, counts and decompression need
   limits before work or allocation starts (EM2 11). The candidate libraries have none, and
   patching a library's internals is a fork in all but name.
3. **Memory under Epsilon.** Streaming costs about 0.03 × the XML in parser garbage. A tree costs
   4 × the XML or more, and none of it is ever freed.
4. **Secrets.** Plaintext of protected values exists only in owned, wiped arrays. The libraries
   create `String`s or their own wrappers along the way.
5. **Complete for real files.** Argon2id and Twofish are supported, which A lacks. Both are cheap
   with Bouncy Castle.
6. **Same shape as the readers already reviewed.** The design follows `OpenPgpSymmetric` and
   `SecretJson`: the size check, then the heap check, structure, bounded KDF, MAC, decryption and
   streaming parse, each with codes the web app translates.

The cost is about 1 200 to 1 500 lines of main code plus tests, comparable to the Proton Pass work.

## 7. The reader

### 7.1 Order of work

1. **Size.** Refuse the file if it is over 40 MiB (the archive cap of EM2 11), then run
   `HeapCheck.require(size)`.
2. **Recognise.** Check the signature, then the version. A major version of 4 with any minor is
   read. Major 3 or lower gets the message "KDBX 3.1: open it in KeePassXC or KeePass and save it
   as KDBX 4 (Database settings, Encryption)". The `.kdb` signature (`…65`) gets the same advice.
3. **Outer header.** Read the fields, each length checked against what is left and against the
   caps of 7.2. An unknown field id, a duplicate field, a missing cipher, seed, IV or KDF, an IV
   length that does not match the cipher, or a compression value other than 0 or 1 is refused. The
   VariantDictionary must have version 1.x, items of a known type and no duplicate keys.
   `PublicCustomData` is skipped within its cap.
4. **Header SHA-256.** It needs no key and catches truncation and damage before the KDF runs.
5. **KDF**, after every parameter is checked against 7.2. A file chooses its own cost, so the
   bounds are the only protection before authentication.
6. **Header HMAC** (index 2^64−1), compared in constant time. A mismatch means a wrong password or
   key file, or an altered header. These cannot be told apart, so one message covers them.
7. **Every block HMAC**, in a first pass over the whole file without output: index, size within
   its cap, sizes summing to the file, and the final empty block followed by nothing. Only when all
   of them match is anything decrypted. Truncation, reordering, a dropped final block and trailing
   bytes are all refused here.
8. **Decrypt, inflate and parse** in a second pass. Blocks are decrypted into a reused buffer (CBC
   padding checked only on the last block) and fed through `Inflater` with a running cap on the
   inflated size. The output goes first to the inner header and then to StAX. The plaintext lives
   only in the reused buffers, which are wiped at the end and on every error.

### 7.2 Limits

| What | Limit | Why |
|---|---|---|
| File | 40 MiB | EM2 11; 32 MiB of attachments plus XML |
| Header field / whole outer header | 64 KiB / 256 KiB | real headers are under 1 KiB |
| VariantDictionary | 64 items, keys up to 64 bytes, values up to 1 KiB | KeePass writes about 7 |
| Block size | 8 MiB | KeePass and KeePassXC write 1 MiB |
| Inflated payload | 256 MiB, counted while inflating | streamed, so a time bound (StAX reads about 300 MiB/s) rather than a memory bound; 36 : 1 is normal for XML with history |
| Inner header binaries | 1 000; each is skipped (and reported) if it is over 1 MiB, or beyond `attachmentRoom` | F7 §14.1, as the 1PUX import |
| Argon2d / Argon2id | memory 1 MiB to 1 GiB (the shared pool); passes ≥ 1; parallelism 1 to 64; version 0x10 or 0x13; salt 8 to 64 bytes; `K` and `A` refused (neither KeePass nor KeePassXC writes them); **memory in MiB × passes ≤ 20 480** | about 10 s here (31 ms per 64 MiB pass), 5 to 20 times KeePassXC's default of 1 s on its own native code; KeePassXC's 5 s maximum still fits |
| AES-KDF | rounds 1 to 650 000 000; seed 32 bytes | about 10 s on JCE AES here |
| XML depth | 64 elements | groups nest; 64 is far above any real tree |
| XML counts | 2 000 000 elements in all; 50 000 entries (`MAX_ITEMS` of the other importers); 1 000 strings and 1 000 history items per entry; 16 attributes per element | read and counted; only the newest five passwords are kept |
| XML entries | 1 000 attachments per entry; 28 000 characters of values, names of strings and tags per entry; 200 characters of a group name; 60 tags looked at; 96 MiB of values copied in all | an entry of format 7 holds about 14 000 bytes; the counts alone did not bound memory |
| One text value | 64 Ki characters | far above what an entry can store: a longer value is read past without a copy (a protected one still advances the inner stream) and its entry left out |
| Warnings | 5 000 of a file, then the number of the others | a file could name a million missing attachments |
| Heap | checked every 1 000 elements and at every entry, below 80 % | the backstop for whatever the elements cost |
| Key file | 1 MiB; read as XML only if it is under 64 KiB and starts with `<?xml` or `<KeyFile` | generated key files are under 1 KiB; any file can serve as a key file, so the cap names itself in the message |

The Argon2 caps differ from those of the Proton Pass import (256 MiB, 4 passes). That would refuse
KeePassXC's default (64 MiB with passes tuned to 1 s, tens of passes). The rule is the same: every
bound is checked before the KDF runs, with a message that names the parameter and says how to lower
it in KeePassXC. `ForeignKdf` gets a KDBX entry point (Argon2d and Argon2id with these bounds) and
an AES-KDF on JCE `AES/ECB/NoPadding` (AES-NI), from one array into another in turn, since the JDK copies
the input at every call when both are the same array. The memory still comes from `KdfMemory` under its
lock and 80 % heap check. Preview and import each run the KDF once: at KeePassXC's defaults about
1 to 3 s each. The preview decides on the attachments and names what is left out, but keeps none.

**Progress and cancelling** (owner decision, section 11). The import runs once, so a budget of up
to about 10 s here (more on slow machines) is acceptable if the user can see it running and stop
it:

* **Web UI.** For a KDBX file the preview and the import each run as a job. The browser starts
  it, polls its progress and can cancel it; the details go into `docs/API.md` when it is built.
  Progress is the elapsed time against an estimate. The estimate is memory × passes (or rounds)
  times the speed measured on the first pass, or a fixed rate until that is known. Bouncy
  Castle's Argon2 reports nothing while it runs.
* **Cancelling.** The AES-KDF loop is ours and checks the cancel flag every 2^20 rounds. Bouncy
  Castle's Argon2 cannot be stopped from outside, so a cancelled Argon2 run finishes (at most the
  budget, while holding the `KdfMemory` lock). Its result is then wiped and discarded before any
  MAC or decryption. The dialog returns at once and does not wait for that. The XML pass checks
  the flag every 1 000 elements, and a cancel there wipes all owned buffers and drafts.
* **CLI.** `hatch import` prints the same progress on stderr, and Ctrl-C ends it.

### 7.3 Secrets in the reader

* The password is turned into UTF-8 `byte[]` and hashed, and the bytes are wiped. Key-file bytes,
  the composite key, `T`, `K_enc`, `K_hmac`, block keys, inner stream keys and the cipher and
  stream states are wiped after use. Bouncy Castle engines are reset with a zero key, as done for
  age (DESIGN 9.10).
* A protected value is read as Base64 from StAX into an owned `char[]`, decoded into an owned
  `byte[]`, XORed with the inner stream, and decoded as UTF-8 into the field's `char[]`. Every
  intermediate is wiped. The protected values that are not kept (the rest of the history, the
  recycle bin) still have to be processed to advance the stream. They are XORed into a scratch
  buffer and wiped.
* A password that is not protected (memory protection turned off in KeePass) passes through StAX's
  buffers like any unprotected value. DESIGN 7.3 lists this, as it lists Jackson's buffers.

## 8. Attacker review

Attacker: the author of a `.kdbx` the user imports. This is usually the user's own file. It could
also be a file someone shared with its password, or one that was altered on a synced disk. In the
second case the attacker knows the key, so every check after the MAC must hold on its own.

| Threat | Measure |
|---|---|
| KDF DoS: huge `M`, `I`, `P` or AES rounds | bounds and a work budget (7.2) checked before the KDF; memory from the shared pool with the 80 % heap check; never more than one KDF at a time (pool lock) |
| Decryption output used before authentication | the header HMAC, then all block HMACs over the whole file, before the first decryption (7.1 steps 6–7); a CBC padding error can only occur after every MAC matched, so it is no oracle |
| Truncation, reordering, splicing between files | block index in the MAC, final empty block required, nothing after it, block keys bound to the file's seed |
| Decompression bomb (GZip) | streamed, never materialised; running cap of 256 MiB on the inflated bytes; the inflater stops at the cap; one GZip member only (the JDK reads further ones recursively) |
| XML entity attacks (billion laughs, XXE, external DTD) | `SUPPORT_DTD = false`, `IS_SUPPORTING_EXTERNAL_ENTITIES = false`, `IS_REPLACING_ENTITY_REFERENCES = false`, no `XMLResolver`; any `DTD` or `ENTITY_REFERENCE` event refuses the file (5: nothing expanded, no file read); the JAXP limits (`jdk.xml.*`) remain as a second line |
| Huge counts and deep nesting | counters checked per event (7.2), depth 64; values above their caps skipped without being stored |
| Lengths in headers and the inner header | each checked against the bytes left and its cap before allocation |
| Inner stream misuse (a short key, an unknown id) | key exactly 64 bytes for ChaCha20 (or 32 or more for Salsa20); other ids are refused; a protected value that does not decode as Base64 or UTF-8 refuses the file |
| Attachments | at most 1 MiB each and 10 per entry; `attachmentRoom` at the preview, and the vault's 32 MiB checked again in the one import transaction (`ATTACHMENTS_FULL`); heap check at 4 × size; names made valid and distinct by `ImportItem.attachmentName`; contents opaque (EM2 11) |
| Planted references and placeholders (`{REF:…}`, `{CMD:…}`, `{T-REPLACE-RX:…}`) | never resolved or run; kept as literal text and named in the preview (9.3); inert in Hatchlock, as DESIGN 9.10 requires of exports |
| Planted ids, `ext`, future meaning | new ids for every entry, field and attachment; no `ext` or `crit` (EM2 8.2); KeePass UUIDs and CustomData not carried over |
| Huge or odd key file | 1 MiB cap; the XML key file is read with the same hardened StAX; a v2 `Hash` mismatch is refused (a damaged key file, not a wrong one) |
| Resource use across preview and import | each step re-reads and re-derives; no decrypted state between requests (DESIGN 9.10) |
| Parser bugs in our own code | fuzzing of a valid file mutated after the MAC with a known key (the attacker who knows the key), and before it; only `InvalidInputException` and bounded time allowed |

Out of scope, as in DESIGN 1: malware running as the user. A weak KeePass password is the user's
choice. The import does not raise or lower the security of the source file.

## 9. Mapping to format 7

### 9.1 Entries

| KeePass | Format 7 |
|---|---|
| Entry with a password | `login`: `Title` → title (`(no name)` if empty), `UserName` → username, `Password` → the password, `URL` → first URL, `Notes` → notes |
| Entry without a password | `other` (format 7 has no login without one), the username a text field, as the Bitwarden and Proton imports do |
| Entry with only notes | `note` |
| Additional URLs: KeePassXC `KP2A_URL`, `KP2A_URL_1`, … | further URL objects, up to 20 |
| Custom string, `Protected="True"` (or `ProtectInMemory` in an XML export) | `hidden` field |
| Custom string, unprotected | `text` field; over 1 000 characters it becomes `hidden`, and values longer than a hidden field are split ("label (2)"), as in `BitwardenJson` |
| Notes over 4 000 characters | hidden fields (`BitwardenJson` rule) |
| `otp` (an `otpauth://` URI, KeePassXC 2.6+) | `totp` field via `OtpUri.normalise` |
| `TimeOtp-Secret`, `-Secret-Hex`, `-Secret-Base32`, `-Secret-Base64`, `-Length`, `-Period`, `-Algorithm` (KeePass 2.47+) | one `totp` field built from them; the fields themselves are not kept |
| `TOTP Seed` and `TOTP Settings` (older KeePassXC, KeeOtp) | `totp` field; a Steam code (`S` digits) is reported if `OtpUri` cannot represent it |
| `HmacOtp-*` (HOTP, counter-based) | `hidden` field with the secret, plus a warning that Hatchlock computes TOTP only |
| Passkeys (`KPEX_PASSKEY_*`) | not imported, named (as for Bitwarden) |
| Entry `Tags` (`;` or `,`) | tags |
| Group path below the root (for example `Work/Mail`) | one tag, shortened to 50 characters with a warning; entries in the root get none |
| `Expires = True` with `ExpiryTime` | `expires` (the date) |
| `History`, newest first by `LastModificationTime` | the five newest previous passwords that differ from the current one and from each other; other history fields are not kept |
| Attachments (`<Binary Ref=…>` into the inner header) | `ImportItem.Attachment`s, within F7 §14.1 and `attachmentRoom`, as the 1PUX import does; beyond that, named |
| `ForegroundColor`, `BackgroundColor`, `OverrideURL`, `AutoType`, `IconID`, `CustomIconUUID`, `QualityCheck`, `CustomData` (KeePassXC-Browser settings included), times | not imported; named once per kind in the summary, like `DATES` and `MATCH_RULES` |

Format limits (50 fields, 20 URLs, 20 tags, the entry byte limit) follow the shared rules of the
JSON importers. An entry that cannot fit is left out with a warning naming the rule, so the import
never fails after the preview.

### 9.2 Groups, recycle bin, metadata

* The **recycle bin** (`Meta/RecycleBinUUID` when `RecycleBinEnabled`) is skipped with its
  subgroups. Its entries are counted as "Entries in the KeePass recycle bin" (`LOST_IN_TRASH` with
  `app: keepass`). Their protected values are still processed to keep the inner stream in step.
* Groups only produce tags. Group notes, icons, auto-type settings and `EnableSearching` are
  dropped.
* `Meta`: only `RecycleBinEnabled`, `RecycleBinUUID` and `MemoryProtection` are read. The last one
  is a fallback for XML exports and is not needed for KDBX, where `Protected` is authoritative.
  Custom icons are skipped without being stored. `DeletedObjects` is ignored.

### 9.3 Reported, not resolved

* **Entry references and placeholders.** A value that contains `{REF:`, `{CMD:`, `{S:`,
  `{T-REPLACE-RX:`, `{PICKCHARS` or another `{…}` placeholder of KeePass is kept as literal text.
  The preview names the entry ("contains a KeePass reference or placeholder, kept as text").
  Resolving references would build a cross-entry evaluation into the importer. It would also give
  imported text a meaning Hatchlock does not otherwise have (the KeePassXC 2.8.0 lesson, DESIGN
  9.10). A reference used as a whole password is therefore imported as the literal `{REF:…}`.
  The warning says to replace it.
* **Challenge-response.** A database that needs a YubiKey or OnlyKey fails the header HMAC like a
  wrong password. The message mentions this case and asks the user to remove challenge-response
  in KeePassXC temporarily or to export a copy without it.
* **KDBX 3.1** is refused with the advice to save as KDBX 4 (7.1). The reader adds it only if
  users ask (owner decision, section 11). It would take about 150 lines: 2-byte field lengths,
  SHA-256 hashed blocks, `StreamStartBytes` and Salsa20.

## 10. Implementation plan (follow-up task)

**Main code** (`src/main/java/app/hatchlock/`):

| File | Content |
|---|---|
| `importer/KdbxFile.java` | the container (7.1 steps 2–8): outer header, VariantDictionary, keys, header and block HMACs, the decrypting and inflating stream, the inner header and inner stream; returns the XML stream and the binaries, never plaintext before the MACs |
| `importer/KeePassKey.java` | composite key from the password and key file (all four key-file forms, the v2 hash check); `byte[]` only |
| `importer/KdbxXml.java` | the hardened StAX reader and the mapping of section 9; one `ItemBuilder` per entry for the fields, limits and warnings, as `OnePasswordJson` and `ProtonPassJson` do |
| `importer/KdbxImport.java` | entry point: size, heap check, `KdbxFile`, `KdbxXml`, `attachmentRoom`; the analogue of `OnePasswordExport` |
| `crypto/ForeignKdf.java` | `argon2(type, …)` for Argon2d and Argon2id with the KDBX bounds and the work budget; `aesKdf(seed, rounds, key)` on JCE |
| `importer/FormatDetector.java`, `ImportFile.java` | type `KDBX` by signature; a separate size cap of 40 MiB for this type |
| `message/Code.java` and the web app's translations | `KDBX_INVALID`, `KDBX_UNSUPPORTED` (version, cipher, KDF, inner stream), `KDBX_WRONG_KEY`, `KEY_FILE_INVALID`, `ITEM_PLACEHOLDER`, `ITEM_HOTP`, and the `LOST_*` items of 9.1 |
| Web import dialog, `cli/Commands.java` | password and optional key file sent in one secret frame; `hatch import --key-file`; KDF progress and cancel (7.2) |
| `web/ApiHandler.java`, `docs/API.md` | the job for a KDBX preview and import: start, progress, cancel |

No new import infrastructure is needed for attachments. The 1PUX import already provides
`ImportItem.Attachment`, `ImportItem.attachmentName`, `ImportFile.plan(…, attachmentRoom)`,
`VaultService.attachmentRoom()`, `SqliteVault.importAll` with entries and attachments in one
transaction, `ATTACHMENTS_FULL` and `ItemBuilder`.

**Phases.** (1) Container, key, KDFs with progress and cancel, and the XML mapping on `ItemBuilder`.
(2) Attachments. The inner header binaries are mapped to `ImportItem.Attachment`s within
`attachmentRoom`, exactly as `OnePasswordJson` does with the files of a 1PUX. Binaries of a skipped
duplicate are skipped without being copied. (3) Documentation: DESIGN 9.10 (a KDBX paragraph
with measured numbers like the Bitwarden one), DESIGN 7.3 (StAX buffers), the user guide
(KeePass and KeePassXC section), and the import part of `docs/API.md`.

**Tests** (`src/test/java/app/hatchlock/importer/`):

* `KdbxFixtures`: KDBX 4.0 and 4.1 files are **generated in the test** by a writer of their own,
  built directly on JCE (AES/CBC, ChaCha20, HMAC) and Bouncy Castle (Argon2, Twofish, Salsa20),
  and written apart from the reader, as `ProtonPassFixtures` does with bcpg. The writer covers
  every cipher × KDF × compression × inner stream, the key-file forms, history, recycle bin,
  attachments, TOTP in all three forms, references and placeholders. It uses small KDF parameters
  for speed, and one test runs the defaults.
* **Independent vectors:** the composite key, `T` for one AES-KDF and one Argon2d parameter set,
  `K_enc`, `K_hmac`, a block key and the ChaCha20 inner keystream are computed with Python's
  `hashlib`, `hmac` and `argon2-cffi`, as the Bitwarden test does with `hashlib`, and fixed in the
  test.
* **Files from KeePassXC itself:** none is installed on the machine where this concept was written,
  and none is to be downloaded for it. If a maintainer has KeePassXC installed, they create two or
  three small files with `keepassxc-cli db-create` (password, password plus key file, Argon2id)
  and `keepassxc-cli add` / `attachment-import` with test-only values. These are committed under
  `src/test/resources/keepass/` with a `SOURCE.txt` listing the commands, version and test
  passwords. Without that, the generated fixtures plus the vectors are the cross-check.
  KeePassJava2 as a test-scope writer is a possible further independent producer, but only with the
  owner's approval of the new test dependency.
* **Attacks** (section 8): KDF parameters over each bound refused before any allocation (checked
  with allocated bytes); a header or block altered, truncated, reordered or with trailing bytes;
  the final block missing; a wrong password, a wrong key file and a damaged v2 key file; DTD,
  billion laughs, XXE and undeclared entities inside a correctly MAC'd payload; depth and count
  caps; a GZip bomb refused at the cap within a time bound; an inner header binary longer than
  what is left; bad CBC padding after valid MACs; inner stream order across history and recycle
  bin.
* `KdbxFuzzTest` in the style of `CsvFuzzTest`: random mutations of a valid fixture, both
  before the MAC and after it (re-MAC'd with the known key). Only `InvalidInputException` is
  allowed, and each run must finish within a time bound.
* Progress and cancel: a cancel during the KDF wipes the result and decrypts nothing; a cancel
  during the XML pass leaves no drafts and imports nothing.
* `ImportMemoryTest`: a case of 2 000 entries with history. The budget is set from the
  measurement and is expected to be about 10 MiB per pass (section 5).

## 11. Owner decisions (December 2026)

1. **Groups become one tag with the full path** below the root (`Work/Mail`), so that two groups
   named "Mail" stay apart.
2. **The KDF budget stays at 20 480 MiB·passes** (and 650 million AES-KDF rounds). The import
   runs once, so waiting about 10 s here, or 20 to 40 s on a slow laptop, is acceptable. Files
   tuned to KeePassXC's 5 s maximum still open. The web UI shows progress during the KDF and lets
   the user cancel it (7.2).
3. **KDBX 3.1 is not supported now.** It is added only if users ask for it.

## 12. Sources

1. KeePass, KDBX 4 (changes from KDBX 3.1, VariantDictionary, HMAC block stream, inner header): https://keepass.info/help/kb/kdbx_4.html
2. KeePass, KDBX 4.1: https://keepass.info/help/kb/kdbx_4.1.html
3. KeePassXC sources, `src/format/KeePass2.cpp`, `Kdbx4Reader.cpp`, `src/crypto/kdf/Argon2Kdf.{h,cpp}`, `AesKdf.cpp`, `Kdf.h`: https://github.com/keepassxreboot/keepassxc/tree/develop/src
4. KeePass, key files (XML 1.0 and 2.0, other files): https://keepass.info/help/base/keys.html ; KeePassXC `src/keys/FileKey.cpp`
5. KeePassXC database settings (KDF defaults and spin-box limits), `src/gui/dbsettings/DatabaseSettingsWidgetEncryption.{cpp,ui}`: https://github.com/keepassxreboot/keepassxc/tree/develop/src/gui/dbsettings
6. KeePassJava2, README and release 3.1.0 (October 2026): https://github.com/jorabin/KeePassJava2
7. KeePassJava2 sources, branch `v3-develop`: `database/…/security/Argon2.java` (Argon2d UUID only, parameters unbounded), `kdbx-io/…/format/KdbxKeyFile.java` (default `DocumentBuilderFactory`), `kdbx-io/…/format/KdbxSerializer.java` (GZip, lengths), `kdbx-database/…/jackson/KdbxSerializableDatabase.java` and `converter/ValueDeserializer.java` (XmlMapper, tree per value); `PropertyValueProtection.md`
8. kotpass: https://github.com/keemobile/kotpass
9. openkeepass: https://github.com/cternes/openkeepass
10. CVE-2017-1000190, XXE in Simple XML 2.7.1: https://nvd.nist.gov/vuln/detail/CVE-2017-1000190
11. KeePassDX: https://github.com/Kunzisoft/KeePassDX
12. OWASP XML External Entity Prevention Cheat Sheet (StAX settings): https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html
13. RFC 9106 (Argon2), RFC 8439 (ChaCha20)
