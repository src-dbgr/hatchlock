# Security design (token format v1)

This document explains what the program computes, why, and what it does and
does not protect against. Every claim below is backed by a test in
`src/test/java`.

## 1. Goal and threat model

The user memorises **one master passphrase**. For every website the program
creates a random password and a **token**. Tokens are not secret; they can be
stored anywhere (a text file, a cloud drive, printed on paper). Master + token
restore the password at any time, offline, on any machine.

The attacker we design against:

| Attacker has | Must not learn |
|---|---|
| all tokens (e.g. leaked cloud drive) | any password, and must not be able to test master guesses offline |
| some site passwords (e.g. a site was breached) | the master passphrase cheaply, or any other site password |
| a large quantum computer in the future | anything a classical attacker could not learn |

Out of scope: malware on the machine while the program runs (keylogger,
memory dump, screen capture), and a weak master passphrase.

## 2. Construction

```
salt     ← 32 random bytes          (shared by all tokens created in one run)
seed     ← 32 random bytes          (one per token)
K        = Argon2id(P = NFC(master) as UTF-8, S = salt,
                    X = "seed-perm-pw-mgr/v1/argon2id", m, t, p, 64 bytes)
info     = "seed-perm-pw-mgr/v1/password" || 0x00 || body(token)
stream   = HKDF-Expand-SHA-512(PRK = K, info)        as an endless byte stream
password = Encode(stream, policy)
```

`body(token)` contains version, `m`, `t`, `p`, salt, seed, length and character
classes (section 5). Random values come from a NIST SP 800-90A DRBG
(`SecureRandom` "DRBG", 256-bit strength, prediction resistance: reseeded from
the operating system for every request).

### 2.1 Argon2id: key stretching

The master passphrase is the only secret, and it has far less entropy than a
key. Argon2id (RFC 9106, winner of the Password Hashing Competition) makes
every guess cost `m` KiB of memory for the duration of `t` passes. Memory is
what GPUs and ASICs cannot scale cheaply, so this is the most effective known
way to slow down guessing.

* Defaults: `m = 1 GiB, t = 2, p = 4` (≈ 1.5 s on a current laptop).
* Bounds, enforced when generating **and** when reading a token:
  * floor `m ≥ 64 MiB` and `m · t ≥ 64 MiB · 3` (RFC 9106, section 4, second
    option): a manipulated token cannot make the program use cheap parameters;
  * ceiling `m ≤ 2 GiB`, `t ≤ 16`, `p ≤ 16` and `m · t ≤ 4 ×` the default: a
    manipulated token cannot make it run for hours. Tokens above the default
    cost need a confirmation, and missing Java heap is reported before the
    derivation starts.
* The parameters live in every token, so they can be raised in future
  without breaking old tokens.
* Unicode normalisation (NFC) makes the same visible passphrase give the same
  key on every system, however the characters were typed.
* The associated data `X` binds the key to this program and version.

### 2.2 HKDF: one key, independent passwords

`K` is uniformly random, so HKDF-Extract is not needed (RFC 5869, section 3.3);
HKDF-Expand with HMAC-SHA-512 is a pseudorandom function keyed with `K`. Its
`info` contains the **whole token body**. Consequences:

* Every token gives a password that is computationally independent of all other
  passwords, even for tokens sharing a salt. Knowing some site passwords does
  not help to find others (beyond attacking the master through Argon2id).
* Changing any bit of the token (seed, length, classes, KDF parameters) gives
  an unrelated password, never a "similar" one.
* The label separates password derivation from any future use of `K`.

The stream is HKDF-Expand computed lazily; over its full length it is
byte-for-byte identical to BouncyCastle's independent HKDF-SHA-512 (tested),
and the HKDF code passes the RFC 5869 test vectors. It allows 255 · 64 = 16 320 bytes;
with the default alphabet a password needs on average
`length · 256/180 · 1.024 ≈ 1.46 · length` bytes (section 2.3).

### 2.3 Encode: exactly uniform passwords

Let `A` be the alphabet (the selected classes) with `n = |A| ≤ 90`.

1. **Character:** read a byte `b`. If `b < 256 − (256 mod n)`, output
   `A[b mod n]`, otherwise read the next byte. The accepted range is a
   multiple of `n`, so every character has probability exactly `1/n`.
   The common shortcut `b mod n` would favour the first `256 mod n` characters
   by 50 % (3/256 versus 2/256 for `n = 90`).
2. **Policy:** build a full candidate of `length` characters. If a selected
   class does not occur, discard the whole candidate and draw a new one.
   Candidates are uniform over all `n^length` strings, so the accepted ones
   are uniform over the valid strings. (Patching single characters instead
   would make some passwords more likely than others.)

### 2.4 Entropy is computed exactly

Because passwords are uniform over the valid set `V`, the entropy is exactly
`log2 |V|`. By inclusion–exclusion over the set `S` of classes that are
missing:

```
|V| = Σ_{S ⊆ classes} (−1)^|S| · (n − Σ_{c ∈ S} |c|)^length
```

The default (32 characters, all four classes, `n = 90`) gives
**207.7 bits**; 2.3 % of the candidates are rejected. Policies below 64 bits
are refused; below 128 bits the program warns.

## 3. Why no ciphertext is stored: no offline oracle

The token holds only random values and parameters, no encrypted data and no
check value. For **any** guess of the master passphrase, the computation above
produces a password that satisfies the policy and looks exactly as random as
the right one. An attacker with all tokens therefore cannot tell a right guess
from a wrong one offline. To test a guess, the derived password has to be tried
at the website, which is slow, rate-limited and visible.

This is strictly stronger than storing the password encrypted (any AEAD
ciphertext lets the attacker check master guesses offline, slowed down only by
the KDF).

The price: a mistyped master yields a wrong password instead of an error. Two
measures reduce it: the master is entered twice when generating, and the token
carries a checksum (section 5) so a mistyped *token* is detected.

What does give an attacker an offline check: **a leaked site password**
together with its token. Then master guesses can be verified, at the cost of
one Argon2id evaluation each. This is the reason for the high memory cost and
why the master passphrase must be strong (section 6).

## 4. Quantum computers

The construction uses **no public-key cryptography** – nothing that Shor's
algorithm breaks. The relevant quantum attack is Grover's search, which finds a
preimage among `N` candidates with about `√N` evaluations of the function:

| Part | Classical security | Against Grover |
|---|---|---|
| HMAC-SHA-512 / HKDF key `K` (512 bit) | 512 bit | 256 bit |
| Default password, 207.7 bit | 207.7 bit | ≈ 104 bit |
| Master passphrase with `H` bits | `H` bits · Argon2id | ≤ `H/2` bits · Argon2id |

* Grover gives a square-root speedup only on *sequential* evaluations;
  parallel quantum machines gain much less, and each evaluation here is a full
  Argon2id run on 1 GiB of quantum memory, which is far beyond any foreseeable
  device. The table therefore states a worst case.
* The program reports each password's strength as classical bits and as
  "Grover bits" (half). For ≥ 128 bits against Grover, use ≥ 40 characters
  with all classes, if the website allows it.
* The weakest link is always the master passphrase (section 6).

SHA-256 in the token checksum has no security role (it only detects typos in
public data).

## 5. Token format

```
"spm1:" + base64url( body (73 bytes) || first 4 bytes of SHA-256(body) )

body:  1  version = 1
       4  Argon2 memory in KiB        (big endian)
       1  Argon2 iterations
       1  Argon2 parallelism
      32  salt
      32  seed
       1  password length (8..128)
       1  character classes (bit set: 1 lower, 2 upper, 4 digits, 8 symbols)
```

* Whitespace and line breaks are ignored when reading.
* The checksum detects every single-character typo that changes the token
  (tested for every position and every replacement; the only accepted changes
  touch the two unused padding bits of the last character and decode to the
  identical token). A random corruption is accepted with probability 2⁻³².
* Decoding rejects unknown versions, unknown class bits and parameters below
  the floor, even if the checksum is valid.
* The character sets and their order (`CharacterClass`) are part of the
  format; a known-answer test, recomputed independently in Python, freezes
  the full derivation.

## 6. The master passphrase

Everything stands or falls with it. Guidance:

* Use 6 or more words chosen **randomly** (dice, e.g. EFF diceware list):
  6 words ≈ 77 bits, 8 words ≈ 103 bits. Self-made sentences have much
  less entropy than they seem to.
* With Argon2id at 1 GiB, one guess costs about one GiB-second. 77 bits then
  correspond to roughly 2^77 such evaluations – out of reach classically, and
  ≈ 2^38.5 *sequential* quantum Argon2id runs on 1 GiB of quantum memory in
  the Grover worst case.
* The program requires at least 12 characters, which is a floor, not a goal.

## 7. Secrets in memory

Goal: **every secret exists exactly once in memory, is overwritten right after
use, and never ends up in a heap dump, core dump or a copy left behind by the
garbage collector.** What remains is listed at the end of this section.

### 7.1 Where secrets live

| Secret | Held in | Wiped |
|---|---|---|
| master passphrase | `char[]` from the console → `Secret` (NFC, UTF-8 `byte[]`) | input array immediately, `Secret` after Argon2id |
| Argon2id working memory (1 GiB) | BouncyCastle blocks | by BouncyCastle after every run |
| key `K` | `Secret` | after the last password of a run |
| HMAC key blocks (from `K`) | own `Hmac` class | when the HKDF stream is closed |
| HKDF output block | `Hkdf.ExpandStream` | when the stream is closed |
| password | `char[]` in `Password` | after it has been shown |
| legacy password, PIN, plaintext | `char[]` / `byte[]` | after reading |

### 7.2 Measures

* **No `String` for secrets.** Strings are immutable and cannot be wiped.
  * Passwords stay `char[]` from generation to output. They are written byte
    by byte straight to the stdout file descriptor, bypassing the buffers of
    `PrintStream`.
  * Without a console, stdin is read byte by byte into owned arrays instead of
    through `BufferedReader`.
  * UTF-8 encoding and decoding use `CharsetEncoder`/`CharsetDecoder` on owned
    buffers.
  * The minimum passphrase length is counted on the normalised UTF-8 bytes.
  * The legacy PIN is parsed straight from the `char[]`.
* **Unicode normalisation without a copy.** ASCII and NFC input (which is what
  keyboards produce) is encoded directly. Only decomposed input passes through
  `java.text.Normalizer`, whose result is a `String`.
* **Own HMAC** (`Hmac`, RFC 2104 on BouncyCastle's `SHA512Digest`). The JCE
  `Mac` copies its key into objects that cannot be cleared. Here the key exists
  only in the two padded key blocks, which `close()` overwrites. The digest
  clears its own state on every `doFinal`. Verified with the RFC 4231 test
  vectors and against BouncyCastle's `HMac`; the known-answer tests show that no
  password changed.
* **Non-moving garbage collector.** Copying collectors move live arrays and
  leave the old copies behind, where no code can reach them. That would also
  affect the Argon2 blocks, from which `K` follows. `Main` therefore restarts
  itself, before reading any input, in a JVM with:
  * `-XX:+UseEpsilonGC`: never collects, never moves. One run allocates at
    most ~1.1 GiB, measured with 100 passwords of 128 characters, so the heap
    of 3 GiB is never exhausted.
  * `-XX:+DisableAttachMechanism`: no `jcmd`/`jmap` heap dump by other
    processes of the same user (tested: attaching fails).
  * `-XX:-CreateCoredumpOnCrash` and `-XX:-UsePerfData`: no core dump, no
    shared performance file.

  The flags are defined only in `HardenedJvm`, so `java -jar` is hardened as
  well.
* Library behaviour, checked in the sources:
  * BouncyCastle clears the Argon2 memory blocks and the BLAKE2b state after
    use.
  * The JDK console overwrites its line buffer and the decoder buffer in
    `readPassword`.
* `Password.toString()` and `GeneratedPassword.toString()` print `***`.
* Secrets are never trimmed: surrounding spaces are part of the passphrase,
  with and without a console.

### 7.3 What remains, and why

* **Decomposed Unicode input** creates one `String` during normalisation.
  This does not happen with typed input.
* **Legacy tokens:** the JCE keeps internal copies of the AES and PBKDF2 key.
  These protect only the obfuscated legacy indexes, on a path meant for
  one-time migration.
* **Outside the process:** the terminal emulator (screen content, scrollback),
  the operating system's terminal buffers, and the clipboard if you copy the
  password. "Masked" output (black on black) still lands in the scrollback, so
  clear the terminal afterwards.
* **Swap:** memory pages may be written to disk. macOS encrypts swap by
  default; on Linux and Windows use encrypted swap or full-disk encryption.
* **An attacker already running code as you while the program runs** can read
  keystrokes or the screen. No program in any language can prevent that.

## 8. Legacy tokens

Tokens of the previous format (AES-GCM over obfuscated alphabet indexes,
separate PIN) can still be **read** (`LegacyTokenReader`), so their passwords
can be migrated. The reader reproduces the old algorithm bit for bit, verified
by tokens created with the old code. Replace those passwords with new ones;
the legacy format is not developed further.
