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

**Note on the vault (section 9):** without a key file, the encrypted vault
deliberately trades this property for private metadata. A stolen vault
database *does* allow offline checks of the master passphrase, slowed down by
Argon2id. With the optional key file (section 9.3), it does not. Tokens kept
outside the vault keep the property described here.

## 4. Quantum computers

The construction uses **no public-key cryptography** – nothing that Shor's
algorithm breaks. The relevant quantum attack is Grover's search, which finds a
preimage among `N` candidates with about `√N` evaluations of the function:

| Part | Classical security | Against Grover |
|---|---|---|
| HMAC-SHA-512 / HKDF key `K` (512 bit) | 512 bit | 256 bit |
| Default password, 207.7 bit | 207.7 bit | ≈ 104 bit |
| Master passphrase with `H` bits | `H` bits · Argon2id | ≤ `H/2` bits · Argon2id |
| Encrypted export: file key (128 bit, age) | 128 bit | ≈ 64 bit (9.10) |
| Encrypted export: passphrase with `H` bits | `H` bits · scrypt (1 GiB) | ≤ `H/2` bits · scrypt |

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
* `spm1:` is the token format identifier from the original name of the
  project (as are `spmk1:` for key files, the `seed-perm-pw-mgr/v1/...` labels
  and the `X-Spm-Nonce` header); it never changes, so existing tokens, key
  files and vaults keep working.

## 6. The master passphrase

Everything stands or falls with it. Guidance:

* Use 6 or more words chosen **randomly** (dice and the EFF list, or
  `hatch passphrase`, section 6.1):
  6 words ≈ 77 bits, 8 words ≈ 103 bits. Self-made sentences have much
  less entropy than they seem to.
* With Argon2id at 1 GiB, one guess costs about one GiB-second. 77 bits then
  correspond to roughly 2^77 such evaluations – out of reach classically, and
  ≈ 2^38.5 *sequential* quantum Argon2id runs on 1 GiB of quantum memory in
  the Grover worst case.
* The program requires at least 12 characters, which is a floor, not a goal.

### 6.1 Suggested passphrases

`hatch passphrase` and `POST /api/passphrase` (the "Suggest a passphrase"
button of the web app) share one implementation, `PassphraseGenerator`:

* N words (default 6, allowed 5–10) are drawn independently and uniformly
  from the **EFF Large Wordlist** (7776 = 6^5 words) with the DRBG of
  `Randomness.drbg()`. The list is © Electronic Frontier Foundation, used
  under CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/), as EFF's
  copyright policy offers its original material (https://www.eff.org/copyright;
  in 2016 the site named CC BY 3.0 US). Source:
  https://www.eff.org/files/2016/07/18/eff_large_wordlist.txt. Changes: dice
  numbers removed; words and order unchanged. See NOTICE.
  `SecureRandom.nextInt(7776)` rejects the values that would favour some
  words, so every word has probability exactly 1/7776.
* The words are joined with `-`. Four list words contain a hyphen themselves
  (`drop-down`, `felt-tip`, `t-shirt`, `yo-yo`), but none of their first halves
  is a list word, so every passphrase has exactly one reading and the
  strength is exact, not an estimate: **N · log2 7776 ≈ 12.925 bits per word**,
  77.5 bits for 6 words, 129.2 bits for 10. Against Grover search, half.
* The passphrase is built straight into a `char[]` that is wiped after it
  was printed or sent; the words themselves are public data. The list is a
  class path resource (words only, one per line), read once on first use and
  checked (7776 lower-case words in strict alphabetical order, hence unique;
  plain loops, so that the check leaves under 1 MiB instead of 13 MiB on the
  Epsilon heap); a test pins its SHA-256. A missing or damaged list is an
  `IllegalStateException` on every call, never a class initialisation error:
  `POST /api/passphrase` answers `500` with that message and
  `hatch passphrase` prints it.

### 6.2 Strength estimate and policy

Passphrases that people choose themselves have no exact strength. The web
app estimates it with zxcvbn-ts (dictionaries of common passwords, English and
German words and names, keyboard patterns, dates, l33t), **only in the browser**;
the server adds a lookup in a downloaded leak list (below):

* The passphrase is already a JavaScript string there (section 10), so the
  estimate adds no copy that could be avoided. A server-side check would need
  the passphrase as a `String` (every strength library works on strings),
  against section 7; no Java strength library is used.
* zxcvbn is part of the page's one script (section 10, "One script"); it is
  set up only by the screens that ask for a new master passphrase and by the
  export dialog (export passphrase, 9.10): its core, the common dictionaries
  and the English and German ones (`@zxcvbn-ts/language-en`,
  `@zxcvbn-ts/language-de`, of each only the dictionary; the hints come from
  the app's own catalog), about 2.6 MB (1.3 MB gzip). The German words count
  whatever the UI language: a German word is as easy to guess under an English
  UI. Nothing is looked up online: nothing leaves the computer.
* **Only zxcvbn's guess estimate is used, not its 0–4 score.** zxcvbn's score
  bands are made for logins on websites (score 4 from 10^10 guesses). Here the
  attack that matters is offline: someone with a copy of the vault file
  (section 9.8) tries guesses as fast as their hardware allows. The verdict
  therefore comes from the app's own bands on the estimated number of guesses
  (`STRENGTH_BANDS` in `web/src/lib/strength.ts`, the only place they are
  defined):

  | Estimated guesses | Verdict | Web app |
  |---|---|---|
  | below 10^8 | Too weak | refused |
  | 10^8 to 10^12 | Fair | accepted, with a warning and a pointer to the suggestion |
  | 10^12 to 10^16 | Strong | accepted |
  | 10^16 and more | Very strong | accepted |

* **What the bands are about.** Someone with a copy of the vault file (or of
  an export, 9.10) tries guesses offline; every guess costs one full key
  derivation, an Argon2id run with the vault's memory (section 2.1) or one
  scrypt run for an export. The bands are set relative to the app's own
  suggestion, 6 random words (77.5 bits, ≈ 10^23 guesses), which is far
  above all of them: below 10^8 is refused (the same floor as before, where
  zxcvbn's score 3 starts), up to 10^12 is only Fair, and Very strong starts
  at 10^16, still millions of times fewer guesses than a suggestion.
* **Shown: only the verdict**, the bar, and zxcvbn's own warning and
  suggestions. No time to crack, no powers of ten and no assumptions about
  the attacker's hardware: such figures depend on numbers nobody can
  promise and read as more exact than an estimate is. A Fair verdict adds a
  warning without numbers ("Fair is accepted, but someone with a copy of
  your vault file could guess it with enough effort. Try “Suggest a
  passphrase”."). The component takes the noun of what it protects ("vault
  file" by default; "export file" in the export dialog, 9.10), with the same
  bands and policy. Screen readers hear the verdict and zxcvbn's warning
  from a hidden live region once typing pauses (600 ms), not on every key.
* "6 or more random words" is a **tip**, not a requirement: it is never shown
  as unmet next to a Strong verdict. The only requirement in the checklist is
  the minimum length.
* **Policy.** The web app refuses Too weak passphrases before anything is
  sent and points to the suggestion; Fair passes with a visible warning;
  Strong and Very strong pass without one. A suggested passphrase is not
  estimated: its strength is known exactly, 2^bits guesses (77.5 bits ≈ 10^23
  for 6 words, Very strong; 5 words, 64.6 bits ≈ 10^19, too). Once edited it
  is estimated like any other. The value that was checked is the value that
  is sent; the fields are locked meanwhile.
* **If zxcvbn cannot be set up**, the meter says
  "Strength could not be estimated" and the web app accepts any passphrase
  that meets the minimum length: the same rule the server enforces anyway.
  Refusing would lock the user out of creating a vault for no security gain.
* **Leaked passphrases, offline.** zxcvbn knows only its dictionaries; a
  passphrase from a leak can look strong to it. With a downloaded copy of
  Have I Been Pwned's Pwned Passwords (the file of the password report,
  9.16) the server refuses a new master or export passphrase found there,
  however long it is ("Too weak: found N times in leaked passwords",
  `PASSPHRASE_BREACHED`). The web app sends the path that *Check passwords*
  remembers with the request that sets the passphrase (`X-Breach-File`,
  docs/API.md "Leak check of a new passphrase"; the server keeps the path,
  9.16): creating the vault, the
  recover flow, a change of the master, a re-key and an encrypted export. The
  passphrase is sent with that request anyway, so the check adds no request
  and no copy: `health/PassphraseLeaks` looks up the UTF-8 bytes of the
  `Secret` the key derivation gets (NFC for a master, as typed for an export)
  with `BreachList`, which wipes its SHA-1. The passphrase fields say whether
  the file will be used ("Checked against your Pwned Passwords file …" or
  "Not checked: no Pwned Passwords file is set"). The check happens once,
  when the passphrase is set, against the file as it is then; a newer file
  does not check the existing master again. A remembered file that
  cannot be used (moved, deleted, another format) does not block: the
  request goes on and the app says that the check was skipped and why. A
  change that keeps the master (only the key file changes) is not checked.
  A network path (`\\host\share\…`, `//host/…`) is never opened, here or
  for the password report (`BreachList.localPath`): it would contact that
  host, on Windows with the user's credentials, and an unreachable share can
  hang the request. A mounted share (a drive letter, `/Volumes/…`, `/mnt/…`)
  looks like a local folder and is not detected: its server sees which
  positions of the file are read, and so part of the hash. The app, the
  command line help and the user guide say to keep the file on this computer.
  On the command line `--breached <file>` does the same for `hatch init`,
  `recover`, `master`, `rekey` and `export`; there a file that cannot be used
  is an error before any passphrase is asked for, since it was just typed.
  No online lookup, not even the k-anonymity range API (9.16).
* **The server enforces only the minimum length** (`MasterPassphrase`,
  12 characters) for every client, the command line included, and with a
  leak file the lookup above; it does not rate strength. The command line
  shows no estimate; `hatch init` and `hatch master` point to
  `hatch passphrase` instead.
* With a key file (section 9.3) the vault file alone gives no offline oracle
  (section 9.8), so a weaker passphrase is less of a risk; the create screen
  says so in one sentence, without relaxing the policy.

## 7. Secrets in memory

Goal: **every secret exists exactly once in memory, is overwritten right after
use, and never ends up in a heap dump, core dump or a copy left behind by the
garbage collector.** What remains is listed at the end of this section.

### 7.1 Where secrets live

| Secret | Held in | Wiped |
|---|---|---|
| master passphrase | `char[]` from the console → `Secret` (NFC, UTF-8 `byte[]`) | input array immediately, `Secret` after Argon2id |
| Argon2id working memory (1 GiB) | BouncyCastle blocks from the shared KDF pool (`crypto/KdfMemory`) | by BouncyCastle after every run |
| key `K` | `Secret` | after the last password of a run |
| HMAC key blocks (from `K`) | own `Hmac` class | when the HKDF stream is closed |
| HKDF output block | `Hkdf.ExpandStream` | when the stream is closed |
| password | `char[]` in `Password` | after it has been shown |
| hidden value, notes moved into a hidden field (9.13) | `char[]` in `Password`, opened from its secret record only to show, copy or export it | after it has been shown |
| one-time code key (9.13) | the bytes of the `otpauth://totp/` URI and the key decoded from it (`otp/OtpUri`, never a `String` or `java.net.URI`), the wipeable `Hmac` with SHA-1, SHA-256 or SHA-512 | right after the code is computed; only the code (digits) leaves |
| attachment content (9.15) | one `byte[]` of the file's size, the chunks opened into it in place | after the upload is sealed, the download sent or the file written |
| suggested master passphrase (`hatch passphrase`, `POST /api/passphrase`) | `char[]` from `PassphraseGenerator`, its UTF-8 `byte[]` for the response | after printing / sending |
| export passphrase (9.10) | `char[]` from the console or the request's frame → `Secret` (UTF-8 as typed, not normalised) | input array immediately, `Secret` after scrypt |
| scrypt memory (1 GiB at `logN = 20`) | the same pooled blocks as Argon2id (`crypto/KdfMemory`, 9.10) | after every run |
| export: wrap key, file key, payload key, CSV | `byte[]`, Bouncy Castle `KeyParameter` (its own array, wiped through `getKey()`) | after the file is written / read |
| complete export (JSON), JSON import: passwords, hidden values, one-time code keys (9.10) | the export in a wiping `byte[]` buffer; the import's string values as owned `char[]` of the parsed tree, then of the import items | after the file is written / after the import |
| password-protected Bitwarden export: key, enc and MAC keys, plaintext (9.10) | `byte[]`, `KeyParameter` (wiped through `getKey()`), the AES key schedule overwritten by a second init | right after decryption |
| browser bridge (9.18): pairing key `K_p`, session keys, a password or code sent to a browser | `K_p` as bytes from and into its owner-only file, never a `String`; `K_enc` in a Bouncy Castle `KeyParameter`; the answer in an owned `byte[]` (secret frame), sealed | read buffers at once; `K_p` copy and `K_enc` when the session ends; the answer after sealing, the sealed bytes after sending |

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
    processes of the same user (tested: attaching fails), and
    `-XX:-EnableDynamicAgentLoading`: no agent loaded into the running JVM
    (the JDK still allows it by default, with a warning).
  * `-XX:-CreateCoredumpOnCrash` and `-XX:-UsePerfData`: no core dump, no
    shared performance file.
  * `-XX:+SuppressFatalErrorMessage`: no fatal-error report after a JVM crash,
    neither the `hs_err_pid*.log` file (registers and stack contents of a
    process that may hold keys, written to the working or temporary folder)
    nor its banner (tested with a forced crash).

  The flags are defined only in `HardenedJvm`, so `java -jar` is hardened as
  well.
* **Java option variables cannot undo the flags.** A JVM also takes options
  from the environment: `JAVA_TOOL_OPTIONS` (read by the JVM, before the
  command line), `_JAVA_OPTIONS` (read by the JVM, *after* the command line, so
  it wins over every flag: `-XX:-DisableAttachMechanism` there re-enables
  `jcmd`/`jmap` heap dumps) and `JDK_JAVA_OPTIONS` (read by the `java`
  launcher, before its own options). Any of them can also add an agent
  (`-javaagent`, `-agentlib`, `-agentpath`), other code (below) or a heap
  dump on `OutOfMemoryError`. So:
  * The relaunch removes all three from the hardened process's environment.
    If one was set, the launcher prints one note on standard error with the
    names only, never the values (a trust store password could be among them).
    The launcher's own JVM still applies them, and prints the JVM's own
    "Picked up ..." line with the value; it reads no input and holds no
    secret.
  * The hardened process does not trust its command line: before it reads any
    input it reads the options in effect (`HotSpotDiagnosticMXBean`, module
    `jdk.management`) and checks (`JvmOptions`) every `-XX` flag and `-D`
    property of `FLAGS` (but `java.net.preferIPv4Stack`, below), no heap dump (`HeapDumpOnOutOfMemoryError`,
    `HeapDumpBefore/AfterFullGC`), no `OnError`/`OnOutOfMemoryError` command,
    none of the options that load code or open the JVM among all its input
    arguments (those of the variables included): agents (`-javaagent`,
    `-agentlib`, `-agentpath`, `-Xrun`), `-Xbootclasspath`, `--patch-module`
    and `-Djdk.module.*`, `--module-path`, `--upgrade-module-path`,
    `-Djava.system.class.loader`, `-Djava.security.properties`,
    `-Dorg.sqlite.*` (`org.sqlite.lib.path` would load a native library of
    one's choosing into the vault process), `-Dcom.sun.management.*` (JMX),
    `-Djava.util.logging.config.*` (names classes), `-XX:StartFlightRecording`
    and `-XX:FlightRecorderOptions`; in a packaged JVM (`jpackage.app-version`
    set) a class path that is exactly the app's jar, the code source of the
    check itself (a `-Djava.class.path` in `_JAVA_OPTIONS` could put a jar
    ahead of it that shadows classes such as the SQLite driver's); and
    `sun.net.useExclusiveBind` exactly `true`, as pinned (on Windows another value
    could let another process bind the app's loopback address and port as well). If anything is
    weaker it refuses to start (exit code 1), naming the settings and the
    variables that are set and apply (`JvmOptions.appliedVariables`: not
    `JDK_JAVA_OPTIONS` in a packaged app, below), never their values; it does
    not relaunch again, which would end the same way. If the options cannot be read at all, that
    counts as weaker. This list of code-loading options is a denylist: it
    covers the ways known to us, not every option a future JDK may add.
    Running the jar directly needs a HotSpot JDK with `jdk.management`
    (OpenJ9 or a trimmed runtime without it is refused).
  * The packaged launchers (`Hatchlock`, `hatch`) start the hardened JVM
    directly, without a relaunch (the flags are built into them). They are
    jpackage launchers, which call `JLI_Launch` without the `java` launcher's
    `JDK_JAVA_OPTIONS` handling: that variable has no effect on them (checked
    on macOS with an app image). The JVM still applies `JAVA_TOOL_OPTIONS` and
    `_JAVA_OPTIONS`, so the same check of the options in effect decides: a
    weakened JVM refuses to start, a variable that leaves the hardening intact
    (say a `-D` option) gets one note on standard error.
  * Started from the desktop (macOS Finder or Dock, the Windows launcher,
    which has no console, a Linux desktop entry), nobody sees standard error,
    and the app would silently not appear. So when the browser app (no
    command, no `--no-browser`) is refused and the JVM was started by the
    app's own launcher (`jpackage.app-path` ends in `Hatchlock`, not `hatch`
    or the relay), it also opens a page in the default browser
    (`web.WeakenedJvmPage`) the way the app opens its own address
    (`BrowserLauncher.showPage`: an owner-only temporary file, opened with
    `open`, `rundll32 url.dll,FileProtocolHandler` or `xdg-open` with the
    file's path as the one argument, deleted once the browser has read it).
    The page has no script and a Content Security Policy of
    `default-src 'none'`; it names the weakened settings and the same
    variables as the line on standard error (from the fixed lists of
    `JvmOptions`, reduced to plain characters and escaped), never a value,
    and says where desktop apps get such variables on that system (`launchctl setenv` on macOS, the user and
    system environment variables on Windows, `~/.profile`, `environment.d`
    or `/etc/environment` on Linux). The weakened process does nothing else:
    no vault, no input, no server. A native dialog (`osascript`, PowerShell
    or `msg`, `zenity`/`kdialog`) was not taken: three tools with their own
    quoting, missing on many systems (`msg` on Windows Home, `zenity` and
    `kdialog` on many Linux desktops), while a browser is what the app needs
    anyway.
  * The relay of the browser bridge (`hatchlock-bridge`, 9.19) is a jpackage
    launcher as well, started by the browser with the browser's environment.
    It runs the same check against its own flags (`Relay.JVM_FLAGS`: no
    Epsilon and no server limits, which it does not set) before it reads
    anything, since it may carry `K_p` in clear: if weaker, one line on
    standard error (the browser's log; never standard output, the browser's
    pipe) and exit code 4.
  * Whoever can set the environment of your programs can usually run code as
    you anyway; the point is that a stray or old setting (a proxy or debug
    option in a shell profile, an IDE's agent) never silently runs the vault
    with attach or heap dumps enabled. The app makes no outbound connection
    (its only HTTP client talks to an instance of itself on loopback, without
    a proxy), so it needs no proxy or trust store option.
* **No core dump from the operating system either** (`CoreDumps`, through the
  Foreign Function API). `-XX:-CreateCoredumpOnCrash` only stops the JVM from
  asking for a dump of its own crashes (it handles `SIGQUIT` itself, as a
  thread dump, and a `SIGSEGV` goes into its crash handler). Signals it leaves
  to the default action would still leave a core file with every key in
  memory: `SIGABRT` (also `abort()` in native code, such as SQLite's heap
  checks), `SIGSYS`, `SIGTRAP`, `SIGXCPU`, or a crash inside the JVM's own
  error handler. So the
  hardened JVM, before it reads any input, and the relay (9.19), first thing,
  call:
  * Linux: `prctl(PR_SET_DUMPABLE, 0)`: no core dump whatever the signal or the
    `core_pattern` (systemd-coredump included), and other processes of the same
    user without `CAP_SYS_PTRACE` can no longer `ptrace` it or read
    `/proc/<pid>/mem`. Then `setrlimit(RLIMIT_CORE, {0, 0})`.
  * macOS: `setrlimit(RLIMIT_CORE, {0, 0})`, no core file in `/cores`.
    `ptrace(PT_DENY_ATTACH)` is not used: it has nothing to do with core dumps,
    leaves the task port open and is easy to get around; keeping other
    processes out of the memory is the hardened runtime of a signed app.
  * Windows: nothing. There is no per-process switch a program may set for
    itself; dumps come from Windows Error Reporting only where an administrator
    configured them, its one exclusion (`WerAddExcludedApplication`) is a
    lasting registry setting for every process of that name, and other
    processes of the same user can read this one's memory there anyway (process
    DACLs are deferred).

  Both limits, soft and hard, go to 0, so nothing in the process can raise them
  again (the hard limit also holds where `fs.suid_dumpable` is 2); programs it
  starts inherit the limit, among them the browser on Linux when the app opens
  it with `xdg-open` and none is running yet, which then writes no core dump
  either. Each step is read back
  (`PR_GET_DUMPABLE`, `getrlimit`). A failure (no native access, a missing
  symbol, an error number) stops nothing: the process prints one warning line
  on standard error and goes on. Tested in a fresh JVM with the JVM options of
  each launcher: not dumpable and both limits 0 on Linux, both limits 0 on
  macOS, no restricted-method warning, and a visible failure without native
  access.
* Library behaviour, checked in the sources:
  * One memory pool for both memory-hard functions (`crypto/KdfMemory`):
    Argon2id and scrypt use the same 1 KiB blocks, one run at a time (a
    fair lock; a second unlock, master change, token import, export or
    import waits), so the process holds the memory of one hard key derivation
    (1 GiB by default), not one per function (9.10).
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
* **Web app:** the JDK HTTP server reads requests through its own buffers. A
  passphrase sent to the backend can remain there; a security review found it
  in heap dumps even after locking. The same applies to the password bytes of
  a response. Under Epsilon GC those buffers live as long as the process. Avoiding
  this would need our own HTTP implementation with wipeable buffers. Since
  the browser holds the same secrets as unwipeable JavaScript strings anyway
  (section 10), this is documented rather than fixed. The `hatch` commands in
  the terminal are the fully hardened path.
* **Outside the process:** the terminal emulator (screen content, scrollback),
  the operating system's terminal buffers, and the clipboard if you copy the
  password (`hatch get --copy` hands it to the platform's clipboard tool through
  its standard input and clears the clipboard after 20 s if it still holds the
  password; clipboard managers may keep a copy). "Masked" output (black on black) still lands in the scrollback, so
  clear the terminal afterwards.
* **Swap:** memory pages may be written to disk. macOS encrypts swap by
  default; on Linux and Windows use encrypted swap or full-disk encryption.
* **An attacker already running code as you while the program runs** can read
  keystrokes or the screen. No program in any language can prevent that.

## 8. One token format

Hatchlock reads exactly one token format, `spm1:` with version 1 (section 5); any other text is
refused as invalid, never guessed at. A changed construction would need a new version byte or
prefix, so that an existing token never yields a different password.

## 9. Vault (persistence)

The vault stores entries (logins with their current and previous passwords, notes, cards,
identities and other entries with fields, one-time codes and small attachments, 9.13 to 9.15)
in a local SQLite database, by default
`~/.hatchlock/vault.db`. The directory gets permissions `700` and the
file `600`. Every query is a prepared statement. `secure_delete` overwrites
deleted rows. Every connection that may write uses `synchronous = FULL` and, for macOS, `fullfsync` and
`checkpoint_fullfsync`: a sync then reaches the disk itself, not only its cache, so a power cut cannot lose
or reorder a commit (or the rollback journal) that SQLite took as durable. Measured on an Apple silicon Mac
(SSD): an ordinary write transaction of the vault takes about 16 ms instead of under 1 ms; other systems
ignore the two pragmas. This section describes the vault format, format 7 (`PRAGMA user_version = 7`);
[docs/vault-format-7.md](docs/vault-format-7.md) specifies it byte for byte, independently of
the code, and known-answer vectors and fixtures pin it (`format7-vectors.json`,
`format6-vectors.json` for the key slots and the record encryption, `fixtures/format7/`). Why the
entries look as they do is in the concept
[docs/concepts/entry-model-2.md](docs/concepts/entry-model-2.md). A file of another format is not
opened as a vault (9.11).

### 9.1 Keys

```
DK   = 64 random bytes, created once per vault                     data key
RK   = HKDF-Expand(DK, "…/v1/vault/record-key", 64)                record key
SK   = slot key, from what the user holds                          one per key slot
slot = seal(SK, "vault-slot/" kind "/" hex(id) "/" hex(SHA-512(params)), DK)

master slot:  KEK  = Argon2id(master, kek salt, slot parameters)   one run per unlock
              SK_M = KEK                                           without key file
              SK_M = HKDF-Expand(HKDF-Extract(salt = key file, IKM = KEK),
                                 "…/v1/vault/kek-with-keyfile", 64) with key file (9.3)
recovery slot: SK_R = HKDF-Expand(Argon2id(32 secret bytes, recovery salt, slot parameters),
                                 "…/v1/vault/slot/recovery", 64)    the recover flow only (9.12)
```

`seal` is the record encryption of section 9.2. Each **key slot** (a row of the `slots`
table) wraps the same `DK` under the key of one way in: the master passphrase (with its
optional key file), the recovery code (9.12), and, defined in the format but used by later
versions, passkeys (WebAuthn PRF) and the device keys of native apps
(docs/vault-format-7.md, section 4). This version unlocks with the master slot; the recovery
slot opens nothing but the restricted recover flow (9.12). Opening a slot is the check of its
secret: a wrong master fails the tag. The slot's associated data
names its kind, id and the hash of every public parameter (salt, Argon2id parameters, key
file flag and id), so a wrap moved to another slot, or a changed parameter, fails the tag as
well.

Slots of the other kinds are read, verified by the manifest and kept as they are; a slot this
version does not understand (a kind or parameters of a later version) opens the vault
read-only (9.9). The slot set must stay one this design allows: exactly one recovery code
and a master or at least one passkey besides it (`{M, R}`, `{M, R, P…}`, `{R, P…}`, device
slots on top); every change of the slots is checked in the same transaction (`SlotPolicy`), and
a refused change writes nothing.
New vaults are created as `{M, R}` in one transaction (9.12); property tests run random
sequences of slot operations against a model of these sets (`SlotPolicyPropertyTest`).

* **Passwords come from DK.** A token generated by the vault carries the
  vault's *token salt* and parameters; its password is
  `Encode(HKDF-Expand(DK, "…/v1/password\0" || body(token)))`, the
  construction of section 2 with `DK` in place of `K`. The salt and parameters
  in such a token are only format fields. HKDF labels keep the uses of `DK`
  apart (`…/v1/password` versus `…/v1/vault/record-key`).
* **Why a random data key.** A data key derived from the master (Argon2id over a salt kept in
  the file) would let anyone with the file compute `Argon2id(guess, salt)`, derive `RK` and
  check it against any record: an offline oracle for the master even with a key file, and one
  that survives master changes. With a random `DK`, no salt in the file leads to a key that
  verifies a record; the only check of a guess is the master slot itself (9.3, 9.8).
* **Consequence: vault tokens need the vault file.** `DK` is random, so the master passphrase alone
  no longer derives the password of a vault-generated token, as
  `hatch token` does (section 2). Tokens made with `hatch token`
  outside the vault keep that property. Keep backups of the vault (9.4).
* **Nothing derived from the master is kept.** After unlocking, the vault holds only `DK`
  and `RK` in wipeable `Secret`s; the master passphrase and `KEK` are wiped right after the
  slot is opened. On lock, both are overwritten.
* **Re-entry for sensitive operations.** Every operation that needs the master again brings
  it in its own request, a *re-entry*: an export (9.10), the import of a foreign token (9.5),
  and every change of the master or the key file. The vault derives `KEK` (one Argon2id run),
  opens its master slot with it (and the key file, if the slot has one) and compares the data
  key it yields with the one it holds, in constant time; a wrong master changes nothing. There
  is no "re-authenticated for a while" state, except for the re-prompt flag of entries
  (9.13): a successful re-entry opens the entries with that flag for two minutes on the wall
  clock, until any lock, and grants nothing else. On a key-file vault the re-entry therefore needs
  the key file too (or the one given at start with `--keyfile`).
* **Changing the master passphrase writes a new master slot.** Every change of the master or
  of the key file (on, off, replace) is one call (`setMaster`): the re-entry, then a new slot
  (new id, new kek salt when the master changes, `DK` wrapped anew under the new `SK_M`)
  replaces the old one in one transaction. On any error nothing has changed. No record is
  re-encrypted, no password changes. The new master is always typed, also when only the key
  file changes; on a key-file vault the request names what happens to the key file (kept,
  replaced or explicitly removed), so a slot is never written without the factor it had
  because a field was left empty. A new master that is the same passphrase as the re-entry's
  (compared in constant time on their NFC-normalised UTF-8, the KDF input) while the key file
  stays the same is refused before the new key is derived: in the browser and the API before
  any Argon2id run; the command line has already checked the current one.
* **What a master change does not do.** `DK` stays the same. Anyone who has a
  copy of the vault file from before the change *and* the old master
  passphrase still gets `DK`, which opens the current file as well. Changing
  the master protects copies made after the change. If the old master
  passphrase is compromised and an old copy of the file may exist, re-key the
  vault and rotate the passwords (9.20).

### 9.2 Record encryption

Each entry is serialised to JSON and encrypted as one record, using only the
wipeable HKDF/HMAC-SHA-512 from section 7:

```
nonce      = 32 random bytes, new for every write
k          = HKDF-Expand(key, "…/vault/record\0" || nonce, 128)   →  encKey (64) || macKey (64)
ciphertext = plaintext XOR HKDF-Expand(encKey, "…/vault/keystream", |plaintext|)
tag        = HMAC-SHA-512(macKey, version || len(aad) || aad || nonce || ciphertext)
record     = version || nonce || ciphertext || tag
```

`key` is `RK` for every record except the slot wraps, which are sealed under the slot key.

| Record | aad | Content |
|---|---|---|
| slot wrap | `vault-slot/` kind `/` id `/` hash of the parameters | `DK` |
| slot meta | `vault-slot-meta/` id | JSON: label, created, transports |
| entry | entry id | JSON version 2 (9.13): kind, title, username, URLs, current token *or* secret id, history, notes, fields, attachment ids, tags, flags, `trashed`, `rev`, times, `ext`, `crit` |
| secret | entry id `/secret/` secret id | one value: a stored password, a hidden value, the body of a secret note, the `otpauth://totp/` URI of a one-time code (9.13) |
| tombstone | `tombstone/` entry id | JSON: when an entry was deleted for good, its last `rev` + 1 (9.14) |
| attachment header | `attachment/` entry id `/` attachment id | JSON: name, size, number of chunks, SHA-512 of the content (9.15) |
| chunk | `chunk/` attachment id `/` n `/` chunks | up to 16 000 bytes of an attachment (9.15) |
| keyring | `vault-keyring` | binary keys of imported tokens (9.5) |
| state | `vault-state` | JSON: what the vault remembers besides entries and slots (the card number hint setting, reserved keys this version only checks and keeps; the rotation list of a re-key, 9.20). Keys this version does not know are kept when it rewrites the record, with the literal text of their numbers |
| manifest | `vault-manifest` | 9.7 |

* **Unique keys:** every record has its own encryption and MAC key, so no
  keystream is ever reused.
* **Integrity:** encrypt-then-MAC with HMAC gives IND-CCA (Bellare and
  Namprempre). The tag is checked in constant time **before** decryption.
* **Binding:** the aad is authenticated, so records cannot be swapped between
  entries, and a stored password cannot be moved to another entry or swapped
  with another password of the same entry.
* **Key commitment:** a record verifies under only one key, unless SHA-512
  collides.
* **Size:** a record holds at most 16 320 bytes (255 HKDF-SHA-512 blocks of
  keystream); a reader checks the length of every record column in SQL before it fetches the
  row (9.7). An entry's JSON escapes characters, so one character costs 1
  to 6 bytes and an emoji 12. Besides the character and count limits, an entry's *byte count*
  (its canonical JSON with the current password and the history left out) may be at most
  14 000 (`EntryV2Codec.MAX_BYTE_COUNT`): a write that changes its descriptive values is
  refused if the count then passes 14 000 *and* grew, and the message names the largest part.
  Changes of the password, the kind, the flags or the trash are never refused for it, so an
  entry above it can still be trashed or get a new password. The rest of
  the record (a full history of tokens, ids, times) always fits: at most 14 837 bytes in all
  (docs/vault-format-7.md 9.9; tested). Raising the record size instead would have changed the
  record format. A reader does not check the byte limit. A new login through the login API has
  13 600 bytes for its four values (`EntryDraft.MAX_ENCODED_LENGTH`), which importers use to
  shorten what they read.
* **No AES:** no AES key schedule lives in JCE or BouncyCastle objects that
  cannot be wiped. Against quantum attackers the record keys keep 256 bits.

### 9.3 Optional key file

A key file holds 256 random bits, stored as text:
`spmk1:` + base64url(key ‖ first 4 bytes of SHA-256(key)), 54 characters. The
text is short enough to print, and the checksum catches typos. The key file
is mixed into the key of the master slot `SK_M` (9.1), which wraps `DK`.

* **Stolen vault file without the key file:** the master slot cannot be opened,
  and every other record needs `RK`, which needs `DK`. Offline guessing of the
  master passphrase is impossible, whatever the computing power, and 2²⁵⁶ key
  files cannot be searched either (2¹²⁸ even with Grover).
* **Turning it on, replacing it, turning it off** writes a new master slot (9.1), in one
  transaction. No record is re-encrypted and no password changes, because `DK` stays the
  same. The vault keeps nothing derived from the master, so the master is typed for it (and
  checked through the re-entry); someone at an unlocked, unattended vault cannot change how
  it is opened. When only the key file changes, the new slot keeps the kek salt, so the
  Argon2id run of the re-entry is reused.
* **Wrong or missing key file is reported as such.** The master slot's parameters hold a
  64-bit id of the key file (SHA-512 with its own label). From a 256-bit random key that
  reveals nothing usable.

  Clearing the key file flag in the parameters is no downgrade: the aad covers the
  parameters, and `DK` is wrapped under a key that mixes in the key file, so the unlock fails.
  Putting an old master slot back is detected by the manifest (9.7).
* **What it does not cover.** If someone has a token *and* the matching
  website password, for example from a website breach, they can test master
  guesses offline, as described in section 3. Tokens inside the vault are
  encrypted, so this needs a token kept outside the vault.
* **Browser.** In the browser app a chosen key file passes through JavaScript,
  just like the master passphrase (section 10). Starting the app with
  `--keyfile <file>` keeps the key file in the JVM.

### 9.4 Several vaults, one instance per vault

Every vault is a file `<name>.db` in the vault folder, with its own salt,
master passphrase, data key and optional key file. Names are restricted to
`a-z 0-9 - _` (1–40 characters), so a name can never become a path.

The web app and the command line (`hatch get`, `hatch add`, …) are clients of the
same vaults. While a process uses a vault file, it holds an exclusive
operating-system lock on that vault's lock file, and a second instance gets a clear
message instead. Two writers would each keep their own manifest generation and
overwrite each other's manifest, and the next unlock would report tampering. Lock files live
only in a **per-user, local folder that is never synced**: `locks/<sha256>.lock`, next to the
`instances` folder described below, where `<sha256>` is the hex SHA-256 of the UTF-8 string
`<real path of the vault's folder>/<vault file name>.lock`, the file name in lower case if that opens
the same file: where the file system ignores case, `--vault Work.db` and the vault `work` are one file and one lock,
also if somebody changes the case of its name while it is open. Nothing is created next to the vault:
the vault folder gets no lock or instance file of any kind, and files that older versions left
there are neither read nor deleted. The local folder is created owner-only. If it cannot be used,
taking the lock fails closed ("Could not lock the vault: …"): the vault is not opened without
its lock. A vault folder may lie in a cloud drive or another
synced folder, where a sync client or a peer device could delete a held lock file (on Linux and
macOS the holder keeps its lock on the deleted file, and the next process would lock a new file
of the same name) or copy it to other devices. The lock files are this application's convention,
not part of the format; the format has its own guard, which also holds against a program that
ignores them (another implementation, a sync client writing the file back): every write
transaction begins with `BEGIN IMMEDIATE`, reads the manifest record again and writes nothing
unless it is byte-identical to the one this process last verified or wrote ("The vault … was
changed by another program since it was unlocked; nothing was written. Lock it and unlock it
again"; docs/vault-format-7.md, section 19).
Only the open vault is locked, so different vaults can be used at the same
time. The operating system releases the lock when the process ends, including
after a crash, so the lock is the truth, not the file: a lock file left
behind is simply locked again. Two spellings of one folder that `Path.toRealPath()` cannot unify
(bind mounts, two mounts of one share) get two lock files, so the lock does not keep them apart;
the format's write guard above still stops the second writer.

The web app runs once per vault folder; that is held by the local instance lock alone (below).
It writes its port and session token into the same
per-user, local folder, not into the vault folder: a token in a synced folder would be copied to
every device and every person sharing the folder.

| System | Instance folder |
|---|---|
| Linux | `~/.local/state/hatchlock/instances/` (always this one, not `$XDG_RUNTIME_DIR`, which is often unset under `ssh` or cron) |
| macOS | `~/Library/Application Support/Hatchlock/instances/` |
| Windows | `%LOCALAPPDATA%\Hatchlock\instances\` |

The vault locks are in the folder `locks` beside it (`~/.local/state/hatchlock/locks/` on
Linux), and what the browser app remembers on this computer is in `settings` (one file so far,
9.16), private in the same way. The instance files are named `<id>.instance` and `<id>.lock`, where `<id>` is the hex
SHA-256 of the UTF-8 bytes of the vault folder's real path
(`Path.toRealPath()`, links resolved). A folder that has several spellings
that the real path does not unify (hard links, bind mounts, `subst` drives,
a mapped drive and its UNC path) gets several names; the `folder=` check below catches the
spellings that `Files.isSameFile` recognises. Each missing folder below the home folder
(Windows: below `%LOCALAPPDATA%`) is created owner-only, with mode `700` given
at creation rather than left to the umask (Windows: an owner-only ACL). An
existing folder on the way that is a symbolic link or a junction is refused,
and so is one that belongs to anybody but the user, root or (Windows) SYSTEM
and Administrators, or that (Linux, macOS) others may write, or a group other
than the user's private group, the home folder included; web mode then does not
start ("The folder … is not private"). The user's private group is the group
of the owner's name: Debian, Ubuntu and Fedora give each user one and the
umask `002`, so `~/.local` is often `775` there. This also refuses a dotfiles setup that links `~/.local/state` into
a synced folder. The last folder, `instances`, must belong to the user and is
made owner-only again at every start: mode `700`, or on Windows a protected
DACL (nothing inherited from above, now or later) with full access for the
user (and the owner the process gives its files, Administrators for an
elevated administrator) that every new file in it inherits, so a token file is
private from its first moment. It is set right after checking that `instances`
is still a real folder, and checked again afterwards (`SetNamedSecurityInfoW`
follows reparse points); a failure there, also while passing the entries on to
files already in it, means that the instance file is not written (below). A
starter changes nothing and refuses an `instances` folder that is not
owner-only; on Windows every entry counts there, also those that only apply to
new files, and reading counts too. Since an elevated run of the same user
creates `instances` and its files owned by Administrators, with an entry for
them, Administrators are accepted as owner and in that entry; a later normal
run applies its own DACL again instead of refusing the folder.

The file holds `key=value` lines:

```
proto=2
port=53124
token=<43 base64url characters>
hosts=127.0.0.1,::1
folder=<base64url of the UTF-8 bytes of the vault folder's real path>
```

`proto` names the hand-off protocol (`2`: the app is on `http://localhost` and
answers challenge v2 on every address of `hosts`, below). `hosts` is
`127.0.0.1,::1`, or `127.0.0.1` only on Linux without any IPv6 stack (section 10). It is written owner-only (`600`; on Windows a protected
owner-only DACL), atomically, and deleted when the app stops (compared and
deleted while the lock is still held, so it never deletes a newer instance's
file). Temporary files a crash left while writing it are deleted at the next
start. The instance holds `<id>.lock` for its whole life: it takes the lock, then writes the
file; when it stops it deletes the file and releases the lock. The lock is taken with a few
short retries, because a starter that looks at a lock takes a free one for a moment.
Lock files are empty and never deleted (below). A local file whose
lock is free is stale (a crash) and ignored. After writing its own file, the instance also scans
the instances folder: if another live instance serves the same folder under another id, it
deletes its own file, releases its lock and reports that Hatchlock is already running for the
folder. If the local instance folder cannot be used, the app runs without an instance file (a
second start then cannot hand off to it); a folder that is not private still stops web mode
(above).

A second start looks for a live instance in the local folder (the user's own, never synced):
the file of its folder's id if its lock is held, or else, scanning the folder, a live instance
whose `folder=` line names the same folder (an instance whose folder cannot be told is treated
as possibly this folder's; the same real path, or else `Files.isSameFile`: another spelling of it; the
path is compared first, since file ids are not stable on every network or FAT
volume and asking a share can block). A starter trusts the
file only if it is a regular file, opened
without following links, at most 4 KiB, owned by the user, and writable by
nobody else, and if it is still the same file (file key, times, size) after
reading and the open file's size matches the bytes read: on Linux and macOS
mode `600`; on Windows the owner is the user, the owner this process gives its
own files, or Administrators (a user who is not an administrator cannot assign
either, nor anybody else) and no entry of its ACL grants any right beyond
reading to anyone but the user, SYSTEM and Administrators.
The ACL is read with the Windows API (`GetNamedSecurityInfoW`), not through the
JDK's ACL view, which drops generic rights and entry types it does not know;
entries that only apply to children (`INHERIT_ONLY`) and deny entries are
skipped, any other entry type than a plain allow entry is a refusal, and every
right except reading counts as write, generic and unknown bits included. The
check fails closed; any failure of the native call counts as untrustworthy. An
untrustworthy file ends the start with "Hatchlock is running but cannot be
reached safely". Without these checks, anyone who could write a file there (another
account given access by mistake) could plant a file with their own port and token and
have a lookalike page opened.

Lines the starter does not know are ignored. A `proto` it does not know means
that a newer version runs: the start ends with "A newer Hatchlock is running;
update this one or quit the running one" and sends nothing to the port.
Whether an instance is newer is decided only from `proto` in the user's own
local file, never from what answers on the port. With a known protocol, after
a crash the lock is free, so whatever another local user may have bound to the
old port meanwhile gets nothing. Even then
the second start never sends the token: it sends a random nonce
(`POST /api/instance`) and expects `HMAC-SHA-256(token, nonce)` together with
the name of the open vault. Only then does it open the browser at the running
app and exit; closing the tab never locks the user out. The token
in the file gives no more than the address the browser was opened with, and
only the user can read it.

**Hand-off to `proto=2`.** A `proto=2` file needs `hosts=127.0.0.1,::1` or
`hosts=127.0.0.1`; any other `hosts` value, or none, makes the file invalid.
The starter sends **challenge v2** to every address listed,
`http://127.0.0.1:P` and `http://[::1]:P`: the answer must be
`HMAC-SHA-256(key = token, message = nonce || 0x00 || A)`, where `A` is the
fixed text of the address dialled, `127.0.0.1:P` or `[::1]:P` (`P` in
decimal). The server takes `A` from the listener that accepted the connection,
fixed when the listener is created, never from the `Host` header, and answers
the challenge only when `Host` is exactly that same literal. So a program
squatting one address cannot relay the nonce to the instance on the other and
pass the answer off as its own. Both answers must name the same vault. Then
`localhost` must resolve, through the system resolver, to `127.0.0.1` and
`::1` only; only then is `http://localhost:P/#token=…` opened. A
`hosts=127.0.0.1` file is accepted only if `[::1]:0` cannot be bound and
`/proc/net/if_inet6` is absent (Linux); otherwise someone else could take
`[::1]:P`, and the start says to restart Hatchlock. Any failed check opens
nothing ("Another program is listening on this app's address, or Hatchlock is
overloaded", or "localhost is not set up as expected"). The construction is
frozen by known-answer vectors (`challenge-v2-vectors.txt`, pinned by its hash
in `ChallengeV2VectorsTest`).

Between the last verified challenge and the browser loading the page there is
a short window (the starter exits, the system opens the redirect file, the
browser connects). If the instance quits within it and another program binds
its port at once (one of the two addresses is enough: the browser tries the
other one when the first refuses), the browser loads that program's page,
which can read the token from the address. The token is worthless by then (it
ends with the instance), but the page could ask for the master passphrase in
a tab that looks like Hatchlock's. This is accepted: it needs the instance to
quit at exactly that moment, and the user has just started Hatchlock and gets
a page that did not come from it; nothing narrows the window further without
the browser itself checking the server.

**Older instances (`proto=1`).** Versions before the move to `localhost`
listen on `127.0.0.1` only and answer `HMAC-SHA-256(token, nonce)`. A starter
challenges such an instance on `127.0.0.1:P` and, on success, opens its own
page `http://127.0.0.1:P/#token=…` as before; it says that an older Hatchlock
is running and that quitting it is needed to use this version. A failed check
(a wrong or missing proof, no answer) is the same alarm as under `proto=2`:
the instance's lock is held, so something else answers on its port. Starters of
those versions do not know `proto=2` and report "A newer Hatchlock is running".

Each reason listed in `ExplanationPage` for refusing a start or a hand-off is
printed and, unless `--no-browser` is given, also opened as a local page (a start
from the Dock or the Start menu has no terminal), through the same kind of private file as the app's
address: static text of the app with a link to the README's *Troubleshooting*,
no token, port or vault name. The page for a JVM whose
hardening was undone is another one (`WeakenedJvmPage`, 7.2): only a start from
the desktop opens it, and it names the settings and variables found.

If two starts race and the other one wins the instance lock, the
loser stops its own server again and hands off to the winner. Two starts for
the same vault meet even earlier, at the vault's own lock: the loser finds the
vault in use and waits briefly for the winner's instance file to hand off to
it; only if none appears (a `hatch` command holds the vault) does it say so.

Requests without the session token are cheap: a rejected one gets a constant
`403` with `Connection: close`, its body is never read. Requests without the
token pass a token bucket: one for rejected requests and one for static files
and the instance challenge (64 at once, 16 per second each), and one for the
page proof (64 at once, 32 per second). A static file that the browser says
another page is loading (`Sec-Fetch-Site: cross-site` or `same-site`, unless it
opens the app in a tab) is charged to the bucket of the rejected ones, so an
image or frame on a website that knows the port cannot use up the budget of the
app's own page load; pages that open the app in tabs again and again still can. Method and nonce of a page proof are
checked before its bucket: a request without a well-formed nonce is charged to
the bucket of the rejected ones. That is all another website can send to the page
proof: the nonce header needs a CORS preflight, which is refused. So a flood of wrong
tokens never blocks a page reload, a second start or an open tab, and a website
never uses up the budget an open tab depends on (it can still take connections
and memory, as any flood below). Beyond its bucket a
request gets a bodiless `429` with `Connection: close` and no work. (It must
be answered: an exchange closed without an answer closes its connection behind
the JDK server's back, which then counts it against its connection limit for
good.) Requests with the token have no rate limit, only a number of places: while
a long operation holds the vault, at most six of them run or wait, plus one lock
and one quit; any other gets the `429` at once. So one of the nine worker threads
is always left for the page proof and the static files, and the tab can tell a
busy app from one that is gone. But the tab asks
for a page proof before them, so a local process that floods the page proof
with well-formed nonces keeps the tab from sending anything, Lock and Quit
included, for as long as it goes on. The tab repeats a limited proof request
three times within two seconds and then says that nothing was done; the
auto-lock does not depend on the tab. That is availability only, like the
memory flood below.

The rate limit protects the user's own requests, not the memory. Under the
Epsilon GC every connection allocates memory for good, about 60 KiB in the
JDK HTTP server alone (its read and write buffers), before any of our code
runs and whether the request is answered, rejected or limited. A local
process that opens connections as fast as it can (a few thousand per second)
therefore reaches the memory budget (section 10) in well under a minute,
whatever the rate limit does; the limit only keeps each rejected request from
costing more than that. What it reaches is the clean stop: the vault locks,
the server shuts down, nothing leaks, and the user starts the app again. This
is an attack on availability only, by a process that runs as the user anyway.
A collecting GC would end it, and would give up the guarantee that every
secret exists exactly once; the JDK server's buffer sizes cannot be set.

Lock files are never deleted (they are empty and harmless; a stale one is
simply locked again): deleting a lock file while another process waits on it
would let two processes lock two different files of the same name. A process
also never opens a second descriptor of a lock file it holds: on Linux and
macOS closing *any* descriptor of a file drops the process's lock on it, and
on Windows the lock is mandatory, so a second handle could not even read it.
The lock files a process holds are remembered in memory, and a second attempt
from the same process is refused without touching the file. New lock files
are created with mode `600`.

The web app switches vaults in an order that never leaves the old one half
open:

1. Open the new file and take its lock. If that fails, nothing has changed.
2. Lock the old vault, which wipes its keys.
3. Release the old file.

A new vault writes nothing until it is created with a master passphrase. All
vaults share one Argon2id block pool, so switching does not cost memory under
the Epsilon GC.

**Managing vault files.**

* *Rename* holds the locks of the old and the new name while it moves the file
  (atomic move); the old name's lock file stays in the local folder. A vault open in another
  instance cannot be renamed. For the open vault, the new name is checked
  and its lock taken first; only if that works is the vault locked (its keys
  wiped), and it stays open under the new name. Its lock is never released
  in between, and a refused rename leaves it unlocked.
* *Delete* never destroys data: it takes the vault's lock and moves the file
  to `.trash/<name>-<UTC time>.db` (folder `700`). The open vault cannot be
  deleted.
  A merged conflict copy moves there under the same rules: with the lock of its own name
  (and of the vault it is under another name, by a link) and
  never with a hot journal next to it. The merge answers the file's SHA-256, read before it copied the
  file, and only a file that still has it is moved: a sync service may have replaced the copy since,
  with changes nobody merged. A replacement in the instant before the rename goes unnoticed; the file is
  then in `.trash/` (on the vault folder's file system, where the move is one rename).
* *Backup* writes `<name>-<UTC time>.db` (`600`) with SQLite's `VACUUM INTO`
  on a read-only connection. SQLite's own locking makes the copy consistent,
  so it works while the vault is open, and the copy contains no free pages
  with old data. A backup is a complete vault and opens with `--vault <file>`
  (any existing `.db` file is opened by its path, also when its name is no vault name;
  commands that need a vault name, the browser app among them, then refuse and point to
  `hatch vaults restore`), with the master passphrase and key file it had at that time. A
  copy that Hatchlock made — a file whose name is that of a backup or a vault in the trash
  (`<name>-<UTC time>[-k].db`, never a vault name), in any folder (also one the user chose for
  it), and every file in a folder named `.trash` (in any case) — is opened read-only (9.9). A
  live vault that merely lies in a folder called `backups` is an ordinary vault. The schema
  check (9.7) allows the statistics tables
  `sqlite_stat1` and `sqlite_stat4` that `ANALYZE` of outside tools may add; it runs on every
  unlock and in every write transaction.
* *Restore* (`hatch vaults restore <file> [<name>]`) takes a
  vault file from anywhere (a backup, a file from `.trash/`, a sync conflict
  copy) in as the vault `<name>` of the folder, as a copy: the file's format is
  read first through a read-only connection (a newer format is refused with
  the `TOO_NEW` message of 9.11, any other as "not a vault"); under the new
  name's lock, `VACUUM INTO` on a read-only connection writes an owner-only
  temporary file in the folder, which must pass `PRAGMA integrity_check`, have
  the same format, a schema with nothing but the vault tables and their
  primary-key indexes (no trigger, view or other table: a crafted file could
  otherwise run SQL when the vault is written) and readable vault metadata. It
  is then put in place as `<name>.db` with a hard link, which fails if the name
  exists (a rename would replace it on Linux and macOS); without hard links, a
  move that also refuses an existing name. An existing vault is never
  overwritten, and the source is never changed: its format is read from the
  header, and a source with a hot journal or in write-ahead-logging mode is
  refused, since SQLite would have to change it to read it. Every connection
  sets `trusted_schema = OFF`. Without a name, the file name is turned into one
  (`vault (conflicted copy 2026-12-24).db` → `vault-conflicted-copy-2026-12-24`); a copy's
  suffix is dropped first (`vault-20261206T101500Z.db` → `vault`), and if that vault exists the
  command asks for a name.
* *Possible sync conflict copies.* Sync services write copies such as
  `vault (conflicted copy 2026-12-24).db` (Dropbox), `vault 2.db` (iCloud
  Drive), `vault-LAPTOP.db` (OneDrive) or
  `vault.sync-conflict-20261224-101500-ABCDEFG.db` (Syncthing) when a vault
  changed on two computers at once. Their names are no vault names, so they are
  never vaults and edits in them are stranded. The vault list of the web app
  (*Manage vaults*) and `hatch vaults` name every other `.db` file of the folder
  (not hidden ones, not in subfolders) under "Possible sync conflict copies",
  with the vault whose name it starts with. Listing reads names only: nothing is
  opened (a cloud placeholder is not downloaded), changed or deleted. *Merge into
  <vault>* (web app, the open and unlocked vault; `POST /api/vault/merge` takes only
  a file of that list, by name) and `hatch vaults merge <file> <vault>` bring a
  copy's changes back (9.21); `hatch vaults restore` takes one in as a vault of
  its own. Limits: a copy whose name happens to be a
  valid vault name (OneDrive's `vault-laptop.db` from a computer named in lower
  case) is listed as a vault of its own, not as a copy; on a case-insensitive
  file system a file renamed by hand to `Vault.db` is listed as a copy, and
  `hatch vaults restore` without a name refuses it because its name turns into
  that of the existing vault (`vault`).
* A file with an unfinished transaction (a hot `-journal` next to it: one
  whose first byte is not zero) is not moved, because SQLite needs the
  journal to roll the transaction back. SQLite ignores an empty or zeroed
  journal, and so does this check. Opening the vault rolls a hot journal back,
  and every successful unlock ends with an empty write transaction
  (`BEGIN IMMEDIATE; COMMIT`), so a vault that was unlocked once can be moved.

### 9.5 Imported tokens and the keyring

The keyring holds the keys of tokens that `DK` does not derive. These are
imported tokens and, after a re-key (9.20), the tokens of the former data key.

A token imported into the vault, for example one made with `hatch token`, has
its own salt and parameters. Its password needs
`K = Argon2id(master, its salt, its parameters)` (section 2), which `DK`
cannot replace. The vault keeps nothing derived from the master, so `K` is
derived once, when the token is imported:

1. The import is given the master passphrase (and the key file, if the vault has one) as a
   re-entry (9.1): it must open the master slot to the data key the vault holds, so a
   mistyped master cannot put a wrong key into the vault.
2. It derives `K` and adds it to the **keyring**, a single record sealed under
   `RK` (aad `vault-keyring`). The keyring is binary, never a `String`:
   `(salt (32) || m (4) || t (1) || p (1) || K (64))*`, at most 160 keys.
   Imports stop at 159 keys of imported tokens (keys no entry needs any more
   are dropped first), so one place stays free for the former data key that
   a re-key adds, and a re-key keeps only the keys some token needs.
3. Further tokens with the same salt and parameters (one `hatch token` run)
   need no master any more.

The keyring is opened only for the moment a password is derived, and the
plaintext is wiped right after. Keys that no entry needs any more (entry
deleted, token dropped from the history) are removed in the same transaction.
The keyring is covered by the manifest (9.7), so an old keyring cannot be put
back.

### 9.6 Stored passwords

Not every password can be generated: existing accounts, CSV imports and
passwords set by someone else. A login is therefore either **generated**
(it has a token) or **stored** (it has a password chosen elsewhere). Entries of the other
kinds have no password (9.13); their hidden values are secret records of the same construction.

* Each stored password is its own record in the `secrets` table, sealed under
  `RK` with aad `<entry id>/secret/<secret id>`. The entry's JSON only holds
  the secret id; the password is never part of the JSON and never a `String`.
  Secret records are immutable: a changed value is a new record with a new id, and the old one
  is deleted in the same transaction. Every record is named by exactly one reference in the
  whole vault, which the unlock checks (9.7); the record itself is opened, and its aad and
  length checked, only when its value is used.
* It is encrypted from a `char[]` via an owned UTF-8 encoder and decrypted
  straight into a `char[]` with a strict decoder, only inside "show password"
  and "show previous password". The secret record stays encrypted in memory
  otherwise. Passwords have 1–4096 characters and must be valid UTF-16.
* History works across both kinds. Rotating a stored entry makes it a
  generated one, and the stored password becomes the most recent previous
  one. Replacing a stored password keeps the old one as well. At most 5
  previous passwords are kept, and the secret records of dropped ones are
  deleted in the same transaction.
* A batch import (CSV) writes all entries and secrets in one transaction: one
  invalid password and nothing is written. The error names the item by
  position and line, never by content. Duplicates (the same account: same
  site and username, or same username at the same web address, i.e. the host
  of the login's URL is an existing entry's site or URL host; trimmed,
  case-insensitive) are skipped or added in that same transaction. This is
  broader than the warning when an entry is added, which compares site and
  username only. The CSV
  importer cuts over-long fields with a warning per line, so an import never
  fails after an innocent preview because of a field.
* **Security difference.** A generated password exists nowhere but in the
  derivation. A stored password is a ciphertext in the vault file. Without a
  key file, a stolen file plus a guessed master reveals stored and generated
  passwords alike (9.8), so this adds no new kind of exposure. Unlike
  generated passwords, stored passwords are lost with the vault file, so keep
  backups.

### 9.7 Rollback and deletion

The record encryption binds each record to its aad, but on its own that would
not catch an attacker who writes an *older* valid record back, or deletes
rows. A **manifest** therefore authenticates the vault as a whole:

```
manifest = generation (uint64) || count of entries, secrets, slots, tombstones, attachments, chunks (uint32 each) ||
           SHA-512( "…/vault/manifest-7" || SHA-512(token salt || token parameters)
                    || SHA-512(keyring) || SHA-512(state)
                    || sorted (slot id || kind || SHA-512(params) || SHA-512(wrap) || SHA-512(meta))
                    || sorted (entry id || SHA-512(entry record))
                    || sorted (secret id || SHA-512(secret record))
                    || sorted (tombstone id || SHA-512(tombstone record))
                    || sorted (attachment id || SHA-512(header record))
                    || sorted (chunk id) )                                    96 bytes in all
```

It is sealed under `RK` (aad `vault-manifest`) and covers every record of the file
(docs/vault-format-7.md, section 18). Every write updates it in the same SQLite transaction.
Chunks are covered by their id only: their content is pinned by the SHA-512 in the attachment
header, which the manifest covers, and is checked when the file is downloaded (9.15), so an
unlock never reads attachment content.

**The schema.** On every unlock, in the same read transaction, and in every write transaction,
the schema must have nothing but the vault's tables and their primary-key indexes (and the
statistics tables that `ANALYZE` adds): a planted trigger, view or index refuses the vault
(`trusted_schema = OFF` stops functions in the schema, not triggers).

**Bounds before anything is read** (step 0 of 18.2). A crafted file could hold rows of any size
or number, and reading them would cost memory that the Epsilon GC never gives back (section 7).
So the unlock first checks in SQL that the `vault` table has its one row and that the manifest
record has exactly 193 bytes, opens it, and then, before it fetches any other value: that every
column has its storage class (`typeof`), that the ids of every table are distinct and have their
exact length, that each table has the number of rows the manifest states, and that the length of
every record is within the record limit (16 417 bytes sealed; chunks 16 097), slot parameters
within their kind's bounds. Only then are the rows read, in the same read transaction (the
master slot itself is read under the same bounds before Argon2id, and read again inside the
transaction).

On unlock it is verified against the rows read in that transaction, and the rows must match it
exactly; then every entry must decode by the reader rules of format 7 (9.13), every secret and
every attachment header must be named by exactly one reference, each header must open with the
aad of its entry, the chunk ids of each attachment must be exactly `0 … chunks − 1`, the
attachments together must stay within 32 MiB, no id may be both an entry and a tombstone, the
keyring must hold the key of every imported token, every slot meta and the state record must
open. Otherwise the unlock fails, the vault stays locked and every key is wiped. Tests cover
rolling back one record, deleting, inserting or swapping entries, stored passwords, tombstones,
headers and chunk rows, a row from another vault, an old keyring, a tampered manifest, rows
beyond the bounds, and for the slots and the state record: a removed, inserted, swapped,
rolled-back or edited slot (parameters, kind, id, meta), a slot or state record from another
vault and an old state record (`SlotTamperTest`, `Format7TamperTest`, `ManifestCoverageTest`).

Rolling back the **whole file** (records and manifest together) cannot be
detected without state stored outside the file, which is out of scope. Keep
backups where an attacker cannot replace them silently.

### 9.8 The deliberate offline oracle

Encrypted metadata means that a stolen database lets an attacker check guesses
of the master passphrase offline, because each guess either opens
the master slot or does not. This was a conscious decision: the alternative was a
readable list of accounts. Each guess costs one Argon2id run on 1 GiB, so
security rests on the strength of the master passphrase (section 6). It also
makes "wrong master" a clear error instead of a silently wrong vault.

Tokens alone (outside the vault, section 3) still give no oracle.

**With a key file (section 9.3) this oracle disappears**, because without the
key file the master slot cannot be checked. The other kinds of slot rest on 256-bit secrets
and give no oracle for the master: the recovery code (9.12, with Argon2id on top), and
passkeys and device keys (later versions).

### 9.9 Read-only vaults and copies

**Read-only.** A vault is unlocked **read-only** when

* the file is a copy that Hatchlock made (9.4: the name of a backup or of a vault in the trash, in
  any folder, or a file in `.trash/`); `hatch vaults restore` takes one in as a vault;
* the file or its folder cannot be written (a read-only medium or folder);
* this version does not understand every slot of the vault (a slot of a later version,
  docs/vault-format-7.md, section 19 rule 2).

Entries, passwords and the export then work, and every writing operation is refused
(`VaultReadOnlyException`, API `409 VAULT_READ_ONLY`, `hatch` exit code 4). The reason is known
before the unlock, since it depends only on the file, so the web app disables every writing action
from the start and `hatch` refuses a writing command before it asks for anything. Nothing is
written to the file, not even the journal settlement (9.4) on a read-only medium: such a vault is
opened only through read-only connections. A read-only vault is never purged (9.14) and cannot be
recovered (9.12).

**Copies after a change of the master.** A backup opens with the master passphrase, key file and
recovery code of its time and gives the same data key as the current vault. After a change of the
master or of the key file, after the recover flow and after a new recovery code (9.12), the web
app (*Security*, the end of the recover flow) and `hatch master` / `hatch keyfile on|off` /
`hatch recover` / `hatch recovery-code new` therefore list the copies of the vault that Hatchlock
knows, its backups in `backups/`, and offer to move them to `.trash/` (`--trash-backups` on the
command line; API `GET /api/vault/backups`, `POST /api/vault/backups/trash`, which accepts only
listed files). They say that this does not close a leak: other copies (sync history, backups
elsewhere) may exist, and only a new data key with new passwords (a re-key) does.

### 9.10 Export and import

Every export holds every entry that is not in the trash, with its **current** password
(generated ones derived) and its fields, in one of two contents:

* **Complete (recommended, the default of `hatch export` and the dialog):** Bitwarden's unencrypted
  JSON export (`importer/BitwardenJsonExport`), described below under "The complete export".
* **CSV:** Bitwarden's CSV format (`folder,favorite,type,name,notes,
  fields,reprompt,login_uri,login_username,login_password,login_totp`), so that
  1Password, Proton Pass and others read it; described under "What the CSV holds".

Each is written in one of two forms:

* **Encrypted (default):** encrypted with an export passphrase in the
  **age v1 file format** (`.json.age`, `.csv.age`).
* **Plain:** the file itself, for leaving Hatchlock.

Both need the master passphrase again: the browser sends it with the request as a
re-entry (`POST /api/export/…`; with the key file if the vault has one; checked with one
Argon2id run by opening the master slot, `VaultService.verifyReEntry`) and the command line
asks for it anyway. Someone at an unlocked, unattended
vault must not walk away with every password. The plain export also needs the
vault name typed. Files are written with mode `600` and never overwrite; the
browser builds its download from the response in a `Blob`.

**What the CSV holds.** Title (`name`), the first website (`login_uri`), username, notes and
the current password; `type` is `note` for a note and `login` for every other kind (Bitwarden's
CSV knows no other types), and an entry without a password has an empty `login_password`. For a
generated entry, `fields` holds one Bitwarden custom field, `hatchlock-token: spm1:…`, its token
(tokens are not secret, section 1); after it, every field of the entry as `label: value`, hidden
values and one-time code URIs included (the export asked for the master). A field that this line
format cannot carry intact (a line break, or `": "` in its value, where Bitwarden splits) goes to
the notes instead. Bitwarden keeps the fields as text fields; other managers ignore the
column. A value that cannot be opened (a damaged secret record) is left out and named; it never
stops the export. **Not** exported: previous passwords (Bitwarden's CSV has no place for them;
only its JSON export has a password history), further websites, tags, flags, attachments and
entries in the trash. Re-prompt entries need no second confirmation: the export's re-entry opens
them (9.13).

**The complete export.** `{"encrypted": false, "folders": [...], "items": [...]}` as Bitwarden writes
it: login → type 1 (username, every website in `login.uris`, the password, the previous passwords in
`passwordHistory`, the first one-time code in `login.totp`), note → 2, card → 3 and identity → 4 with the
values of their roles in Bitwarden's card and identity fields where these keep them exactly (a card expiry
`YYYY-MM`, a name that splits at its first space), other and kinds of later versions → 2 (secure note).
Every other field is a custom field: text and dates as text (type 0), hidden values and further one-time
codes as hidden (type 1). The first tag is the folder. Custom fields named `hatchlock-…` carry what
Bitwarden has no place for: `hatchlock-token` (as in the CSV), `hatchlock-tags`, `hatchlock-expires`,
`hatchlock-kind`, `hatchlock-urls` (websites of a non-login) and `hatchlock-fields`, a JSON array of the
kind, label, role and source of every field in its order. With it the import gives back the same entry:
kinds, fields (order, labels, kinds, roles, values), websites, notes, tags, favourite, expiry, re-prompt,
previous passwords (as saved ones) and, in the same vault, the token (tested for every kind and field
kind). The JSON is built in a wiping byte buffer with its own
escaping, so no password or hidden value becomes a `String`. Not in it: entries in the trash, values that
cannot be opened (named, as in the CSV), and in the plain form the attachments (below).

*Attachments.* The encrypted complete export (`/api/export/json-age`, `/api/export/selected`, `hatch export`
without `--plain`) carries the attachments of its entries in a top-level member of its own after `items`:
`"hatchlock-attachments": [{"item", "name", "size", "sha512", "data"}, …]`, the id of the item, the name, the
size, the SHA-512 of the content (128 lower-case hex digits, as the header's `digest` of format 7, 14.2) and the
content in standard base64 with padding. Decisions:

* *A separate member, not a field per item.* Bitwarden's importer reads `folders` and `items` and ignores other
  members, so the Bitwarden part of the file is untouched (a member `attachments` in an item would collide with
  Bitwarden's own attachment metadata of its ZIP export). It also lets the import keep the base64 out of the JSON
  tree: the tree is read with the member skipped by the parser (`SecretJson`), and a second, streaming pass
  (`importer/ExportAttachments`) finds each `data` string in the file's bytes and decodes only the attachments
  that will be imported, straight into one array of their size. The tree costs 16 bytes per byte of JSON (below);
  42.7 MiB of base64 in it would have cost about 700 MiB.
* *Encrypted only.* A plain file on disk with the content of attachments (scans of passports, keys) is what the
  vault exists to avoid; the plain export stays a file for leaving Hatchlock, and stays as it was. Without
  attachments the member is absent and the encrypted export is byte for byte the one of earlier versions, so old
  and new files import alike.
* *SHA-512 and size per attachment, checked on import.* age already authenticates the encrypted file; the digest
  catches a plain file that was damaged or edited, and binds `data` to `size`. The import decodes strictly
  (canonical base64, exactly `size` bytes; of the escapes only `\/`, which JSON writers may produce), compares the SHA-512
  in constant time, and checks the limits of format 7 before it decodes anything: 10 per entry, 1 MiB each, the
  room left in the vault (32 MiB with the trash; the attachments of a duplicate the import skips are not read and
  take none), a name the entry does not have yet. What fails is left out and named in the preview
  (`ITEM_ATTACHMENT_LEFT_OUT` with `problem`, `LOST_ATTACHMENT_FILES`; an `item` that is no item of the file:
  `ATTACHMENTS_WITHOUT_ITEM`), and its entry comes over without it. The rest are written in the import's one
  transaction (`importAll`), as for a 1PUX file.
* *Export, streamed.* Under the Epsilon GC every array allocated stays, so the encrypted complete export is never
  whole in memory, neither as JSON nor as age file. The entries are built first in the wiping buffer (at most 16 MiB
  for an import, usually kilobytes; their warnings and skipped values go into the HTTP headers, which precede the
  body). The attachments are then only listed: the exact length of the JSON follows from their sizes and names, the
  age header is made (one scrypt run), and with it the exact length of the file, which the response declares
  (`Content-Length`). Then the JSON is written through `AgeFile.Encryptor` (one plaintext and one sealed chunk of 64
  KiB, reused) into the response or, for `hatch export`, into the new file: each attachment is read into one reused
  buffer of at most 1 MiB (`VaultService.attachmentInto`: chunks and digest checked by the vault), its SHA-512 and
  base64 (48 KiB at a time) written, the buffer wiped. An attachment that turns out damaged while the body is being
  sent cannot be left out of a declared length: the response is cut off and the download fails (the vault names the
  attachment when it is downloaded on its own); `hatch export` leaves it out and names it. The last chunk is sealed
  only after the whole content was written: a write that fails half-way aborts the stream (`AgeFile.Stream.abort`:
  key, buffers and cipher state wiped, nothing sealed), so a failure never yields a shorter file that decrypts, and
  an encryptor opens one stream only (its file key and payload nonce are never used twice). The heap check before the
  first attachment asks for twice their size and 4 MiB (`EXPORT_BYTES_PER_ATTACHMENT_BYTE`, `EXPORT_BUFFER_BYTES`).
* *Import, streamed.* `POST /api/import/encrypted` reads its frame from the request stream: the passphrase into
  memory, the file straight into a temporary file only the owner can read (`rw-------`, ciphertext only, deleted
  when the request ends; a file a crash left behind is deleted by the next start, once it is an hour old, so that
  another instance's running import is not touched). An age file is opened once (`AgeFile.decryptor`: header, work factor, size, file key and
  header MAC) and decrypted twice as a stream (`ImportFile.Opened`): pass 1 keeps the content with the attachments
  replaced by `[]` (`ExportJsonStream.withoutAttachments`; a CSV as it is), which is parsed as before; pass 2 reads
  the attachments (`ExportJsonStream.attachments`) and decodes each one that will be imported straight into an
  array of its size. A preview keeps none: it checks each in one reused buffer of 1 MiB. Every chunk is verified
  before its plaintext is used, and nothing is written to the vault before both passes went through to the end of
  the file. Holding the decrypted file for the two passes would have cost its size; spilling plaintext to disk is
  never an option; one more scrypt run per pass is avoided by unwrapping the file key once. `hatch import` streams
  an age file the same way from where it lies. The other encrypted formats (Bitwarden, Proton Pass: at most 16 MiB,
  no attachments) are read from the temporary file and decrypted in memory as before; a plain JSON body is read
  whole (it is how a decrypted export would come, and the plain export has no attachments).
* *Writing the attachments.* `importAll` sealed each chunk and copied the manifest's sorted set of chunk ids for
  every chunk: with thousands of chunks that cost about 90 MiB per 32 MiB imported, and every upload paid its part.
  The chunks of an attachment are now added to the manifest at once (`Manifest.withChunks`).

*Memory with attachments*, measured as the bytes the working threads allocate (which the Epsilon heap keeps; the
tests assert budgets: `ImportMemoryTest` for the streams as `hatch` uses them, `CompleteExportApiTest` for the
request threads of the server), for a vault holding the full 32 MiB (32 files of 1 MiB, a 42 MiB age file):

| step | before streaming | streamed (`hatch`) | streamed (HTTP, server threads) |
|---|---|---|---|
| encrypted export | 156 MiB | 38 MiB | 38 MiB |
| preview of the import | 75 MiB (+ 84 MiB body and frame) | 2 MiB | 2 MiB |
| import | 198 MiB (+ 84 MiB body and frame) | 71 MiB | 71 MiB |

What remains is what cannot be streamed: the export allocates the sealed chunk records SQLite hands out (one array
per chunk, the driver has no way to read into a given array), the import the decoded attachments and their sealed
chunks, which `importAll` writes in one transaction. A full round of export, preview and import costs about 110 MiB
of the roughly 1.4 GiB above the Argon2id pool and below the memory budget of 85 %: about a dozen rounds per run of
the app before the heap checks refuse (`409 MEMORY_LOW`, nothing changed). Every step is guarded before it
allocates: the import (2 MiB of buffers, then the content without attachments as it grows, the parse at 16 bytes
per byte of entries, each attachment kept at its size, `importAll` at the attachments it seals) and the export.

*Size.* The import reads at most 16 MiB of entries (`BitwardenJson.MAX_OWN_EXPORT_BYTES`, as before) and 48 MiB
of the member `hatchlock-attachments` (`MAX_ATTACHMENTS_SECTION_BYTES`): 32 MiB of attachments are 42.7 MiB of
base64, the rest leaves room for the names, sizes and digests of thousands of small files. A file has at most
64 MiB, an age file 64 MiB + 128 KiB. The 16 MiB of 9.10 were raised only for this app's own export: ZIP archives
and OpenPGP messages (Proton Pass, 1PUX) keep 16 MiB, every other content 5 MiB. An export larger than the import
reads is named in its warnings (`EXPORT_TOO_LARGE_TO_IMPORT`).

*Bitwarden's limits.* Bitwarden's server refuses a whole import if one encrypted value is longer than it
takes (an EncString of 1 000 characters for a name, username, one-time code and card or identity value,
5 000 for a field value and a password, 10 000 for notes: about 695, 3 695 and 7 439 bytes of UTF-8). The
export therefore splits a longer field value into several custom fields ("label (2)" …) and moves notes over
7 439 bytes into such fields; `hatchlock-fields` records how many parts each has (and `"kind": "notes"` for
the notes), and `hatchlock-urls` and `hatchlock-fields` themselves are split into fields of the same name
that the import joins. A role value too long for Bitwarden's card or identity field becomes a custom field.
What cannot be split (a password, a previous password) is named in the export's warnings ("Bitwarden
refuses the whole file, Hatchlock imports it"; web: `X-Export-Warnings`). Tested with Cyrillic notes of
8 000 bytes, a CJK hidden value of 12 000 bytes, a secret note of 15 999 bytes, emoji, long websites and 40
long labels: every value fits Bitwarden's limits and the import gives back the same entries.

*Size.* Every import reads at most 5 MiB of content, except this app's complete export (recognised by its
field `hatchlock-kind` in the first 64 KiB), which a large vault can make larger: up to 16 MiB of entries (about
25 000 logins), plain or in an age file, and 48 MiB of attachments (below). A larger export is named in the export's warnings, with the advice to keep
a backup of the vault file instead.

**Import of a JSON export** (`importer/BitwardenJson`, entry point `importer/ImportFile`, which
recognises CSV, JSON, age and password-protected Bitwarden files by their content). Every Bitwarden item
type becomes a kind of format 7 (login; secure note; card and identity with roles; SSH key → other with
the private key hidden; bank account → other with the numbers hidden; driver's licence and passport →
identity with name, date of birth and document number in their roles; a login without a password →
other), custom fields keep their kind (boolean and
linked become text), `login.totp` is normalised as a one-time code field (an invalid one is left out with
a warning), folders and collections become tags, `passwordHistory` the previous passwords (the newest
five), `favorite` and `reprompt` are kept, and the `hatchlock-…` fields above are read. Values longer than
a field may hold are split into several hidden fields and long notes go into hidden fields (or the secret
body of a note), so nothing is cut. Every item is checked against the writer rules of format 7 as the vault
would write it (`ImportItem.check`: counts, lengths, roles, tags, the byte limit of an entry) and left out
with a warning if it breaks one, so that the one transaction of `importAll` never fails after the preview;
attachments, passkeys, items in the Bitwarden trash and unknown item types are named in the warnings. A
warning names an item by its position and title (without control or format characters, clipped to 60
characters) and never repeats another value of the file. The JSON is first read at its top level only
(`importer/TopLevel`: streaming, the items skipped by the parser), which refuses an encrypted file before
anything else is read; then by Jackson's streaming parser into a tree whose string values are owned
`char[]` (wiped after the import; Jackson's own buffers remain, like the HTTP server's, 7.3), with at most 8
levels of nesting (refused by Jackson before it reads deeper), one million values, no duplicate keys,
after the heap check (10) for the memory a parse costs, and again every 256 items.

*Memory of an import.* Under the Epsilon GC (section 7) every byte an import allocates stays on the heap,
so the import was measured and cut down. A realistic 5 MiB Bitwarden export of logins, previewed and then
imported into a new vault as the web app does it (two requests, the file parsed twice: no decrypted value
is kept on the server between them), now costs, measured with `-XX:+UseEpsilonGC -Xmx3g` (the
`main` of `ImportMemoryTest`, run on the test classpath):

| file | items | heap after the preview | after preview and import |
|---|---|---|---|
| pretty-printed, as Bitwarden writes it | 8 212 | +40 MiB | +148 MiB |
| without white space (the most items in 5 MiB) | 10 291 | +40 MiB | +160 MiB |

Before (the first version of this import, measured as allocated bytes per thread): 344 MiB for the preview
and 3.6 GiB for the import of the pretty-printed file. The import of 3.6 GiB was mostly the vault, also
for the CSV import: every entry of a transaction copied the manifest's map of entry hashes (quadratic in the
number of entries), and every JSON string was encoded one character at a time into a new array. Now a
transaction applies its entry and secret records to the manifest once (`Manifest.withRecords`), JSON is
written straight into one reused buffer (`EntryV2Codec.encode`, the same bytes as before, compared in the
tests), the writer rules skip serialising an entry that a cheap upper bound shows far below the limits
(`EntryV2Codec.upperBound`), a record is sealed with one reused HMAC per thread instead of three new ones,
and an item checked for the preview is not checked again. `ImportMemoryTest` asserts the budget (224 MiB
for preview and import together, measured as allocated bytes, which the Epsilon heap keeps; Linux needs
about 170 MiB, Windows about 15 % more) and that the heap check before a parse asks for at least what a
parse costs (16 bytes per byte of JSON).

**Password-protected Bitwarden exports** (`importer/BitwardenEncrypted`) are opened as Bitwarden's
open-source clients write them (`BaseVaultExportService.buildPasswordExport`,
`DefaultKeyGenerationService.deriveVaultExportKey`): the key is PBKDF2-HMAC-SHA-256 of the password with the
UTF-8 of the `salt` string (`kdfType` 0) or Argon2id with the SHA-256 of it (`kdfType` 1, `kdfMemory` in
MiB), stretched with HKDF-Expand-SHA-256 into an encryption key (`"enc"`) and a MAC key (`"mac"`);
`encKeyValidation_DO_NOT_EDIT` and `data` are EncStrings of type 2 (`2.iv|ciphertext|mac`, AES-256-CBC
with PKCS#7, HMAC-SHA-256 over IV and ciphertext). A malicious file must not make the app run an unbounded
KDF (concept entry-model-2, 11), so the order is: file size, the heap check, the top level read by
streaming (`TopLevel`: the large `data` string is not decoded, only its position in the file noted),
structure (both EncStrings well-formed from the file's bytes, IV 16 and MAC 32 bytes, whole blocks, at most
5 MiB of ciphertext), every KDF parameter bounded (PBKDF2 5 000 to 2 000 000 iterations; Argon2id 16 MiB
to 1 GiB, 2 to 10 iterations, parallelism 1 to 16), then the KDF (`crypto/ForeignKdf`: PBKDF2 on keyed SHA-256 states, two compressions per iteration;
Argon2id without associated data on the blocks of the shared pool, `KdfMemory`, under its lock and its
80 % heap check), then the MAC of the validation string (constant time; a mismatch is a wrong password),
then `data` decoded from the file's bytes (no `String`, no split, no re-encoding), its MAC (constant time),
and only then the decryption. Measured on a 6.6 MiB file: recognising it costs 12 KiB, a wrong password
48 KiB (the data is never decoded), the decryption 14 MiB (ciphertext and plaintext, about twice the
file). An account-restricted export (encrypted
with the Bitwarden account's key) is refused with the advice to export again. Tests: files built in the
test by an independent implementation (JCE PBKDF2, `javax.crypto` AES/CBC and HMAC, Bouncy Castle's
Argon2id used directly), a fixed vector of PBKDF2 and the stretched keys computed with Python's `hashlib`
and `hmac`, and Bitwarden's own fixture from its clients repository
(`src/test/resources/bitwarden/SOURCE.txt`), whose password is not published: it is checked for its
structure and for the refusal of a wrong password by the MAC.

**Import of the token.** A row's token is used only if this vault has its key
(its own token salt, or a key in the keyring, 9.5) **and** the token derives
exactly the password in the row (constant-time comparison); the entry is then
GENERATED with that token, otherwise STORED with the row's password. The
password in the file is therefore always what the entry gets, and a forged
token can at most produce a generated entry with the same password. In
practice this restores generated entries in the *same* vault (after deleting
entries, or from an older export); another vault has another random `DK`
(9.1), so there they become saved passwords. All of it happens in the one
transaction of `importAll` (9.6). The CSV import makes logins only: rows of another type and rows
without a password are skipped with a warning, custom fields other than the token are not read.
A one-time code column (`OTPAuth`, `totp`, `login_totp`) becomes a TOTP field of the login, normalised
as a typed code is (11.1 of the format: an `otpauth://totp/` URI, or a bare base32 key); a code
that is refused (HOTP, a key too short) or would make the entry too large is left out with a warning
that never names the value, and the login is imported without it. No import ever takes `ext` or `crit`
from a file, and every import gives new ids. The complete export brings back every entry with its
fields, and the encrypted one its attachments; still an export is no substitute for a vault backup (9.4):
it has no trash, no ids, no history of changes and no keyring.

**Why age.** A documented, versioned format with independent implementations
(the reference `age` in Go, `rage` in Rust, and others), so an export opens
without Hatchlock: `age -d file.csv.age > file.csv`. It needs only symmetric
primitives that Bouncy Castle already provides, and no own construction. The
file format is specified in C2SP (`age.md`, https://age-encryption.org/v1);
`app.hatchlock.age` implements its scrypt recipient only, from that text:

```
file key   = 16 random bytes (CSPRNG), new for every file
wrap key   = scrypt(P = passphrase, S = "age-encryption.org/v1/scrypt" || salt(16),
                    N = 2^20, r = 8, p = 1, dkLen = 32)
stanza     = "-> scrypt" base64(salt) "20", body = ChaCha20-Poly1305(wrap key, nonce 0^12, file key)
header MAC = HMAC-SHA-256(HKDF-SHA-256(ikm = file key, salt = "", info = "header"),
                          header up to and including "---")
payload    = nonce(16) || STREAM: chunks of 64 KiB, ChaCha20-Poly1305 under
             HKDF-SHA-256(ikm = file key, salt = nonce, info = "payload"),
             nonce = 11-byte big-endian counter || 0x01 for the last chunk, else 0x00
```

Parsing is strict, as the specification demands: LF line ends only, canonical
base64 without padding (non-canonical encodings are refused), body lines of
exactly 64 columns ended by a shorter one, the MAC line exactly `--- ` plus 43
characters, an scrypt stanza only as the single stanza, its salt exactly 16
bytes, its work factor `^[1-9][0-9]*$`, its body exactly 32 bytes before it is
decrypted (partitioning oracles). The payload must end with exactly one final
chunk, which is empty only if the whole content is; truncation, reordered,
modified, missing or extra chunks and trailing data are errors. Plaintext is
used only after the whole file verified; on any error every buffer is wiped
and nothing is imported. ASCII armor and recipients other than scrypt (X25519,
SSH, post-quantum) are refused with a clear message (`AGE_UNSUPPORTED`).

Tests: the official test vectors of the C2SP CCTV project (all `scrypt_*`
vectors with their passphrases, and the format-generic `stanza_*`, `hmac_*`
and `stream_*` vectors checked with the file key each vector states, 80
files, CC0/0BSD, see `src/test/resources/age/cctv/SOURCE.txt`), the test
vector of RFC 7914 and a comparison with Bouncy Castle's scrypt, round trips
across every chunk boundary, and tampering tests. The `age` tool itself was
not available on the development machine, so interoperability rests on the
official vectors (which the reference implementation is tested against) and
on a one-off check during development: an export of the packaged `hatch`,
decrypted by a separate implementation from the specification (OpenSSL's
scrypt, a ChaCha20-Poly1305 of its own, Python's HMAC), gave the plain export
byte for byte.

**Work factor.** Exports use `logN = 20`: scrypt needs `128 · r · N` = 1 GiB
of memory and about 1.4 s per guess on an Apple M-series machine, close to
the vault's Argon2id (1 GiB, about 1.5 s). The reference implementation
writes 18 by default and decrypts up to 22 (`maxWorkFactor: 22` in
`filippo.io/age`'s `scrypt.go`), so its default decryptor opens these files.
Decryption here accepts `10 ≤ logN ≤ 20`: below 10 nothing that age or
Hatchlock writes (the official test files use 10), above 20 the memory does
not fit: 2^21 needs 2 GiB, 2^22 4 GiB, next to the Argon2id memory, in a heap
of 3 GiB that never frees anything (Epsilon GC, section 7). Files made with
`age -p` at the default 18 import; files with 21 or 22 are refused with
`AGE_WORK_FACTOR_TOO_HIGH` and must be decrypted with `age -d`.

**Own scrypt, one memory pool with Argon2id.** Bouncy Castle's `SCrypt`
allocates its 1 GiB anew on every call; under the non-collecting Epsilon GC
every export or import would leave 1 GiB behind and the second one would
exhaust the heap (or trip the web server's memory budget, section 10).
`crypto/Scrypt` therefore implements RFC 7914 (PBKDF2-HMAC-SHA-256 with the
wipeable `Hmac`, ROMix and BlockMix with Bouncy Castle's Salsa20/8 core) on
memory it borrows from `crypto/KdfMemory`, the block pool of Argon2id. With
`r = 8` a scrypt block is `128 · r` = 1024 bytes, exactly an Argon2 block
(`long[128]`), so ROMix keeps block `i` in the `i`-th pooled Argon2 block (two
32-bit words per `long`). The array inside Bouncy Castle's block is private
and is reached by reflection; if a later version changed that, scrypt would
fall back to blocks of its own (same results, more memory), and
`KdfMemoryTest` fails so that it is noticed.

* **One run at a time.** Every Argon2id and scrypt run holds the pool's fair
  lock for its whole duration: unlock, master change, key file change, token
  import (Argon2id) and export or import of an encrypted file (scrypt) never
  use the memory at the same time; a second caller waits. Bouncy Castle
  clears each Argon2 block before it returns it to the pool; scrypt wipes the
  blocks it borrowed before it gives them back. Tests run both functions
  from several threads at once and check every result, and check that a run
  waits while another holds the memory.
* **Measured** under the app's JVM flags (Epsilon, `-Xmx3g`) with a real
  vault of 50 entries: 1143 MiB used after the first unlock (Argon2id,
  1 GiB), 1151 MiB after the first export at `logN = 20` (scrypt took no new
  block), then about 7 MiB more per round of unlock, import of the encrypted
  file and new export (two scrypt runs and one Argon2id run per round; the 7
  MiB are Bouncy Castle's per-run index array of Argon2id, 4 MiB, and the
  ordinary garbage of SQLite and the CSV), 1187 MiB after five rounds. That
  is 39 % of the heap, 1.4 GiB below the memory budget of 85 % (2611 MiB).
  Before this pool, scrypt had a pool of its own and the same sequence used
  2.2 GiB (71 %), leaving about 430 MiB.
* Before the pool grows for scrypt, the run checks that the heap stays below
  80 %, and otherwise fails with a message instead of an `OutOfMemoryError`.
  With the default parameters it never grows: Argon2id's 1 GiB already holds
  the 2^20 blocks of `logN = 20`.

**The export passphrase is not normalised.** age passes the passphrase's
bytes as typed (UTF-8) to scrypt; the master passphrase is normalised to NFC
(section 6). Normalising the export passphrase would make a file whose
passphrase contains a decomposed character unreadable for `age -d`, so it is
taken exactly as typed. Keyboards produce NFC anyway. It is a `char[]`, then
UTF-8 bytes in a `Secret`, never a `String` on the Java side; the wrap key,
file key, payload key, plaintext CSV and the scrypt memory are wiped after
use, and the ChaCha20-Poly1305 state that Bouncy Castle keeps is overwritten
by initialising it once more with a zero key. A new export passphrase needs
at least 12 characters (code points); the browser rates it with the same
bands and policy as a new master passphrase (6.2: Too weak below about 10^8
guesses is refused, Fair is accepted with a warning that names the export
file), and recommends, without
enforcing, a passphrase other than the master, since it may be shared or kept
with the file. Decryption accepts any passphrase, because a file made with
`age -p` may have a shorter one.

**Security of the encrypted file.** Whoever has the file can guess the export
passphrase offline at the cost of one scrypt run (1 GiB) per guess, the same
kind of oracle as a stolen vault without key file (9.8); a key file does not
protect an export. The file key has 128 bits (age's design): about 64 bits
against an idealised Grover search, below the 128 bits that every other
random key of Hatchlock keeps (section 4). Grover's search would have to run
HKDF-SHA-256, HMAC-SHA-256 or ChaCha20 sequentially about 2^64 times; this is
the same margin as AES-128, which NIST rates as its lowest post-quantum
category. The weaker link is the export passphrase. Keep exports short-lived
or in a safe place, like backups.

**Import.** The import dialog and `hatch import` (and `hatch import-csv`) recognise an age file by
its first line, ask for its passphrase, decrypt it in the backend and then run
the ordinary import of its content, CSV or JSON (preview, duplicates, one transaction). The browser
sends the passphrase and the file in one secret frame; preview and import
decrypt again (no decrypted CSV is kept between the two requests). A file has
at most 5 MiB of CSV, as for the CSV import, plus the age overhead.

### 9.11 Vaults of another format

This version reads and writes format 7 only (docs/vault-format-7.md, section 20). A file with a
lower `user_version` is not a vault of this version: it is refused as "not a vault", and nothing
is written to it. A vault file whose format is higher (8 or later) was created or updated by a
newer Hatchlock. It is a **vault state**, `TOO_NEW` (`VaultService.State`, `VaultFormat`), not an
error while opening it, so the web app still starts and `hatch` explains instead of failing:

* **Read only the version, before SQLite.** `VaultRepository` reads the
  database header directly from the file, opened for reading: the 16-byte
  magic `SQLite format 3\0`, `user_version` in bytes 60–63 (big-endian) and
  the write-ahead-logging flags in bytes 18 and 19. A newer format is
  `TOO_NEW` before any SQLite connection exists, so no connection can set
  `journal_mode`, roll a hot journal back or create `-wal` and `-shm` files
  (a hot journal and its database stay byte-identical; tests for both). A file
  in write-ahead-logging mode with a format this version reads is refused the
  same way, since no vault of this version uses it and its latest state could
  be in a `-wal` file the header does not show. The ordinary connection's
  version check still refuses a newer format as a second line.
* **Nothing is written.** In this state the vault can be neither created,
  unlocked nor changed (`VaultTooNewException`). Opening it creates no file in the vault
  folder (its lock is in the local folder, 9.4). A test asserts
  that the file stays byte-identical through every web app request and every
  `hatch` command (`TooNewVaultTest`, `TooNewCliTest`, `WebServerTest`).
* **The web app starts** and shows: the vault needs a newer Hatchlock (with the
  version if this build knows the format), nothing was changed, a link to the
  latest release. The vault menu stays usable for the other vaults. `GET
  /api/state` says `TOO_NEW`, every vault operation answers `409 VAULT_TOO_NEW`.
* **`hatch`** prints the same message on standard error before it asks for
  anything and exits with code 3 ([docs/cli.md](docs/cli.md#exit-codes), *Exit codes*).
* **Which version reads which format** is a table in the code
  (`VaultFormat.FIRST_VERSION`), which names the first Hatchlock version that reads each
  format. A released build keeps its table, so a format must never ship in a
  version below the one it names; a format the table does not know gets "install
  the latest Hatchlock". Not every change needs a new `user_version`: later versions may add
  entry kinds, field kinds, roles, state keys and keys of `ext` (9.13) without a new
  format, and a format 7 reader keeps what it does not know and makes an entry
  read-only where `crit` says it must understand it. A new `user_version` (format 8)
  is still needed for anything a format 7 reader could damage or refuses: a new
  table or record type, a changed construction (sealing, an aad, the manifest, a slot,
  the keyring, tokens), a new key outside `ext`, a changed reader rule
  (docs/vault-format-7.md, section 19).

Constraint for every later format: it keeps `journal_mode = DELETE`. This version refuses a
file in write-ahead-logging mode before it opens a connection (its latest state could be in a
`-wal` file), so a later format in WAL mode would be reported as damaged instead of as newer.

### 9.12 The recovery code

Every vault has exactly one recovery code (9.1, `SlotPolicy`): the only way back into the vault
when the master passphrase is forgotten. It does one thing: start the recover flow. It never
unlocks the vault for daily use and is never accepted as a re-entry (9.1), not even by a request
that carries it where a master is expected.

**The code** (`RecoveryCode`; docs/vault-format-7.md, 4.4.1):

```
secret = 32 random bytes (the DRBG of the vault)                     256 bits
check  = first 19 bits of SHA-256("spmr1" || secret)
code   = Crockford base32(secret || check)        275 bits = 55 characters, 11 groups of 5
text   = "spmr1:" || groups joined by "-"          e.g. spmr1:B5KBH-M7QDP-…-S6QB1
SK_R   = HKDF-Expand(Argon2id(P = secret, S = recovery salt, vault parameters),
                     "seed-perm-pw-mgr/v1/vault/slot/recovery", 64)
```

256 random bits keep 128 bits against Grover's search without relying on Argon2id; Argon2id
(1 GiB, the vault's parameters, stored in the slot) still guards a code that is partly exposed.
Typing is forgiving where it cannot be wrong: the prefix may be left out, case does not matter,
spaces and hyphens are ignored, `O` reads as `0`, `I` and `L` as `1`; `U` is not a character of
the code. The checksum is checked **before** Argon2id: a typo is reported at once, and on a
mismatch every single substitution (55 × 31) is tried; if the candidates that pass all lie in one
group, the message names it ("Check group 7"). Nothing is corrected silently. A random string
passes the checksum with probability 2⁻¹⁹ (tested on 2²³ samples) and then fails after one
Argon2id run as a wrong code. The file holds nothing about the code but its salt, parameters
and a sequence number (1 for the first code, one more for each new one), which the printed sheet
shows with the vault name and the date, so the user can tell which sheet is current.

**Creation with the vault.** A new vault is `{M, R}` from its first transaction (`create`): the
code is offered first (`offerRecoveryCode`, held by the vault until it is used, replaced by the
next offer or discarded on lock), shown with what it is for and how to keep it (print or paper,
offline; not a photo, a note app, a cloud document or an e-mail; what is lost without it), and
the vault is created only with the two randomly chosen groups the user types back (compared as
typed, with the aliases). Nothing is written before. `hatch init` does the same in a terminal;
without one it would have to print the code where it may end up in a log, so it creates nothing
unless `--print-recovery-code` is given (wrong usage, exit code 2), and then prints the code
alone on standard output and everything else (prompts, messages, what the code is for) on
standard error. The print view of the web app shows the sheet alone and warns that "Save as PDF"
would put the code on the disk.

**While a code is shown.** The vault holds keys or an offered code in every state but `LOCKED`
and `TOO_NEW`: unlocked, `RECOVERING`, and before a new
vault exists with a code offered for it. The idle lock and the lock on wake (section 10) lock it
in all of them; an offered code is then discarded and the user told to destroy the sheet, as it
opens nothing. So that the idle lock does not strike while someone writes the code down, the
screens that show a code send the keep-alive of the vault list on real activity in the tab (at
most one ping a minute, never from a hidden tab).

**The recover flow** (`startRecovery`, `finishRecovery`; web app: "Forgot your master
passphrase?" on the unlock screen; `hatch recover`). The code is read like a master (raw bytes
or `char[]`, no echo), its checksum checked, then the recovery slot opened with `SK_R` and the
vault verified exactly as on an unlock. The vault is then in the state **`RECOVERING`**: it
holds `DK`, but every operation except `finishRecovery` and lock is refused (`IllegalState`,
API `423 RECOVERING` for every other endpoint). A new recovery code is offered at once; the user
sets a new master (twice, the strength rules of section 6; on a key-file vault the key file is
kept by giving it, or removed by an explicit choice), writes down the new code and types two of
its groups. Only then does **one transaction** remove the old master and recovery slots and
write the new ones (new salts, sequence + 1); the vault is unlocked. Until that commit nothing
is written: cancelling, the idle lock, closing the tab or a failed confirmation leave the vault
byte-identical, and the old code and master keep working; the idle lock and the lock on wake
end the flow like any other unlocked state. Recovery always sets a new master in
this version ("no master" needs passkeys, which come later). A read-only vault cannot be
recovered (the flow ends with a write); it is refused before the code is used.

**A new code** (`hatch recovery-code new`, *Security → Create a new recovery code*) needs a
re-entry with the master (9.1), since someone at an unattended session must not replace it. It
is offered, shown and confirmed like the first one; the commit writes the new slot and removes
the old one in one transaction, and until then the old code stays valid. If that write fails,
the new code is discarded and the old one stays. The Security dialog and `hatch recovery-code`
show that a code exists, its number and when it was created, never the code.

**What a new code or a recovery does not do.** `DK` stays the same (9.1): copies of the file
made before still open with the old code and the old master. Both flows therefore end with the
list of copies Hatchlock knows and the offer to move them to the trash (9.9); a re-key, not a
new code, closes a leak for good (9.20).

### 9.13 Entries of format 7

An entry is one sealed JSON object, version 2 of the entry JSON (docs/vault-format-7.md,
section 9; the reasons in docs/concepts/entry-model-2.md). Every key is always present, an
unknown key refuses the vault, and everything a later version adds goes into `ext` (below), so
that a reader never has to guess what a key means.

* **Kinds** are templates of the user interface, not of the cryptography: `login` (username,
  websites, the password of 9.6 and its history), `note`, `card`, `identity` and `other`. Only a
  login has a password; the others keep their values in **fields** with a *role*
  (`card.number`, `card.cvv`, `id.birthdate`, …) that the interface uses to label and order
  them. A field is `text` (in the entry JSON), `hidden` (a secret record), `totp` (a secret
  record, below) or `date`; an entry has at most 50 fields, 20 websites, 20 tags and 10
  attachments. A secret note keeps its body in a hidden field with role `note.body` (up to
  16 000 bytes). A login never changes its kind; the other kinds may change among themselves,
  and their fields stay. The login API of the vault (`Entry`, `EntryDraft`) is a view of this
  JSON: a write through it changes only title, first website, username and notes and keeps
  everything else.
* **Secret values** (hidden fields, one-time code keys, secret notes) are secret records like the
  stored passwords (9.6): sealed under `RK` with the referring entry's id in the aad, immutable,
  each named by exactly one reference, opened only to show, copy or export the value or to compute
  a code, and never a `String` on the way (section 7). Unlike a password, a hidden value has no
  history: a changed value replaces its record.
* **`rev` and `updated`** change whenever the content of the entry changes (any key, a secret it
  refers to, an attachment added or removed; `rev` by exactly one); re-sealing the same content
  (a later re-key) changes neither. They are for the planned sync
  between devices, which must merge by id and revision.

**One-time codes** (`totp` fields; spec section 11). The secret record holds an
`otpauth://totp/` URI in a normalised form: the base32 key (16 to 128 characters, its unused
trailing bits zero), `SHA1`, `SHA256` or `SHA512`, 6 to 8 digits, a period of 15 to 300
seconds, label and issuer as text. Whatever is typed or pasted (a URI or a bare key) is normalised
when written: `hotp` and vendor schemes (Steam, an `encoder` parameter) are refused, a duplicate
parameter or a fragment refuses the URI, every other parameter (`image`, …) is dropped and never
fetched. The **code is computed in the backend** (RFC 6238 with the wipeable `Hmac` of section 7,
`otp/Totp`): the URI is parsed on its bytes (`otp/OtpUri`), never as a `String` or `URI`, and
only the digits and the seconds left leave the vault (`GET /api/entries/{id}/fields/{field}/code`,
`hatch totp`). The key passes through the page only when it is typed in or explicitly shown. A
stored value that breaks the reader rules is an error for that field (no code), never a damaged
vault. A one-time code in the same vault as its password turns two factors into one for anyone
who opens the vault; this is allowed, and [docs/cli.md](docs/cli.md) says so and how to keep the codes in a second
vault with its own master passphrase.

**The card number hint** (spec 9.3.1). A list should show "•••• 4242" without opening a secret
record for every card. A `hidden` field with role `card.number` therefore keeps the last four
digits of its value in the entry JSON (`hint`), which is sealed like the rest of the entry: it is
visible to whoever has the vault open, not to someone with the file. Four digits of a card number
are printed on receipts anyway; a user who wants none in the vault turns the vault setting
`cardNumberHint` (state record) off, which clears every hint in the same transaction (turning it
on fills them again from the values). Entries that cannot be changed (read-only, below, at the
largest `rev`, above the byte limit or with a damaged value) are skipped and named by title.

**Re-prompt** (`reprompt` flag; concept 4.2). An entry with the flag asks for the master
passphrase again, as a re-entry (9.1: one Argon2id run, compared in constant time), before its
password (current or previous), a hidden value, the key of a one-time code, a code or an
attachment is shown, copied, downloaded or exported, and before the flag is cleared, a
hidden field is turned into text or the kind is changed (`ReEntryRequiredException`, API `400
RE_ENTRY_REQUIRED`). A successful re-entry opens every entry with the flag for **two minutes** on
the wall clock (`VaultService.REPROMPT_WINDOW`), so that copying a card number and its CVV costs
one Argon2id run, not two; a clock set back closes the window, and any lock (the idle lock, the
lock on wake, *Lock*) ends it. `hatch` asks for the master once more within the command that
needs it. **Re-prompt is a guard of the user interface, not encryption:** the vault is open, `DK`
and `RK` are in memory either way, and the file is the same with or without the flag. It
protects against someone at an unattended, unlocked session, not against malware in the process
or anyone who knows the master. Downloading an attachment of such an entry needs the re-entry too.

**`ext` and `crit`** (spec sections 8.3 and 12). A new property of an entry needs no new
format. The entry, every field and every URL object have an `ext` object
for properties of later versions (attachment headers and tombstones too) and a `crit` list that
names the keys of the same object's `ext` that a reader must understand. A writer keeps every
`ext` exactly as read (the same keys in the same order, numbers with their literal text: `1e2`
stays `1e2`, so `JsonValue` keeps number literals instead of Jackson's tree), never adds or
removes a key it does not understand, and counts `ext` in the byte limit. A key not named in
`crit` is optional: an older writer keeps it while it changes the rest of the object. An entry
whose kind is unknown, or whose `crit` (or a field's or a URL object's) names a key the reader
does not understand, is **read-only** for that reader (`EntryReadOnlyException`): it is shown and
its values can be copied, but it is not edited, trashed, restored or purged, and its hint is not
changed; the rest of the vault stays writable. Format 7 defines one key of `ext`, `passwordSet`
(9.16), which is never named in `crit`, so for this version every entry with a non-empty `crit`
is read-only. Nothing inside `ext` refers to a
record, so every reader can check every reference. Fields of an unknown kind are kept unchanged,
with their secret records, and shown as "a field of a newer Hatchlock". This is the
critical-extension rule of X.509 (RFC 5280, 4.2) applied to entries.

### 9.14 Trash, purge and tombstones

*Move to trash* sets `trashed` to the current time (`rev` + 1); a trashed entry keeps its
secrets, attachments and history, but is not listed, searched or counted as a duplicate.
*Restore* sets it back. A trashed entry still counts everywhere else: references, the 32 MiB of
attachments, the manifest (spec section 13).

A **purge** removes an entry for good, in one transaction: the entry row, every secret record it
refers to, every attachment header and chunk of its attachments, the keyring keys that no
remaining token needs, and in its place a **tombstone**, a sealed record under the same id (aad
`tombstone/<id>`) with the time of the purge, the entry's last `rev` + 1 and an empty `ext`.
Nothing else of the entry remains, and an entry and a tombstone with the same id never exist
together (checked on unlock). Its `ext` holds the entry's `ext.sync` with one more edit of this
device (9.21), so that a merge knows which versions the purge had seen. Tombstones tell a merge
that an entry was deleted on purpose, so they are never removed in format 7 (about 150 bytes
each). `VaultService.delete` (`hatch rm`, `DELETE /api/entries/{id}`) is such a purge
at once (*delete for good*). An **interactive** unlock of a writable vault purges every entry
trashed more than 30 days before (wall clock; a clock set forward purges early, only what the
user deleted), all in one transaction; a non-interactive unlock never writes, and a read-only
vault is never purged. Entries that are read-only for this version (9.13) or at the largest
`rev` are skipped and stay in the trash; a failed purge changes nothing and never keeps the vault
from opening.

### 9.15 Attachments

Small files kept in the vault, sealed like everything else (spec section 14; concept section 7):

* **Records.** A header (name, size, number of chunks, `hex(SHA-512(content))`, time) sealed
  with aad `attachment/<entry id>/<attachment id>`, and the content cut into chunks of 16 000
  bytes, each a record with aad `chunk/<attachment id>/<n>/<chunks>`, so a chunk can be moved
  neither to another attachment nor to another position, and the count cannot be changed.
  Attachments are immutable: a changed file is a new attachment, and header and chunks are
  deleted together. The digest is over the plaintext, so a later re-key re-seals the chunks
  without changing the header.
* **Limits:** 1 MiB per file, 10 per entry, 32 MiB per vault (entries in the trash included).
  They are reader rules, checked on unlock (a crafted file with more is refused), not only checks
  of the upload. **Why so small:** under the Epsilon GC (section 7) memory is never given back,
  and every file that passes through the app costs about four times its size (the rows SQLite
  returns, the plaintext, the HTTP buffers) for the rest of the process. A larger store of files
  would need a collecting GC, which would give up the guarantee that every secret exists exactly
  once in memory. Hatchlock keeps a few small documents next to a login (recovery codes, a
  scanned card), not a file archive.
* **Heap check** (`vault/HeapCheck`): an upload or a download is refused before anything is read
  if the used heap plus four times the file's size would pass 80 % of the heap, below the 85 % at
  which the web app stops (section 10); the message says to restart Hatchlock. The upload has its
  own body limit (1 MiB + 4 KiB) instead of the general 64 KiB.
* **Verification on download, not on unlock.** The unlock reads only the headers and the chunk
  ids (9.7: the chunk ids of each attachment must be exactly `0 … chunks − 1`); reading every file
  on every unlock would cost memory and time for files nobody opens. Before a file is handed out,
  every chunk is read (its length checked in SQL before it is fetched), opened with its aad into
  one array of the file's size, the lengths must add up to the size, and the SHA-512 of the content
  is compared with the header's digest in constant time. Any failure refuses that download only
  ("this attachment is damaged", `AttachmentDamagedException`); nothing is handed out, and the
  rest of the vault stays usable. Since the manifest covers the header and the header pins the
  digest, a chunk replaced or rolled back in the file is found here.
* **Opaque content.** There is no media type: a download is always `application/octet-stream`
  with `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff`, never
  interpreted or rendered by the app; the name offered for saving has its control and format
  characters (bidirectional overrides) replaced by `_`. `hatch save` writes only to the path it is
  given, never overwrites, with mode `600`.

### 9.16 The password report

`hatch health` and *Check passwords* in the web app (`GET /api/health`) list the login passwords
outside the trash that are **weak**, **shared by several entries**, **not changed for over a
year** or, with a downloaded list, **leaked**. The report is computed when it
is asked for and never stored:

* **Strength.** A generated password has its exact strength (`PasswordPolicy.entropyBits`, at least
  64 bits by the policy rules), so it is never weak. A stored password gets an estimate
  (`health/StrengthEstimate`): the smallest of brute force over its character set, a match against
  the 10 000 most common passwords (Mark Burnett's public-domain list, the one zxcvbn uses), also
  in any case, with common letter substitutions and with trailing digits and symbols
  (`Summer2024!`), a repetition and a sequence. Below **60 bits** (about 10^18 guesses) it is
  weak: a leaked website hash of it falls to ordinary hardware. The estimate sees only the patterns
  it knows; it never calls a password strong that one of them makes weak.
* **Why not zxcvbn on the server.** zxcvbn's Java port works on `String`s and allocates heavily;
  under Epsilon GC every password would stay in the heap for the life of the process (section 7).
  The estimator here reads the `char[]` only, its two working copies are wiped, and the list is
  held as 64-bit hashes so that a lookup needs no `String`. The web app keeps zxcvbn-ts for the
  master passphrase, which the browser has anyway.
* **Reuse.** Every password is opened once, its UTF-8 is fed to the own `Hmac` (SHA-512) under a
  64-byte key drawn for this report only, and the first 16 bytes of the MAC are compared. Key,
  passwords, UTF-8 bytes and MACs are wiped or dropped right after; equal MACs mean equal
  passwords, and without the key they say nothing about any password.
* **What leaves the vault.** Titles, usernames, the rounded strength and group numbers, never a
  password or a MAC. Entries with the re-prompt flag are included: the report shows nothing that
  needs a re-entry. Nothing is written (tested: the vault file is byte for byte the same), and no
  part of it asks an online service (a Pwned Passwords file on a network drive: 6.2).
* **Leaked passwords, offline.** With a downloaded copy of Have I Been Pwned's Pwned Passwords
  (SHA-1, ordered by hash; `hatch health --breached <file>`, `POST /api/health`) every password is
  also looked up by its SHA-1 (`health/BreachList`): a binary search over byte positions in the file,
  two small reads per step (about thirty steps for the full list), so memory stays the same for any file
  size and nothing is loaded. When the file is opened, 64 lines spread over it must ascend (the version
  ordered by count is refused), and the first and the last hash must lie near the ends of the range of all
  hashes, as evenly spread values do: a gap of at least 50 average distances means that a part is missing, as after
  an interrupted download, and the file is refused instead of counting the missing passwords as not leaked.
  A gap in the middle is not found, nor anything in a file of at most 3150 bytes (some 70 lines). The SHA-1 and its hex are as sensitive as the password and are wiped
  before the lookup returns. The absolute path of the file last used (never anything about a password)
  is remembered in `settings/breach-file` beside `instances` and `locks`, by the rules of 9.4
  (`web/BreachFileStore`), because the browser's storage belongs to the app's address and the port changes
  at every start. It is handed out with the state, also before an unlock, and *Forget this file* deletes
  it. A damaged file, one others may write, or a network path counts as none. A running instance reads
  it once, so another one's change reaches it at its next start. No online lookup, not even the k-anonymity range API: a password manager
  that never uses the network needs no exception for it, and the prefix requests would still tell the
  service when the vault is checked and how many passwords it holds. Leaked passwords are reported
  even when strong and unshared, and come first.
* **Old passwords.** Each write that sets a password records when, in the entry's `ext`
  (`passwordSet`, docs/vault-format-7.md 12.1), with a short hash of the password reference it was
  written for, so that a time kept by a writer that does not know the key while it changed the
  password is recognised as stale. A password set more than **a year** ago is listed as old. A year, not 90 days: forced
  regular changes make people pick weaker, patterned passwords (NIST SP 800-63B no longer asks for
  them), so age is not a weakness by itself and the report says so; but a password older than a
  year predates that year's leaks and is worth a look. Entries written without the key (by such a
  writer, or by an import) have no known time and are not listed: `created` would claim an age
  nobody knows.
* **In the browser.** While the vault is unlocked, the findings per login (weak, shared, when the
  password was set, leaked) are kept in memory as flags only, for the browser bridge's candidates
  (9.18); nothing more of the report is kept, and nothing is written. A report without the file lists
  the passwords the user's last check with it found in this unlock (`breachedEarlier`).

### 9.17 Logins by origin

The browser extension of the concept docs/concepts/browser-extension.md (section 6) asks the app
for the logins of a page's origin through the bridge of 9.18, which uses this matcher in `vault/`.

* **Parsing.** The page's origin (`Origin`: `http` or `https`, host, port) and each stored website
  are parsed as the WHATWG URL Standard parses `http`/`https` URLs (`WebUrl`, `HostNames`): the
  host as the browser serialises it (IPv4 in any accepted form to dotted decimal, IPv6 compressed
  in brackets, domains in ASCII). A website without `://` before its first `/`, `?` or `#` has no
  scheme and is read as `https://` (`example.com:8443` is host and port). Paths, queries,
  fragments and userinfo play no part. Websites that do not parse or have another scheme
  (`android://`) match nothing. `Hosts.siteOf` (titles, import duplicates) is not used.
* **IDNA.** Domains go through UTS 46 with the URL Standard's switches: non-transitional,
  `CheckBidi` and `CheckJoiners` on, `CheckHyphens`, `UseSTD3ASCIIRules` and `VerifyDnsLength`
  off, with ICU4J (`IDNA.getUTS46Instance`), so `faß.de` is `xn--fa-hia.de` as in browsers
  (`java.net.IDN` is IDNA2003 and would give `fass.de`). ICU reports the hyphen and length errors
  regardless; exactly those six are ignored (`HostNames.IGNORED`), any other error makes the host
  invalid. ASCII hosts without an `xn--` label skip ICU (lower case only), as the standard allows.
  The shaded jar keeps only the ICU data files UTS 46 needs (pom.xml); `ShadedJarIT` checks the
  conversion in the jar itself.
* **Sites.** The registrable domain comes from a snapshot of the Public Suffix List in the jar
  (`vault/public_suffix_list.dat`, ICANN and PRIVATE sections, refreshed each release:
  docs/RELEASING.md), read once into one open-addressing table (`PublicSuffixList`, `HostTable`)
  that is looked up by string regions, without allocating. `alice.github.io` and `bob.github.io`
  are different sites; a trailing dot is part of the site.
* **Rules** (`HostIndex`, concept 6.3 and 6.5). Only logins outside the trash. The scheme and the
  port must fit first: an `https` page takes `https` websites, websites without a scheme and `http`
  websites (the upgrade), an `http` page only `http` websites and only the exact host; a website
  with a port needs the page on that port, one without needs the page scheme's default. Then: the
  same host is an `exact` match; no other match for IP addresses, `localhost` (and names below
  it), websites on a public suffix, websites with `ext.match = "host"` or an `http` page;
  otherwise the same registrable domain is a `site` match. `ext.match = "never"` and any value
  this version does not know match nothing. Each entry appears once with its best match, ordered
  exact before site, main website first, then favourites, then title, at most 50; a candidate
  carries the entry's id, the matched host and the kind, never the stored URL.
* **Memory.** `SqliteVault.hostIndex()` builds the index on its first call after an unlock or a
  change of entries and reuses it (about 1 KiB per website, entry objects included, allocated once).
  A lookup walks one bucket of exact hosts and one of registrable domains and allocates only its
  result: 88 to 192 bytes for zero or one candidate, about 2.2 KiB for 50, about 0.7 KiB when ICU
  converts the page's host, the same for a vault of 20 and of 40 000 websites
  (`HostIndexMemoryTest` fixes 4 KiB, and 8 KiB with ICU, per lookup).
* **Lookalikes** (`Lookalikes`, concept 6.4). A page that gets no candidate may imitate a saved site; the
  `candidates` answer then names that site's registrable domain and how strong the resemblance is
  (`lookalike`, docs/API.md), and the popup warns instead of saying "No logins". It never becomes a candidate.
  The saved registrable domains are those of every indexed website (`match: host` included; `never`, unknown
  rules, the trash, IP addresses, `localhost` and public suffixes not). Hosts are compared by their confusable
  skeleton (UTS 39, ICU4J's `SpoofChecker`; each A-label converted to Unicode on its own, so an error that ICU
  reports for another label, or one the URL Standard ignores, cannot keep a homograph in ASCII; `rn` folded back
  to `m`; a character whose skeleton is a dot keeps the labels in place). A page whose registrable domain is
  saved never gets one. "Labels" are those in front of the page's public suffix; the last is the registrable
  label. Each rule looks only at fixed places: (1) **strong** homograph: the registrable domain has the
  skeleton of a saved one (`paypa1.com`, `github.com` with a Cyrillic i); (2) **strong** embedded domain: the
  first or the second label and the following ones (up to 4 labels, the last whole or up to its first hyphen)
  are a saved domain (`github.com.evil.example`, `apple.github.com.evil.example`, `github.com-login.example`); (3) **strong** brand label: the first or
  second label, if not the registrable one, is a saved label of at least 5 characters
  (`paypal.secure-login.com`, `login.github.evil.com`); (4) **weak** other suffix: the registrable label is a
  saved label of at least 4 characters (`github.co`, `amazon.de` for `amazon.com`); (5) **weak** hyphen part:
  up to 4 hyphen parts from the start or from the end of the registrable label or of the first label are a saved
  label of at least 4 characters (`github-login.example`); (6) **weak** one edit: the registrable label is one
  substitution, insertion, deletion or neighbour transposition from a saved label of at least 6 characters.
  Rules 4 to 6 count as **strong** when the page has the saved label only through a confusable: rules 4 and 5
  when the saved label does not stand in the host as it is (`gmail-paypa1.com`), rule 6 when the edit is a
  digit for the letter it looks like (0 for o, 1 for l or i, 3 for e, 5 for s: `g1thub.com`). If several saved
  domains are found, the best one is named: strong before weak, then the rules in this order, then the
  shortest domain and ASCII order. So a common brand added to a phishing host does not hide the warning:
  `google.paypa1.com` still names `paypal.com`, `apple.github.com.evil.example` names `github.com`.
  **What a probe learns:** a compromised extension learns at most one saved domain per lookup, and only one
  that stands in these few places of the host it sent: a long host stuffed with brands
  (`github.com.paypal.com.chase.com.evil.example`, `x-paypal-chase-apple.example`) tests only its first two
  labels and the two ends of its labels. That is at most a few candidate domains per lookup, of which one is
  named, under the same 10 a minute and 200 per unlock as every lookup, and no more than a direct lookup of
  the domain itself would reveal (with titles and usernames). **Cost:** built with the host index, once per
  saved registrable domain: its skeleton and its label's skeleton (two `HostTable`s whose value is the first
  domain in that order), its ASCII label, and for rule 6 the 64-bit hashes of the label skeleton and of its
  one-character deletions, packed with the domain's index into one sorted `long[]` (symmetric deletion; a hit
  is verified with an exact one-edit check). About 0.8 KiB more per saved domain while building. A check
  computes one skeleton of the page's host and then about 20 table lookups at most, plus (label length + 1)
  binary searches for rule 6, whose walk through the index stops after 32 entries (the rest of so crowded a
  neighbourhood is not checked): no scan of the vault. It runs only when a lookup found nothing: 40 to 520
  bytes, about 1.9 KiB when ICU converts an A-label, the same for 20 and for 40 000 websites
  (`HostIndexMemoryTest`, same budgets as a lookup). The shaded jar keeps `confusables.cfu` for it and
  leaves out ICU's Bidi classes: `SpoofChecker` needs them only for `getBidiSkeleton`, which is never called,
  and they refer to `java.awt.font`, which would pull `java.desktop` into the runtime image. `ShadedJarIT`
  checks that jdeps finds no `java.desktop` and runs the check in a JVM limited to the image's modules
  (`LookalikeModuleCheck`).

### 9.18 The browser bridge

The app's side of the browser extension of docs/concepts/browser-extension.md (sections 3 to 5,
8): a socket, pairings, sessions and the requests a paired extension may make. The relay
`hatchlock-bridge` that the browser starts, the registration of the native messaging host and the
detached start of the app are section 9.19; the socket protocol is made for a relay that only
forwards bytes. docs/API.md ("Browser bridge", "Browsers") is the protocol.

**Socket** (`web/BridgeEndpoint`). A Unix domain socket `b<first 16 hex characters of the instance
id>.s` in the `instances` folder of 9.4 (19 bytes of name). If the path does not fit `sun_path`
(104 bytes with the terminating zero on macOS, 108 elsewhere), a private folder `hatchlock` in the
user's runtime folder: `XDG_RUNTIME_DIR` on Linux, the per-user temporary folder on macOS
(`java.io.tmpdir`, which the JDK takes from `confstr(_CS_DARWIN_USER_TEMP_DIR)`),
`%LOCALAPPDATA%\Temp` on Windows; never `/tmp`, `/var/tmp` or `/private/tmp`. That folder must
pass the rules of 9.4 (owner the user or root, writable by nobody else, no link), and `hatchlock`
is created owner-only and made so at every start. If nothing fits or is private, the app runs
without the bridge and the Browsers dialog says why. The endpoint starts only after the instance
file of 9.4 is published, i.e. while the instance holds `<id>.lock`: only then is a socket file of
that name deleted (left by a crash) and bound again. The socket file is made `600` (Windows: it
inherits the protected DACL of `instances`); where the JDK reports the peer of a connection
(`SO_PEERCRED`, Linux and macOS), a peer of another user is dropped. Once a minute the endpoint
checks that its socket path is still its own socket (same file key) and, if a cleaner of temporary
files removed it (or the fallback folder with it), places it again by the same rules, binds it and
reports the bridge as available again; a failed attempt reports it as stopped until the next check
succeeds. `<id>.bridge` beside `<id>.instance` (`proto=1`,
`socket=<base64url of the path>`), owner-only and written atomically, tells the relay where to
connect without the instance file and its session token; it is deleted at stop like the instance
file, and the socket file with it. At most 4 connections; a connection without a session or a
pending pairing that sent nothing for 30 seconds is closed, so idle connections cannot hold every
slot; `status` and `hello` are limited to 10 a second. Frames have a 4-byte length and up to 64 KiB
and are read and written through direct buffers of the endpoint that are wiped after every message.
The relay's first frame names the canonical caller `O`; the endpoint checks its syntax and hands
everything else to `bridge/BridgeService`, which decides.

**Pairings** (`bridge/PairingStore`, `web/PairingFolder`). One file per pairing in
`pairings/` beside `instances` and `locks`, created and checked by the rules of 9.4 and written
owner-only and atomically: `proto`, `id` (32 hex characters, so an id can never name another
file), `browser`, `caller`, the cleaned `label` (base64url), `created`, `lastUsed` (written at most
once a day) and `key` (`K_p`, 32 bytes of the DRBG, base64url). `K_p` is decoded from the file's
bytes into an owned array and encoded into the file's bytes; it is never a `String`, and every
buffer that held it is wiped (`PrivateFiles.readOwned` wipes its read buffer). A file that is not
trustworthy (9.4) or malformed is no pairing. Every file is written to a temporary file that is
synced to the disk (`force`) before the atomic move, so a crash leaves the old or the new content.
`<id>.day` counts the secrets released to the pairing on one calendar day as exactly
`date=YYYY-MM-DD` and `count=N` lines: only a missing file or a well-formed count of another day
means 0; anything else (empty, a line missing, a date that does not parse, garbage) counts as over
the cap, so nothing more is released that day without a click in the app. The count is read,
increased and written under the pairing's lock (`<id>.lock` in the same folder, an operating-system
lock through `VaultLock` that every instance honours), so two instances never lose an update; if
the write fails, the instance treats the pairing as over its cap until the day ends. Removing a
pairing and the daily `lastUsed` write take the same lock, and `lastUsed` is written only if the
file still exists with the same key, so a write can never bring back a pairing that another
instance removed. Nothing of a pairing
is written into a vault, so read-only vaults work and a vault switch keeps every pairing; every
instance of the user reads the same folder.

**Pairing** (`BridgeService.pairBegin`, `pairConfirm`). Needs an unlocked vault. The browser is one
of a fixed list; the label is cleaned (`Labels`: code points of the categories Cc, Cf, Zl, Zp,
unpaired surrogates, unassigned and private-use code points removed, stripped, at most 40, shown as
text). One pending pairing, bound to the connection that began it (another connection gets
`PAIRING_BUSY`, and `NO_PENDING_PAIRING` even with the right code), with a random 6-digit code
shown only in the app (`GET /api/state`), 2 minutes, 3 attempts compared in constant time, one
`pair.begin` per 30 seconds; it ends with its connection and with every lock. If no tab showed it
within 3 seconds, the app opens its own address in the browser. On success the answer carries
`pairingId` and `K_p` once, built in an owned array.

**Sessions** (`SessionKeys`, `SessionCipher`). `hello` names the pairing, the instance handle `I`
and the extension's nonce; the app refuses another `I` (`WRONG_INSTANCE`), a pairing it cannot
read or one of another caller (`UNPAIRED`), and a vault without browser access (`NO_ACCESS`).
`K_h` and `K_enc` come from HKDF-SHA-256 over `K_p` with both nonces as salt and `I` and `O` in the
info, on the wipeable `Hmac` of 7.2; the PRK and `K_h` are wiped at once, and the hello MAC over
the transcript proves to the extension that this program holds the pairing. Known-answer vectors
(`bridge-vectors.json`, the same file in the extension's repository, checked by both) fix the
construction, the message format and the rejections. Messages are AES-256-GCM on Bouncy Castle's engine (never JCE
`Cipher`, which copies keys) with `KeyParameter`, keyed once per session and re-initialised with a
null key per message, the nonce `dir || s`, and strict sequence numbers per direction: any failure
ends the session. At its end the key is wiped through `KeyParameter.getKey()`, the GHASH key `H`
is wiped in the cipher and in its multiplier together with the multiplier's table (Bouncy Castle has
no API for it: private fields reached by reflection, checked by `SessionKeysTest`, which fails if
they change), and the engine is keyed once more with zeros, which clears the AES key schedule
(Bouncy Castle 1.87 clears the old schedule on every init). A session belongs to its connection and
to the unlock it began in (`VaultService.unlockSerial`). Every lock or vault switch ends it at once:
the app checks the unlock after each of its own requests and once a second (`BridgeService.sweep`)
and ends and wipes the sessions of an earlier unlock; the extension learns it with its next request
(`LOCKED` or `OTHER_VAULT`).

**Requests.** Before every request: the auto-lock and lock-on-wake checks of section 10 (a bridge
request after the idle time finds the vault locked), the memory budget of section 10 and
`HeapCheck` with the per-request allocation budget below. Before every sealed request: the vault is
unlocked and in the same unlock, and the pairing's file still holds the session's `K_p` (constant
time), so *Remove* in any instance ends the sessions of all instances at their next request.
`candidates` matches the origin with the host index of 9.17 and answers title, username, matched
host, kind, re-prompt flag and whether there is a one-time code, with a random `ref` per session
and origin, as many candidates (best first) as fit one frame once sealed (`truncated` says that
some were left out; no answer is ever larger than a frame), and, only when there is none, at most one
`lookalike` domain (9.17); `secret` recomputes the match for the origin in the request and answers only if the
same entry matches the same way. A password comes from `VaultService.bridgePassword` as `char[]`, a
code from `bridgeCode` as digits (`Totp.digits`, never a `String`), and both go into a secret
frame in an owned array that is sealed and wiped. `copy` (and its earlier form `copyTotp`, a code)
hands the username, the password's `char[]` or the digits to the system clipboard as
`hatch totp --copy` does (`cli/BackgroundCopy`, cleared after 20 s if unchanged, on a daemon thread;
the clipboard tool reads the value from its standard input) and answers only what was copied and,
for a code, its period and the seconds left: the value never crosses the bridge. A copied password
or code is a secret of the limits below (budget, re-prompt grant, activity) exactly like a fill; a
copied username is a lookup, since it is listed anyway but each copy changes the clipboard. Every
copy is a notice and a line of *Browser activity*. A password or code of a `site` match needs the
popup's confirmation (`"confirmed": true`, else `CONFIRM_SITE`). The period comes from the same
decryption as the code (`VaultService.bridgeTotp`). Without a clipboard tool the answer is
`UNAVAILABLE` and nothing is counted; a tool that fails or hangs after it got the value is killed after
10 s (`destroyForcibly`), the clipboard is cleared as far as that still works, and the release is
counted (fail closed). The tools run by absolute path (`/usr/bin/pbcopy`, `%SystemRoot%\System32\clip.exe`
and the system PowerShell; on Linux the first of `/usr/bin`, `/bin`, `/usr/local/bin`), never from
`PATH`. Each copy registers its shutdown hook before its clearing thread starts; a lock or vault switch
(seen by the bridge within a second) interrupts every waiting clearer, which clears at once if the
clipboard is unchanged; a crash or SIGKILL leaves the value. The clipboard tool runs under the
bridge's lock, so a hanging tool holds other bridge requests for up to 10 s (accepted: it bounds
itself and fails closed).

**Limits** (`BridgeService`): one secret a second; 20 per unlock (all pairings), then each further
one needs *Allow once* in the app; 60 per pairing and calendar day across unlocks and instances;
lookups 10 a minute and 200 per unlock, then *Allow 200 more lookups*. A lookup is never activity;
a released secret is activity only within the per-unlock budget, so an extension cannot keep the
vault unlocked. *Allow once* is accepted by the server only a second after the request was first
shown in a state answer, and the UI enables it only after a second with the tab focused.

**Re-prompt.** The bridge ignores the app's re-prompt window (an export's re-entry does not open
re-prompt entries to browsers): `bridgePassword` and `bridgeCode` refuse a flagged entry unless the
bridge holds a grant. A grant comes from a re-entry in the app for one waiting request (one
Argon2id run, `POST /api/browsers/confirmations/{id}/reprompt`): this entry, this pairing, this
origin, 2 minutes, one fill (the password, and the code within the same minute), ended by any lock.

**Writes** (concept 9; docs/API.md "Saving and generating"). `save` and `generate` only on a click in
the extension's popup, in two steps: a proposal that names the target (shown in the popup) and
`write.confirm`, which checks everything again and writes. The typed password of `save` travels in a
request frame (a JSON head and the password's UTF-8 bytes), decoded strictly into an owned `char[]`
held only in the session's one proposal (2 minutes, wiped when it is written, replaced, cancelled or
expired, and with the session); a password never becomes a `String`. A write reaches only a login of
the page's origin with an **exact** match of 9.17 and the same username, else it creates a new login
whose title and website come from the origin the extension took from the tabs API and the probe;
new logins only for `https` pages, none for a strong lookalike, none into a re-prompt or (for a typed
password) a generated login, none into a read-only vault or one with "No browser access". Values from
the page are plain text: lengths, no control, format, private-use or unassigned characters and no
`{NAME}` / `{NAME:` placeholders (the KeePassXC 2.8.0 lesson: inert in every tool an export reaches).
`generate` writes the login (a token with the requested policy, or a passphrase stored) **before** its
password is answered for one fill; an update rotates (the old password becomes previous password 1,
as `setStoredPassword` does for a saved one). The pairing needs the scope "may save logins"
(`write=1` in its file, off by default, granted only in the app: *Allow saving logins* on the request a
first write raises, once per unlock, or the switch under *Browsers*). Limits of their own: one write
every 2 seconds, 10 per unlock, 30 per pairing and day (`<id>.writes`, as `.day`, fail closed), then
*Allow once* per write; proposals count as lookups; a generated password also counts as a secret;
`HeapCheck` before each write with 1 MiB plus 4 KiB per indexed website, since the host index is built again after a change and the write does it (measured: about 3.8 MB for a write in a vault of 2 060 logins, against a budget of 9.5 MB; a proposal about 16 KiB). With 10 writes per unlock (more only with a click each), writes add at most about 40 MB in such a vault. An unchanged password is not written, but the browser is answered `updated` and it counts as a write
and as the login's replacement of the day (the app's notice says `unchanged`), so the bridge is no
equality oracle. A login's password is replaced through the bridge at most once per calendar day
(`pairings/replaced`: the date and the entry ids, under its lock; an untrusted record becomes "every
login replaced today", so it fails closed for the day and heals the next, as the day counts do) and never when its
history is full (a replacement would drop the oldest previous password); either needs *Allow once*
naming the login, so a compromised extension cannot flush a login's history. At `write.confirm` the
target is checked again (same login, no re-prompt, still stored for a typed password or a
passphrase), and an allowance (bound to pairing, origin, login, save or generate, create or update)
is used up only after every check and the heap check passed. Every write is a notice and a line of
*Browser activity*.

**Choosing a login in the app** (concept 5.6; docs/API.md "Choosing a login in the app"). `pick` carries
only the page's origin (any other field: `BAD_REQUEST`) and is answered only `pick.pending`: the app opens
its UI (throttled as `open`) and shows a picker (`pick` in `GET /api/state`), and the search runs there, over
the UI's own list of logins; no query or result crosses the bridge. One picker at a time (`PICK_BUSY`); per
pairing one every 10 seconds, set before the other checks, and after a picker without a choice 1 minute,
doubling up to 16, until a choice; each `pick` is a lookup of the lookup budget; none on a strong lookalike (a
bare `LOOKALIKE`). It closes after 2 minutes, with its session, when browser access is turned off and at every
lock. The choice (`POST /api/browsers/picks/{id}/choose`, accepted a second after the picker was first shown,
as *Allow once*) is a grant in memory bound to the session object (and so to pairing, connection and unlock),
the origin and one login out of the trash; the `Ref` it hands out is marked `picked`. That session's
`candidates` of that origin list it first as `match: "picked"`, and its `ref` passes the ordinary `secret` path
(re-prompt, budgets, notices) for the username while it lasts and one password and one code: 5 minutes, then 1
minute from the first fill; a new choice, the session's end and every lock end it. *Add this website to the
entry* is off by default and an ordinary `editEntry` in the app before the grant (skipped if a website of the
login has that origin already); for a page whose site (`Origin.site()`, the registrable domain) is none of the
login's, it needs the user's second confirmation (`otherSite`), checked by the server. It is the user's own edit,
not the pairing's write, so it needs no write scope, and a read-only vault refuses it with nothing granted; the
login is then an ordinary `exact` match of the page. An added website is a notice; choices, added websites and
pickers without a choice are lines of *Browser activity*.

**The password check beside a candidate** (docs/API.md `health`, `health.show`). Each candidate of
`candidates` may carry the findings of the password report of 9.16 as flags: `weak`, `reused`, `old` and
`breached`; never the password, a hash, the strength in bits or how many entries share it
(`vault/HealthFlag`). After every unlock and change of entries the vault runs the report on a thread of its
own (`hatchlock-health`, one for the process; `SqliteVault.computePendingHealth`), as the user's *Check
passwords* does (every password opened in memory, compared through a key that exists only for that pass,
wiped after), and keeps only a map from entry id to a 2-bit mask (`weak`, `reused`) and when each password was
set, so that `old` is decided at each lookup; the user's own check renews them too. A lookup
(`SqliteVault.bridgeHealth`) takes the last ready flags, none for an entry changed since, and never runs or
waits for a pass (the pass holds the vault's lock like any vault operation, about 30 ms for 2 000 logins);
it costs a map access per candidate, and `health` is written from 16 prepared strings
(`BridgeService.HEALTH_RAW`). The bridge's `reused` counts only logins it may flag: out of the trash, without
re-prompt, and whose password the bridge did not set since the user's last check (`markBridgeWritten`, for
every `save` and `generate` whether the password changed or not); those carry no flag at all until that
check. So a compromised extension cannot save a guessed password and read from the next lookups whether
another login has it; after the user's check, a saved guess counts as any password (row 33 of the concept's
attacker review). `breached` is never looked up by the bridge: the ids that the user's last check *with* a
Pwned Passwords file found are kept for the unlock, and an id is dropped when its entry is removed or its
password changes (another secret record or token), so a new password is not called leaked and a leaked one is
not called safe because the dialog's next check ran without the file; that check lists them as
`breachedEarlier`, so the report opened from the popup says the same. Under the Epsilon GC a pass is not free
(about 5 KB per login, more for long passwords and tokens of other vaults, `vault/BridgeHealthTest`): each
pass reserves 6 KiB per entry plus 16 bytes per byte of its sealed password and 8 per byte of the keyring for
a token of another vault (`healthPassCost`; measured 10.5 MB for 2 000 short passwords against a reserve of
15.8 MB, 19.2 MB for 200 passwords of 4 096 characters and 400 tokens of 40 other vaults against 30.5 MB),
with the heap check of section 10, and all passes of an unlock together at most 64 MiB (4 passes over 2 000
logins); beyond that, or without room in the heap, the answer says `healthUnavailable` and carries no flags
until the user's own check or the next unlock. `GET` and `POST /api/health` reserve the same before their
report (`MEMORY_LOW`). A login with the re-prompt flag never carries flags: what the check says about it is
derived from the password that the browser may only use after the master password was entered again in the
app (5.4 of the concept). "No browser access" refuses the request as every other. `health.show` (type, `ref`
and the origin, nothing else) opens the app's UI as `open` does at the password check of the ref's login
(`healthFocus` in `GET /api/state`, 1 minute, ended by the UI's `…/health/{id}/shown`, its session, turning
off browser access and every lock or vault switch); the ref is checked as for `secret` (this session and
origin, the same match still, or the picked login while its choice lasts) and must list findings (else
`NOT_FOUND`, so never for a re-prompt login); it is throttled with `open` and `pick` (once in 10 s,
`RATE_LIMITED` and nothing set) and counts as a lookup; the answer is a bare `ok`. The UI opens the check only
if no other dialog is open, else it shows a notice.

**Cards and identities** (concept 5.7; docs/API.md "Cards and identities"). `items` (type, the origin and
`kinds`: `card`, `identity` or both, nothing else) lists at most 10 cards and 10 identities outside the trash,
favourites first, then by title (`SqliteVault.bridgeItems`, `vault/BridgeItem`): a card's title, re-prompt flag,
brand (at most 40 characters) and the card number hint of 9.3.1 of the format (empty while the vault's hint is
off), an identity's title and flag; never a field's value. A card for an `http` page is refused (`NOT_SECURE`),
both kinds on a page that imitates a saved site (a strong lookalike, `LOOKALIKE`); one `items` is one lookup.
Its refs are kept beside the logins' refs of the same origin (a lookup of either kind replaces only its own).
`values` (type, `ref`, the origin and `parts`, at most 18 distinct autocomplete tokens of the ref's kind) checks
the ref as `secret` does (this session and origin, an item of the same kind still outside the trash) and the
page's rules again, then opens only the roles the parts need (`SqliteVault.bridgeFields`, `vault/BridgeFields`:
text and date values as they are, hidden ones into owned arrays) and computes the parts (`bridge/FormParts`):
the card number's ASCII digits and the security code in `char[]`; the expiry as `YYYY-MM`, `MM` or `YYYY`; names
split at the last space only when they have two words; an address split into street lines, postal code, city,
region and country only when a postal line is recognised ("8001 Zürich", "D-10115 Berlin", "Springfield, IL
62701") after a street line, else none of its parts. `card.pin` and `id.document` are no part. A value over 500
characters is left out. The answer is one secret frame (`valuesFrame`) whose `what` is the kind and whose value
lists the parts as length-prefixed name and UTF-8 value, built in one owned array with every UTF-8 copy wiped;
none of the parts asked for: `NO_VALUE`, nothing released, but a lookup and the second's secret (no free oracle).
A `values` is one secret of the budgets above (one a second, 20 per unlock, 60 a day, *Allow once* beyond), a
notice and a line of *Browser activity* (`card`, `identity`). Every card's `values` needs an allowance of its own
(the confirmation `secret`/`card` with `reason` `card`, naming the card and the page; *Allow once* is for this card,
pairing and origin, one fill within 2 minutes), whatever the card's flags and the budgets say; a card with the
re-prompt flag needs the grant of 5.4 instead (one fill), which is its confirmation. New cards (web UI) and imported
ones (Bitwarden, Proton Pass, 1Password) get the re-prompt flag. An identity's `values` needs the pairing's scope
"may fill identities" (`identities=1` in its file, `PairingStore.setIdentities`), off by default and asked once
per unlock like the write scope (`Kind.IDENTITY_SCOPE`, `NO_IDENTITIES`); an identity with the re-prompt flag
needs the grant as well. `items` filters and orders the entries before it builds the first 11
(`bridgeItems(kind, limit)`); `BridgeAllocationTest` measures the largest `items` (about 80 KB) and `values` with
all 18 parts at their longest (about 120 KB) against the request budget.

**Visibility.** Every released secret becomes a notice in `GET /api/state` until the user marks it
as seen, across locks, in memory until the app quits (shown only while unlocked); *Browser
activity* keeps the last 100 in memory. No log file is written.

**Per vault.** The vault setting `browserAccess` (state record, docs/vault-format-7.md section 16,
absent = on) turns the bridge off for one vault: `NO_ACCESS` for every request and every pairing.

**Memory.** Measured with the thread's allocated bytes around one request (`BridgeAllocationTest`,
a vault of 2 060 logins): about 13 KiB for a lookup with one candidate, about 110 KiB for one with
50 (each with the flags of the password check), about 14 KiB for a secret, and about 210 KiB for the
largest lookup, an answer of one whole frame (titles and usernames of 200 characters in 3-byte UTF-8, the
longest host). An answer is written once into an array of its exact length (its size measured first, written
nowhere), and its base64 straight into the envelope, so plaintext, ciphertext and envelope exist once each. The
budget is 256 KiB per request (32 KiB for a secret in the test); with the per-unlock limits, the 200 lookups of
an unlock allocate about 42 MiB at most, plus the passes of the password check (at most 64 MiB, above). The
JDK's own socket buffers are not counted; the endpoint's direct buffers are allocated once per connection.

**What remains.** The pairing code is an owned `char[]` (six digits computed from one random number,
never formatted into a `String`), wiped when the pairing is confirmed, fails three times, expires (within
the sweep of every second), is cancelled, replaced, or its connection or the unlock ends; the state
answer carries a copy written straight from the array into the JSON body (`JsonGenerator.writeString(char[])`)
and wiped after sending, and the body bytes are wiped as every API body is. The code the extension
types arrives in its JSON request and is compared in constant time. Usernames, titles and hosts are `String`s as everywhere in the app. The session's `K_p` copy
and `K_enc` live in owned arrays until the session ends (at the latest a second after a lock). The
GHASH wipe depends on Bouncy Castle's private fields; a change there fails a test rather than
leaving `H` silently. The relay, the extension's
storage and the browser's memory are outside this process (concept 8, 12).

### 9.19 The relay and the host registration

The other half of the transport of docs/concepts/browser-extension.md (sections 3.2, 3.3, 10.2;
review findings R2, R10, N1, N4, N6): the program the browser starts, how the browser learns where it
is, and why it may run it.

**Relay** (`bridge/relay/Relay`, launcher `hatchlock-bridge`). A third jpackage launcher of the same
jar with its own main class and JVM options (`Relay.JVM_FLAGS`: serial collector, client compiler
only, 64 MiB heap, no attach, no core dump, no fatal-error report (`-XX:+SuppressFatalErrorMessage`:
neither the `hs_err_pid*.log` with registers and stack of a process that may just hold `K_p` nor its
banner, which would go to standard output), no performance-data file, and the JVM's own output and
log on standard error (`-XX:+DisplayVMOutputToStderr`, `-Xlog:all=warning:stderr`), since standard
output is the browser's pipe; packaging/Package.java reads them from the jar). It is not hardened like the app (7.2): it holds no key and no vault, and the only secret it
ever carries in clear is `K_p` in the one `paired` answer; like the app it turns core dumps off for
itself at start (`CoreDumps`, 7.2), a failure as one line on standard error. Steps:

0. The JVM options in effect (`JvmOptions`, 7.2) against `Relay.JVM_FLAGS`, before anything else: a
   flag undone or code loaded (typically by `_JAVA_OPTIONS` or `JAVA_TOOL_OPTIONS` in the browser's
   environment) ends it with one line on standard error, naming the settings and the variables set but
   no value, and exit code 4, nothing sent. The extension sees a host that exited before any answer
   (`HOST_EXITED`) and shows "The connection to Hatchlock stopped." with a list of likely causes,
   Java option variables in the browser's environment among them; the exact cause is in the browser's
   log of native hosts.
1. The canonical caller `O` from the browser's arguments (`chrome-extension://<id>/`, Firefox's
   manifest path and add-on id); any other form ends it with exit code 2.
2. Started from an installation, the installation check below on itself; if it fails, a line on
   standard error and exit code 1, nothing sent.
3. One relay per browser profile: the extension keeps one native port open and attaches every
   instance on it (protocol 2, docs/API.md "The relay"). The relay answers `status`, `open`,
   `attach` and `detach` itself, one by one on a worker thread, reading them with a strict reader of
   flat JSON objects (`FlatJson`) so that no JSON library is loaded; each must carry `"proto":2`,
   else `PROTO_MISMATCH`. A slow request delays only later requests of its own kind, never an
   instance message, which the reading thread forwards at once. `status` asks every instance at
   once (a virtual thread each) and answers within 4 seconds, an instance that has not answered by
   then being `UNAVAILABLE`, well within the extension's 15 seconds; and in the extension a request
   of the relay's own that times out fails alone, keeping its place for its late answer. The reader
   never waits for the worker: past 16 waiting requests each further one gets `BUSY` in its turn,
   and past 256 of those the relay ends.
4. `web/BridgeDirectory` finds the live instances: `<id>.bridge` files in the instances folder
   (checked with `InstanceDirectory.existing`, which never creates or repairs anything) whose
   `<id>.lock` is held; each file must pass `PrivateFiles.read` (owner-only, owned by the user, no
   link, unchanged while read), hold `proto=1` and name a socket `b<I>.s` in the instances folder or
   in a folder `hatchlock`; only `proto=` and `socket=` are read, never the instance file. Before it
   connects: the socket's folder is private again (the instances folder, or the fallback folder
   owned by the user and `700` in a folder nobody else may change), the socket file belongs to the
   user (Linux, macOS), and after the connect the peer is the user (`SO_PEERCRED`). Then the connect
   frame `{"type":"connect","proto":1,"caller":"<O>"}`.
5. Each attached instance has a connection of its own and two threads: one writes the extension's
   messages for it from a queue (at most 1 MiB waiting, more ends that attach, so an instance that
   does not read holds up no other), one wraps its frames. An instance message is
   `{"instance":"<I>","message":<m>}`; the relay writes `m`
   without decoding a value, after checking that `m` is exactly one JSON object ending at the
   envelope's last brace; every frame goes back in the envelope of the connection it came from,
   never of an instance the frame names. A frame is checked to be well-formed JSON (`JsonShape`, in
   place, no value decoded), since one that is not would make the browser end the port of every
   instance; such a frame ends that attach. The relay's arrays are wiped after use; frames to and
   from an instance pass through two direct buffers of the attach's own, and messages to the browser
   through one of the relay's own on the channel of standard output, each wiped after every frame,
   so neither NIO's cached temporary buffers nor the C library's copy in `FileOutputStream` hold
   `K_p` or a sealed frame. Not covered: what the JDK and the C library copy while reading standard
   input (the extension's requests: sealed frames and the pairing code) and the status probes'
   buffers (no secret). At most 8 attaches; a
   second `attach` of one instance is `ATTACHED`. A browser message over 64 KiB is answered with
   `TOO_LARGE` (or ends the attach it was addressed to) and its bytes skipped; a length below 0 or
   over 1 MiB, or input that ends inside a message, ends the relay (exit code 3); a frame of the app
   over 64 KiB ends the attach. When an attach ends for any of these reasons, or the app closes the
   connection, the relay says `detached` for that instance alone; after its answer to `detach`
   nothing of that connection is written (the end and every write to the browser share one lock).

Measured on an Apple M-series Mac (macOS 27, the packaged app image, median of 9 runs of one
`status` with no instance running): about 130 ms from start to exit with the installation check of
its 134 entries, about 55 ms when the check stops at its first step.

**Cost of protocol 2** (same Mac, JDK 25, the relay's JVM options, median of 9 runs against stand-in
instances, the installation check left out). Resident memory of one relay: 44 MiB with nothing
attached, 53 MiB with one instance attached, 59 MiB with three. Before, the extension kept one relay
for `status` and `open` and one per unlocked instance (and briefly one more for a pairing or *Open
Hatchlock*): three unlocked instances cost four JVMs, about 44 + 3 × 53 = 203 MiB; now one, about
59 MiB. Start to the first `status` answer: 50 ms on a jlinked runtime like the image's, which has
no CDS archive (jlink writes none unless asked); 31 ms with the default CDS archive that
`jlink --generate-cds-archive` writes (two archives, 28 MB more on disk); 23 ms with an AOT cache
of a training run (`-XX:AOTCache`, JDK 25, 13 MB). `status`, `attach` and the first frame: 73, 49
and 37 ms. Neither ships yet: the CDS archive is one jlink option but makes the runtime half again
as large, and the AOT cache must be made on each system from the image's own runtime and the exact
jar at packaging time; both are left for later. The start is paid once per browser session, since
the extension keeps its one port open.

**Detached start** (`bridge/relay/DetachedStart`, `WindowsStart`). `open` without a live instance
starts the installed app without arguments, at most once per 10 seconds per relay and across relays
(a stamp file `relay-start`, owner-only, in the instances folder, written only after a start that
happened; if the app has never run, the relay creates the instances folder for it by the rules of
9.4, as the app would). Connecting to an instance is bounded by 2 seconds (a watchdog closes a
connect that blocks, for example on a socket whose process never accepts), the `status` exchange
after it by 2 seconds more. macOS: `/usr/bin/open` with the
absolute bundle path. Linux: `setsid` (`/usr/bin/setsid` or `/bin/setsid`) with the absolute path
of the launcher. Windows: `CreateProcessW` through the Foreign Function API with
`lpApplicationName` set to the launcher, the command line quoted by the rules of
`CommandLineToArgvW`, `CREATE_BREAKAWAY_FROM_JOB | DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP |
CREATE_UNICODE_ENVIRONMENT`, no inherited handles and no standard handles; if the browser's Job
object refuses the breakaway (access denied), the start fails (`START_FAILED`, the extension says to
start Hatchlock from the Start menu): `ShellExecuteExW` would create the process inside the relay, in
the browser's Job and with the relay's environment unfiltered. Everywhere the
standard streams are the null device, the working folder is the home folder, and the environment
keeps only `HOME`, `USER`, `LOGNAME`, `PATH`, `LANG`, `LC_*` and `TMPDIR` (Linux also `DISPLAY`,
`WAYLAND_DISPLAY`, `XDG_RUNTIME_DIR`, `DBUS_SESSION_BUS_ADDRESS`; Windows the session's standard
variables, among them `SystemRoot` and `LOCALAPPDATA`, without which the JVM or the instance folder
would not work), so no `LD_*`, `DYLD_*`, `JAVA_TOOL_OPTIONS`, `_JAVA_OPTIONS` or `JDK_JAVA_OPTIONS`
reaches the app.

**Host registration** (`bridge/host/BrowserHosts`, `HostManifests`, `ExtensionIds`, `Registry`).
`hatch browser setup|remove|status` and *Browsers → Set up browsers* (`/api/browsers/hosts`). The
manifest is `{"name":"app.hatchlock.bridge","description","path":<the relay>,"type":"stdio"}` with
`allowed_origins` (Chrome Web Store and Edge Add-ons ids) for Chrome, Edge, Brave and Chromium and
`allowed_extensions` (the Firefox add-on id) for Firefox; the ids are placeholders, in
`ExtensionIds` only, until the store listings exist. While they are (`ExtensionIds.PLACEHOLDERS`),
setup registers no browser and the status says why: a Firefox add-on id is a free string that anyone
could claim on AMO for an add-on that would then be the canonical caller. *Remove* and the check at
start work as below.

**Development ids.** `ExtensionIds` also holds the ids that the extension's repository fixed for its
unpacked development build: `mhcopiloajlhhfohjljlihddjfkhhnij` for the Chromium browsers (from the
public development key committed there; caller `chromium:mhcopiloajlhhfohjljlihddjfkhhnij`) and
`{886c2afe-c3e4-4e42-aef0-1959e5d81be4}` for Firefox (caller
`gecko:{886c2afe-c3e4-4e42-aef0-1959e5d81be4}`). Only `hatch browser setup --dev`
(`BrowserHosts.setupDevelopment`) registers them, after a warning on standard error; neither the API
nor the Browsers dialog offers it. Its manifests are those of setup with these ids alone in
`allowed_origins` / `allowed_extensions` and the description `Hatchlock browser bridge (development
build of the extension)`, so that a development registration and a registration of the store ids are
told apart by their content (`HostManifests.Ids`, `idsOf`; state `DEVELOPMENT` in the status). It
needs an installation and the installation check like setup, writes and checks the same files, and
works while the store ids are placeholders. Normal setup still refuses while they are: the
development ids do not make the store ids known, and they are public on purpose, so they protect
nothing against another extension: an unpacked extension with the public key, or an add-on that
claims the GUID on AMO before the extension is published there, is the same canonical caller. That
is acceptable on a developer's machine, where the developer loads the extension and confirms the
pairing in the app, and is why the mode stays behind an explicit command-line flag. Per user, no
administrator rights:

| Browser | macOS (`~/Library/Application Support/…`) | Linux (`$XDG_CONFIG_HOME` or `~/.config/…`) | Windows key under `HKEY_CURRENT_USER` |
|---|---|---|---|
| Chrome | `Google/Chrome/NativeMessagingHosts/` | `google-chrome/NativeMessagingHosts/` | `Software\Google\Chrome\NativeMessagingHosts\app.hatchlock.bridge` |
| Edge | `Microsoft Edge/NativeMessagingHosts/` | `microsoft-edge/NativeMessagingHosts/` | `Software\Microsoft\Edge\NativeMessagingHosts\…` |
| Brave | `BraveSoftware/Brave-Browser/NativeMessagingHosts/` | `BraveSoftware/Brave-Browser/NativeMessagingHosts/` | `Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\…` |
| Chromium | `Chromium/NativeMessagingHosts/` | `chromium/NativeMessagingHosts/` | `Software\Chromium\NativeMessagingHosts\…` |
| Firefox | `Mozilla/NativeMessagingHosts/` | `~/.mozilla/native-messaging-hosts/` | `Software\Mozilla\NativeMessagingHosts\…` |

The file is `app.hatchlock.bridge.json`; on Windows each key's default value names
`%LOCALAPPDATA%\Hatchlock\NativeMessagingHosts\app.hatchlock.bridge.<browser>.json` (the folder
with a protected DACL for the user, each file with one of its own; the folder and the one that
holds it must be real folders, not junctions, before the DACL is set). A browser is set up only if its
profile folder exists (it has run as this user). On Linux and macOS missing folders are created
`700` and the manifest `600`, written to a temporary file and moved. Setup works only from an
installation (`Installation.current()`, from the property `jpackage.app-path` that every jpackage
launcher sets) and only if the installation check passes; each written manifest and its folders are
then checked as well (the manifest and its folder like the installation, the folders above like the
folders above an installation), and a registration that fails is taken back. *Remove* deletes every
manifest of the host name and every key, also those of another copy. At every start of the web app
(`BrowserHosts.recheck`, from `Main`) each registration is checked again: one whose manifest cannot
be read, whose relay is not the relay of an installation, that is not exactly (as JSON: every field,
every allowed id) a manifest setup or `setup --dev` writes for the relay it names, that has the store
ids while they are placeholders, whose installation fails the check or whose manifest others could
change is removed, and the app prints why and shows it in the Browsers dialog. A development
registration that passes is kept (state `DEVELOPMENT`, not `OTHER`). A manifest written by hand, for
example from an extension's README, is therefore removed at the next start even when it names this
installation's relay and the development ids: its `allowed_origins` could name any extension, and the
app does not trust what it did not write; `setup --dev` writes the same registration in the checked
form. A manifest of ours that names the relay of another installation which passes the check is kept
and shown as `OTHER` ("another copy"); setup replaces it. The `.deb` installs no system-wide
manifests.

**Installation check** (`bridge/host/InstallationCheck`, concept 10.2 with review N1). Trusted
owners: the user and root; on Windows also SYSTEM, Administrators and TrustedInstaller. Trusted
groups: the user's private group (named as the user) and on macOS `admin`; on Linux nothing else
(not `root`, `sudo` or `wheel`; root itself is trusted as owner). On Linux an entry whose group
write bit is accepted must have no POSIX ACL (`system.posix_acl_access` or
`system.posix_acl_default`, read with `lgetxattr` through the Foreign Function API, failing closed),
since with one the group bits are only the ACL's mask. On macOS the top folder must be
directly in `/Applications` or `~/Applications`. Then:

* *The installation* (the top folder, `Hatchlock.app`, `/opt/hatchlock` or the unpacked folder, and
  every entry in it, walked without following links, at most 20 000): a trusted owner; POSIX no
  write bit for others and none for an untrusted group; Windows no allow entry for an untrusted
  principal with write data, append data, write extended attributes, delete child, write
  attributes, delete, write DAC, write owner, generic write or all, or maximum allowed (entries
  that apply only to children are skipped, deny entries only take rights away, any other entry
  type and a NULL DACL refuse). A symbolic link inside must resolve inside the top folder (jlink
  makes some for the legal notices); a junction or special file is refused; the relay must exist.
* *The folders above it* up to the root: each a real folder (no link, no junction) of a trusted
  owner; POSIX: the folder that holds the next one down has no write bit for others or an untrusted
  group, unless its sticky bit is set (`unix:mode`); Windows: no untrusted `DELETE`, `WRITE_DAC`,
  `WRITE_OWNER`, generic all or maximum allowed on a folder of the path, and no untrusted
  `FILE_DELETE_CHILD` on the folder that holds it. So `C:\`, where Authenticated Users may create
  folders, and a sticky `/tmp` pass, while a `.zip` unpacked to `C:\Hatchlock` (which inherits
  Modify for Authenticated Users) or a `.tar.gz` in a group-writable folder is refused.

The refusal names the path and what is wrong, with what to do (macOS: move to Applications;
Windows: `%LOCALAPPDATA%\Programs\Hatchlock` or the `.msi`; Linux: the `.deb` or
`~/.local/opt/hatchlock`). Limits: the access control lists of macOS (`chmod +a`) are not visible
through the JDK and not checked; an administrator can change anything; a relay that was
already replaced checks nothing, which is why setup and every start of the app check first.

**Unsigned on macOS** (concept decision 10). Tested on macOS 27.2 (Apple silicon) with the app
image of packaging/Package.java, which jpackage signs ad hoc, in a temporary folder; nothing was
installed and no setting changed. `spctl --assess --type execute` rejects the bundle and the relay
with or without quarantine, as for any app that is not notarised. The relay launcher was started by
a parent process with stdin and arguments, as a browser starts it, after giving every file the
quarantine attribute (`com.apple.quarantine`, flags `0083`, as Safari sets it for a download); to
avoid a cached decision, every case used a copy whose relay and bundle were re-signed ad hoc under a
new identifier:

| Quarantine | Relay started by a parent process |
|---|---|
| none | runs |
| every file, not approved | killed at once (`SIGKILL`) |
| bundle folder marked as approved by the user (flag `0x40`, `00c3`), its files not | runs |
| only the relay executable marked as approved, the bundle not | killed |
| every file approved | runs |

So a quarantined relay is blocked until the bundle is approved, and runs once it is, also when the
relay's own file still carries an unapproved quarantine attribute. Setup needs the app or `hatch`
from the same bundle to run first, which needs the same approval (or `xattr -dr
com.apple.quarantine`, docs/install.md), so a relay that setup registered runs. Limits: "approved"
was set by writing the flag, not through *Open Anyway* in System Settings, which may also record the
decision elsewhere; macOS keeps decisions per code identity, so an earlier run of the same ad-hoc
signature can let a later quarantined copy run; only an Apple silicon Mac and the parent being a
plain process (not a browser) were tested.

### 9.20 Re-key and the rotation list

A re-key (concept unlock-and-recovery, section 9) is the remedy when a copy of the vault file may be in other
hands together with a secret that opens it, or when `DK` itself may have leaked (malware while unlocked). A master
change or a new recovery code (9.1, 9.12) keeps `DK`; a re-key replaces it. The web app (*Security*, "Something
leaked?") first asks what became known: if only a slot secret was seen and no copy of the file can have left the
computer, it sends the user to the master change or the new recovery code instead.

**What it writes, in one transaction** (`SqliteVault.rekey`, `VaultRepository.rekey`):

```
DK'  = 64 random bytes; RK' = HKDF-Expand(DK', "…/vault/record-key", 64); token salt' = 32 random bytes
keyring' = the keys of imported tokens still needed || (token salt, m, t, p, DK)   sealed under RK'
every entry, secret, tombstone, header and chunk record: open(RK, aad) → seal(RK', aad), same plaintext
slots'   = a new master slot (a new master passphrase, the key file kept, replaced or removed as chosen)
           + a new recovery slot (a new code, shown and two groups confirmed before the commit)
state'   = state with rotation = {"since": T, "entries": []};  manifest' = generation + 1, under RK'
T        = 1 ms after the latest of now, every entry's created and every rotationDone mark
```

* **Passwords stay identical.** A vault token carries its salt; the former tokens now carry the *former* token
  salt, which is no longer the vault's, so their key is looked up in the keyring, where `DK` sits under exactly that
  salt and the vault's parameters (9.5). The derivation `Encode(HKDF-Expand(DK, "…/password\0" || body))` is the
  same. Imported tokens keep their keys; stored passwords and every other value are the same bytes under `RK'`.
  `rev` and `updated` do not change (docs/vault-format-7.md 9.8, 19). New tokens use `DK'` and the new salt.
* **Re-entry and checks first.** The request brings the current master (one Argon2id run), the new master (which
  must not be the current one: a leak may include it) and the confirmed groups. The code is offered for one choice:
  the offer keeps SHA-512 over a random nonce, the new master, the new key file's id and the consent with the
  numbers of slots it removes (wiped with the offer), and the re-key must bring the same (`REKEY_OFFER_MISMATCH`). Before any key derivation: the new
  master differs, passkey and device slots are removed only with consent (`REKEY_REMOVES_SLOTS`; this version cannot
  touch a passkey, and device slots enrol again, concept 17.11), and the keyring has room for the former `DK`
  (`REKEY_KEYRING_FULL`: imports stop at 159 keys, so a first re-key always fits; a further one needs a place, freed
  by the forget step below). A vault that syncs through a folder is re-keyed as well, and the other computers take that over when their
  users say so (folder-sync 7.2). Only unreadable sync files of this computer stop it (`REKEY_WHILE_SYNCING`), and a new
  master that this computer knows from before (`REKEY_FORMER_MASTER`), which the others would refuse. In all three Argon2id runs: re-entry, new master, recovery code.
* **Atomic and crash safe.** One SQLite transaction (`BEGIN IMMEDIATE`, the manifest compared as in every write,
  journal mode `DELETE`, `synchronous = FULL`, `fullfsync`): every row is replaced in place and the manifest written
  last. The transaction sets `cache_size` to twice the file plus 8 MiB and `cache_spill = OFF`, so the re-sealed
  pages stay in SQLite's page cache (native memory, not the Java heap, freed with the connection) and nothing reaches
  the vault file before the commit. What happens:
  * a failure or an exception half-way: rolled back; the file was never touched;
  * a crash or a kill before the commit: the file is byte for byte as before (`RekeyCrashTest` kills a re-key in
    another process after 4 MiB of re-sealed chunks and checks the file before it is opened again); a journal left
    behind holds only original pages, and the next open rolls it back or ignores it;
  * a power cut during the commit: SQLite's rollback journal, synced with `F_FULLFSYNC` on macOS before the file is
    written, lets the next open restore the former file; after the commit returned, the re-keyed file is durable;
  * killed after the commit: the new master opens everything.

  No backup under the former key is made: it would be one more copy that the former secrets open, which is what
  the re-key is for. **Sync clients** (a vault folder in a cloud drive) should be paused during a re-key and resumed
  after it: while the commit writes the file, a sync could upload a file and journal that belong together only on
  this computer, and the cloud's version history keeps copies from before the re-key in any case (the user guide
  says so).
* **Failures are reported as they are.** If the transaction did not commit, the offered code is discarded and the
  answer says that nothing changed and that the code written down opens nothing (`RECOVERY_CODE_NOT_SAVED`). The
  repository sets a flag at the commit: a failure after it (closing the connection) is not reported as "nothing
  changed"; the memory follows the re-keyed file, or, if that fails, the vault is locked and the message says to
  unlock with the new master.
* **Memory.** Under the Epsilon GC nothing is freed, so the chunks are never in memory together: each is read,
  opened into one reused plaintext buffer, sealed into one reused record array (`RecordCipher.sealInto`) and
  written before the next is read. Measured (`RekeyMemoryTest`, bytes the thread allocates): **54 MiB** for 2,000
  entries and the full 32 MiB of attachments (2,112 chunks): about 34 MiB are the arrays SQLite hands out, one per
  chunk record, and about 4 KiB per other record (read, opened, sealed, hashed for the manifest). The heap check
  (`409 MEMORY_LOW`) asks before the transaction for twice the attachments and 8 KiB per record.
* **What the former `DK` opens afterwards.** Nothing of the file: every record, the keyring (which holds it) and the
  state are sealed under `RK'`, and `RecordCipher` is key-committing (9.2). `RekeyTest` opens every record of the new
  file with the former `DK` and `RK` (each fails) and with `RK'` (each opens). The old master and recovery code open
  no slot. Freed pages are overwritten (`secure_delete`); the rollback journal is deleted after the commit, but its
  blocks, like any copy from before, may remain on the disk.
* **Sessions.** The vault stays unlocked under `DK'`, with a new unlock number: the browser bridge ends every
  session (its keys wiped) within a second, as at a lock; pairings stay (concept browser-extension 4.1, they are
  not derived from `DK`). The re-prompt window closes.
* **What it does not do.** Copies of the file from before (backups, sync history, a lost disk) still open with the
  secrets of their time and give `DK`, and the passwords in them stay valid at the sites until they are changed
  there. So the re-key ends with a backup reminder (*Make a backup now*), the list of backups Hatchlock knows with
  the offer to move them to `.trash/` (9.9; nothing is deleted), and the rotation list.

* **Another computer's re-key.** A computer that syncs the vault and missed the re-key takes it over in the same way
  (`SqliteVault.takeOverEpoch`, concept folder-sync 7.2): one transaction, with the same settings, writes the rows of the other
  computer's snapshot, which are sealed under `RK'` already, and adds its own changes as entries for review. The result is verified in
  the transaction before the commit. If this computer re-keyed the vault as well, the user picks one of the two (concept folder-sync 7.3).
  No command or screen offers this yet.
* **Former master slots.** If the vault syncs, the re-key (and the take-over) puts the former master slot, and up to 3 that waited, into the
  local configuration first (`FolderSetup.former`, `FormerMasters`), sealed under `RK'`. They wrap the former `DK`, which the keyring
  under the same key may hold as well. They are only there to refuse a file that a former passphrase opens.

**The rotation list.** Every entry of the vault at the re-key, whatever the clocks of the devices that wrote it: `T`
lies after every `created` and every earlier check mark (an entry from a clock that ran ahead, or a mark of an
earlier rotation, is still listed); entries added after the re-key by a clock that runs behind may be listed too,
which is harmless. That is: logins (generated, stored, imported), and the other
kinds, whose notes and hidden values were readable in the same way. It is *derived*, not stored: the state record
holds `rotation = {"since": …, "entries": []}`, and an entry is open if it was created before `since` and its `ext`
has no `rotationDone` at or after `since` (docs/vault-format-7.md 12.2, 16). A list of ids would not fit into the
16 320 bytes of the state record for more than about 400 entries. The checklist (web app, `hatch rotation`): open
the site, **Rotate** (a new password from `DK'`; the old one stays one click away in the history, still derived from
the former `DK` in the keyring), change it at the site, **Changed at the site** (checks it off: `rotationDone`,
`rev` + 1), or delete the entry ("no longer used"). Entries in the trash are listed too. Entries a newer Hatchlock
wrote (read-only) are listed but cannot be checked off here, and do not block the next step.

**Forget.** Once no writable entry is open, "Forget passwords from before the re-key" (with a re-entry, like an export:
it removes passwords for good) removes, in one transaction,
the previous passwords of every entry from before the re-key (their secret records deleted), the check marks and
`rotation`; the keyring then keeps only keys a current password needs (`Change.pruneKeyring`). If every login was
rotated, the former `DK` leaves the keyring with it and the file holds nothing derived from it; otherwise the
outcome names how many entries still use a password from before (`stillOld`, `keysKept`). It removes all previous
passwords of those entries, also intermediate ones set after the re-key: the history has no dates, and once every
site has the new password the previous ones are no longer needed. It is irreversible and asked for explicitly.

**Command line.** `hatch rekey` (a terminal is needed: it shows the new recovery code) for vaults with a master
and no passkey or device slots (concept 8; the others are pointed to the web app), `hatch rotation [done <entry> |
forget]` for the list.

### 9.21 Version vectors and the merge of a conflict copy

Concept docs/concepts/folder-sync.md (phase 1), rules docs/sync-1.md. Sync through a folder
(snapshots per device, phase 2) is not built; what is built is what it rests on, and the manual
merge of a conflict copy that a sync service left next to a vault in a synced folder.

* **Device id.** Each vault has an id for this computer: 8 random hex digits in the local file
  `sync/<sha256>.json` beside the lock files (9.4; `<sha256>` as for the lock file), never in
  the vault or its folder, with the highest counter given out under it for every entry (the entry
  id hashed). It is created at the first write and holds no secret. Losing it costs a new id, never
  data. A counter must never stand for two contents, or a merge would drop an edit: at the first
  write after an unlock the vault must hold exactly the recorded counters, otherwise (a sync service
  put another computer's file in its place, a restore, a damaged local file) this computer takes a
  new id. Counters are recorded on disk before the transaction that uses them commits
  (`DeviceCounters`, `DeviceIdentity`; concept 3.3). The comparison comes before the first commit of any
  kind after an unlock. For folder sync the same file can also hold the folder, the last 16 published
  snapshots and, per other computer, which snapshot was merged last and when that was made (shown only while the vault names the same one), with a high-water file `sync/<sha256>.hw` beside it (`LocalRecord`, `HighWater`) and the
  sync index `sync/<sha256>.idx`, sealed under `RK` (`SyncIndexFile`; concept 5.5); nothing in the
  web app's pages calls the set-up yet. Renaming a vault takes these files along; an error there costs the id or the index.
  An instance without a lock (a vault in `backups/`, a read-only folder)
  has no device id and writes as a version without sync.
* **Set-up and device registry** (`POST /api/sync`, `GET /api/sync`). `SwitchableVault.setUpSync` looks at the folder on a thread of its own, outside
  every monitor and for at most 10 s, then writes the set-up if the vault was neither locked nor switched meanwhile. `SqliteVault.setUpSync` refuses a folder that holds the vault or the
  local `sync/` files (`SyncFolderCheck`) and an exchange folder that another vault uses, writes the local
  configuration under a new id, then the state key `sync` with this device in one transaction.
  `registerDevice` adds this device after it took a new id and marks an old id as removed, but only once its
  snapshot was merged: every device ignores the files of a removed one.
* **The web app** (`SyncDialog`, `JoinVaultDialog`). *Sync* in the header sets the sync up, shows it, stops it and asks "Was this you?" about
  unlock methods of other computers and whether a new computer is the user's, which a banner announces; the page asks for them once and whenever `slotNews` changes. *Add a synced vault* in the
  vault menu joins. Its dialog stays modal until the outcome is known, since the join may open the new vault at any moment; a folder that never
  answers is left by locking the app.
* **Joining** (`POST /api/sync/join`). `JoinJob` runs `SwitchableVault.join` on a thread of its own, which owns the passphrase and the key
  file and wipes them at the end; the request waits 4 s, and its outcome is told until the next lock.
  One join at a time; it never switches away from a vault that the user went to after asking for it.
* **Removing a computer** (`/api/sync/devices/remove`). `SqliteVault.removeDevice` marks another device in the registry after a re-entry;
  every device ignores its files from then on. Unless the user insists, that needs its file to be in the folder and taken in by the last
  cycle (`SyncCycle.takenIn`): an absent file may still be on its way. Its file stays in the folder (concept 7.4).
* **A file with an unknown key** (`Problem.OTHER_KEY`, `/api/sync/ignore`). Before it reads any payload, a cycle looks at the header of every
  file that changed. One of an epoch that is not in the vault's chain goes on record in the local configuration (`FolderSetup.strangers`), and
  from then on nothing of the others is merged until the user decides, whatever becomes of the file: another computer may have re-keyed the vault
  because the former key leaked, and whoever has that key can forge the others' files. This device's edits still go out. An ignored file is known by the
  SHA-256 of its content (`FolderSetup.ignored`), a re-key that the user decided against by its epoch
  (`FolderSetup.givenUp`). Anyone who can write the folder can cause the pause, which the page says (concept 7.2, "As built").
* **The command line** (`hatch sync`, `SyncCli`). `FolderSync` runs the cycles of a command on its own thread before it returns; the file
  lock keeps the app out meanwhile. Since a cycle remembers in memory only since when this device's own file cannot be read,
  a command waits for the two minutes itself, and does not take for granted that its last snapshot arrived. `join` uses a `SwitchableVault.withoutBackgroundSync`, whose schedule never runs a cycle.
  `rekeyed` and `ignore` decide about a file with another key (next to "pauses" above) through the same `SyncCatchUp` and `SyncCycle.ignore` as the app; since a new
  `SyncCycle` drops every wish from before its first run, `FolderSync.ignore` runs one cycle first.
* **This device's snapshot.** `SqliteVault.makeSnapshot` writes the publisher block, copies the vault to
  `sync/tmp`, compares the copy with the manifest (computed anew over its rows), wraps it in the envelope of
  docs/sync-1.md 14, and records its number locally before it hands the file out.
* **The others' snapshots.** `SqliteVault.mergeSnapshots` takes files whose tag `ExchangeFolder.read`
  verified. The authenticated header says whether a file is this device's own, of a removed device, older, or known;
  only a file to merge is opened. Its payload is then read like a vault at the unlock and compared with its header, this
  vault's key epoch and sync id, and every attachment that the vault lacks is checked against its digest. A file that
  fails is left out with its reason (`SnapshotsOutcome`), the others are merged in **one** n-way merge and one
  transaction as below. If that is refused or leaves files out (a limit, a contradiction, too little memory for
  all), those are merged one by one, so that no file keeps another one out; what is refused then is to be read again. An error in reading a local copy ends the call instead: it says nothing about the file. If
  another device holds edits counted under this device's id that the vault lacks, this device takes a new id first.
  Slots are never taken over, only listed. The heap check counts all files together, about 36 KiB per record and 60
  bytes per byte (`SnapshotMergeMemoryTest`): in the app's heap of 3 GiB some eight devices with 2 000 entries fit at once.
* **Unlock methods of the others** (`/api/sync/slots`). A merge never changes the slots. `SqliteVault.heldSlotChanges` lists what
  waits in the sync index; `takeOverMaster` takes a new master over once it opened the slot to this vault's data key,
  `confirmSlotChange` everything else after a re-entry, and `keepOwnSlot` keeps one's own master or recovery code if two
  devices changed it apart. Each names the change by a hash of the whole slot, brings the vault up to date first, and
  writes the slots and the record of what was removed in one transaction. The index keeps the slot until the next merge, so
  that a crash loses nothing (concept 5.8). What the index holds stays in memory after the first read, since only the instance
  with the file lock writes it; which of it still waits is judged anew each time. `slotNews` in `GET /api/state` is another number when
  that may have changed.
* **New computers** (`/api/sync/new-devices`). `SqliteVault.newDevices` compares the registry with the ids that the user confirmed on this
  computer (`FolderSetup.known`, in the local configuration) each time it is asked; `seenDevices` adds those that the page showed. The
  page announces them like the unlock methods, and `slotNews` changes with every commit that changes the registry (concept 5.8).
* **When cycles run.** `SwitchableVault` gives each vault the web app opens a `SyncSchedule`: a daemon thread that starts
  only if the unlocked vault names devices, and runs `SyncCycle` after an unlock, after edits and every 30 s (concept 3.4,
  "When"). `hatch` runs none. Locks are taken in the order `SwitchableVault`, vault, schedule; the schedule never calls the vault under
  its own. `VaultService.announceLock` makes a merge or snapshot give way to a lock; `syncBeforeLock` (only *Lock* and *Quit*
  of the user, at most 2 s, outside every monitor) lets the last edits out. The file lock is released only after the
  cycle ended, if need be on the schedule's thread. `GET /api/state` says how far the sync is (`SyncOverview`, without
  paths; it never waits for the folder, but like every request for a merge or snapshot in progress) and carries a number that is another one after every merge that changed entries or settings, so
  an open tab loads its lists again. *Sync now* (`POST /api/sync/now`, `SyncCycle.runAsked`) starts a cycle whatever failed before, at most 6 times an hour; the waiting
  times of single files and the budgets per hour, which bound what a hostile folder costs, stay.
* **`ext.sync` on every edit.** Every write that changes an entry's content (a new `rev`) sets
  the entry's `ext.sync` (F7 §12.3): its version vector with one more edit of this device, its
  bases, and `rev`. Edits of a version without sync since (a `rev` above `ext.sync.rev`) are
  counted to this device first. A new entry has none: its vector is empty, which is what a merge
  makes of it. `ext.sync` is not content (`rev` and `updated` stay) and not in the byte count of
  F7 §9.9. A purge writes it into the tombstone (9.14).
* **The merge.** `SqliteVault.mergeCopy` (CLI and web app) copies the file into a private
  temporary file in the local folder `sync/tmp` (`VACUUM INTO` through a read-only connection with
  `trusted_schema = OFF`; the source is never changed; a file left there by a killed merge of the
  same vault is removed first), refuses one above 128 MiB before SQLite reads it, refuses one of another format, with a hot journal or in WAL mode
  (as `hatch vaults restore`), and verifies the copy as an unlock verifies a vault (F7 §18.2),
  with this vault's record key: a copy under another key (re-keyed since, another vault) is
  refused. Every attachment the vault does not hold is read and checked against its digest
  (F7 §14.4), since the manifest covers chunks by id only. The merge itself is section 5 of
  docs/sync-1.md with two inputs, the materialised vault and the copy (`LocalMerge`): versions
  that one side's vector dominates are replaced; concurrent versions are both kept, the later
  `updated` as the entry and the other as a **conflict copy** under a derived id (its secrets and
  attachments under derived ids too); tombstones delete what they had seen and leave a
  concurrently changed version as a copy. The vault's sync id (`sync.vault`, made at the first
  merge) is used for derived ids, also if the copy names another one. Slots are never taken
  from the copy (the differences are reported); settings merge by docs/sync-1.md 9.2 and the
  outcome names any that changed. Once a vault has the key `sync`, changing a setting records it there
  (`LocalMerge.settingChanged`), so that a merge keeps it against a copy that did not change it. No sequence number is recorded.
* **All or nothing.** Only what differs is written, in one transaction (`BEGIN IMMEDIATE`, the
  manifest compared). Before the commit the vault as the write would leave it is read back and
  verified as an unlock verifies it. Any refusal (damage, an unfinished transaction, another key, a secret id with other
  content, 32 MiB of attachments in the union, more keys of imported tokens than a keyring holds, counting those that
  an entry of the result needs) writes nothing and is reported as
  `MERGE_REFUSED` with its `problem`. A second merge of the same copy finds nothing to write.
  Secrets are opened into byte arrays that are wiped after the merge (7).
* **Memory.** Before it reads the records, before it checks the copy's attachments and before it
  seals anything, the merge asks `HeapCheck` (7.2) for what the step allocates, computed from the
  number and length of the records (`MergeMemoryTest`: 502 MiB for 2 × 2 000 entries that all
  differ, about 6 bytes per byte of new attachments). Too little is refused as `MEMORY_LOW`.
* **Conflict review** (concept 9.2). A conflict copy carries `ext.sync.copy` (the entry it was
  split from, and why). The web app marks it ("Second version"), shows a banner and a filter
  *Conflicts*, says when both versions were changed and whether the other one is in the list, in the
  trash or gone, and offers *Keep this version* (the entry becomes the copy's content, `rev` + 1,
  an edit like any other for its vector, the copy's secrets sealed anew for it and its attachments moved,
  the entry's own attachments kept, the re-prompt flag set if either version has it; the copy is then
  purged) and *Delete this version* (the copy is purged; the question says what is left). A copy
  that is read-only for this version offers neither.

## 10. Local web app

The frontend is a static React app inside the jar. The browser opens it at
`http://localhost:<port>` and talks only to the Java backend there. docs/API.md
specifies the API.

| Threat | Measure |
|---|---|
| Other web pages calling the API (CSRF) | 256-bit session token in an `Authorization` header (never a cookie), constant-time comparison |
| DNS rebinding | `Host` must be exactly `localhost:<port>` (no case folding, no trailing dot; `127.0.0.1:<port>`, `[::1]:<port>` and `evil.localhost:<port>` are refused); only the instance challenge is answered on the IP literal of its own listener, and never with an `Origin` |
| Cross-origin reads | `Origin` must be our own; no CORS headers; `OPTIONS` refused |
| Script injection | strict CSP (`default-src 'none'`, `script-src 'self'`), no inline scripts |
| Clickjacking | `frame-ancestors 'none'`, `X-Frame-Options: DENY` |
| Other users on the machine | loopback only, random port; the token never appears in the process list (the browser opens a private `600` redirect file that is deleted again). Both loopback addresses are held on the same port (below), so nobody else can receive what the browser sends to `localhost` |
| Another process binding the same port (Windows) | the JDK binds with `SO_EXCLUSIVEADDRUSE` by default; the system property `sun.net.useExclusiveBind` turns it off. The app's JVM gets `-Dsun.net.useExclusiveBind=true` on its command line (`HardenedJvm.FLAGS`: the hardened restart and the packaged launchers, `hatch` included), which wins over `JAVA_TOOL_OPTIONS` and `JDK_JAVA_OPTIONS`; `_JAVA_OPTIONS` is applied after the command line and wins over it. So the property is one of the settings the hardened JVM checks at start (7.2): with any value but `true` neither the browser app nor a `hatch` command that works with a vault starts, on every system. As a second line, the browser app does not start on Windows when the JDK would read the property as off (any value but empty or `true`, case ignored), before the vault is opened |
| Caching | `Cache-Control: no-store` everywhere; passwords only via `POST` |
| Forgotten open session | auto-lock after 5 minutes without activity (requests that a page makes without its user do not count), measured on the wall clock as well, and lock on wake from sleep (below); the tab asks for the state when it becomes visible again; Lock and Quit buttons |
| Java option variables (`JAVA_TOOL_OPTIONS`, `_JAVA_OPTIONS`, `JDK_JAVA_OPTIONS`) undoing a hardening flag or loading an agent | the relaunch removes them from the app's environment; the app checks the JVM options in effect, not its command line, and refuses to start if a flag was undone, an agent loaded or a heap dump enabled (7.2) |
| Memory | under Epsilon GC the heap only grows. Argon2id and scrypt share one block pool that is reused across runs (9.10), static files are cached, and before and after every request that reaches the app, after every rejected or rate-limited one, and once a second in any case, the server checks the heap: at 85 % the vault locks, a request gets `503` and the server stops, instead of failing in the middle of an operation. The periodic tasks (memory check, auto-lock) survive their own exceptions; an `Error` such as an `OutOfMemoryError` in one of them locks the vault and stops the server. Moving an attachment (upload, download, 9.15) is refused before anything is read if the used heap plus four times its size would pass 80 % (`vault/HeapCheck`, concept entry-model-2 7.4); request bodies are limited to 64 KiB (`Http.MAX_BODY_BYTES`), except the imports (5 MiB; 16 MiB for a ZIP archive; 64 MiB + 128 KiB for this app's complete export with attachments; the plain import after a heap check for four times the declared length, the encrypted one streamed into a private temporary file) and the upload of an attachment (1 MiB + 4 KiB) |
| Slow or many connections (slowloris) | 9 worker threads, at most 8 of them for requests that may wait for the vault (9.4); incomplete requests are dropped after 10 s, as are clients that do not read their response within 10 s; at most 32 connections per listener, 64 in all; a rejected request's body is never read (the JDK server drains nothing). The JDK reads these limits once, with the first server of the JVM, so the app's JVM gets them on its command line |
| A local process flooding the server | requests without the token pass token buckets (9.4: rejected ones, static files and the page proof each have their own), so wrong tokens never block the user's own requests; well-formed page proof requests can use up the page proof's bucket (32 per second) and so hold up an open tab while the flood lasts. The buckets cannot protect the memory: every connection costs about 60 KiB that the Epsilon GC never frees, so a flood forces the clean stop of the memory budget within a minute: the vault locks, nothing leaks, the user restarts the app (availability only) |
| Early answers (413, 415, 403, 423 …) | the unread rest of the body is discarded (up to 24 MiB: the largest accepted body, 16 MiB, and 8 MiB more) and the answer carries `Connection: close`, so a keep-alive client never sends its next request into the old body, and closing sends no TCP reset that could destroy the answer |

**`localhost`, on both loopback addresses.** WebAuthn needs a domain as RP ID,
and an IP address is none, so the app is served at `http://localhost:<port>`
(a secure context; the port is not part of the RP ID). The RP ID is
`localhost`, not `hatchlock.localhost`: Safari sends `*.localhost` through a
configured proxy but not `localhost`, WebAuthn allows plain `http` only for
`localhost`, and on Windows Java cannot check reliably how `*.localhost`
resolves. A browser may resolve `localhost` to `::1` first, so if the app held
only `127.0.0.1:P`, any local process could take `[::1]:P` and receive the
first page load (whose script reads the token from the fragment) and every API
request. The app therefore holds both (`LoopbackListeners`):

* **Decided before binding.** The JDK reports "address in use" and "address
  not available" alike, so a bind error is never read as "no IPv6". On macOS and
  Windows `::1` is always there and both addresses are taken. Only on Linux a
  probe at start (a bind of `[::1]:0`) decides: if it fails and
  `/proc/net/if_inet6` is absent (no IPv6 stack, `ipv6.disable=1`), the app
  holds `127.0.0.1` only (`hosts=127.0.0.1`); if it fails with an IPv6 stack
  present (`::1` switched off on `lo`, which could come back while the app
  runs), web mode does not start ("IPv6 loopback missing"). With
  `java.net.preferIPv4Stack=true` no probe can be trusted, so web mode does not
  start either ("IPv4-only Java setting"). The app's command line pins it to
  `false` (`HardenedJvm.FLAGS`), which wins over `JAVA_TOOL_OPTIONS` and
  `JDK_JAVA_OPTIONS`; only `_JAVA_OPTIONS` comes later. It is not among the
  settings whose weakening refuses every start: only the browser app needs
  it, and the `hatch` commands keep working.
* **Both, or no start.** Bind `127.0.0.1:0`, the system picks `P`, bind
  `[::1]:P`. Any failure of the second bind closes the first and tries a new
  port; after 10 attempts web mode does not start ("Could not find a free
  address"). There is never an IPv4-only start in this branch. A local process
  that takes `[::1]:Q` for every port can so keep the browser app from
  starting: availability only.
* Never a wildcard address. Exclusive binds on Windows come from the JDK's
  default (above). The two JDK servers share the handler, the guard, the token,
  the rate limits, the worker threads and the memory budget.
* **Resolution check.** Before any `localhost` address is opened (at start, by
  a second start, from the browser extension's "open the app"), the system
  resolver must return `127.0.0.1` and `::1` only; anything else (such as the
  `fe80::1%lo0 localhost` line of older macOS hosts files) refuses with "localhost
  is not set up as expected". This is a safety net for misconfiguration:
  browsers that resolve `localhost` themselves are safe either way, and the
  hosts file is the user's and the administrator's.
* **The tab after the app is gone.** Once Hatchlock has quit, another program
  may take its address; one of the two is enough then, since a browser that is
  refused at one tries the other. A tab that is still open would send it its next
  request, with the token and perhaps the master passphrase, and a reload would
  load *its* page under the same origin. So the tab has the server prove that it
  is the app before it sends anything (**page proof**, `GET /api/proof`): it
  sends a fresh random nonce, the server answers `HMAC-SHA-256(key = token,
  message = "hatchlock page proof" || 0x00 || nonce || 0x00 || origin)`, and the
  tab checks it with WebCrypto and the token it holds; a program without the
  token cannot answer, and the token is never sent for it. Every request with a
  body (all secrets), and every other request but a `GET`, gets a fresh proof;
  a `GET` may rely on one verified less than a second earlier; and the tab asks again whenever it
  becomes visible, is restored or gets the focus, on every screen, so a tab left
  open notices before anything is typed into it. A wrong or missing proof, or an
  error status other than `429` and `503` instead of one, sends
  nothing: the tab forgets its token, says that Hatchlock has stopped and that
  something else answers at its address, and after a few seconds leaves for
  `about:blank` (`location.replace`), as it does after Quit and after a `503`
  of a shutting-down app. No text, reason or value of an answer without a valid
  proof is ever used or shown. A request that gets no answer at all, or no proof
  within ten seconds (counted while the computer is awake), is followed by one more
  page proof after five seconds, which the app answers even while a long operation holds the vault (transient failures such as a network change after wake,
  or a local flood that fills the connections, exist); only if that gets
  no answer either does the tab forget its token (`sessionStorage`) and show a
  static "Hatchlock has stopped" message, with no unlock form, no further retry
  and no automatic reload. A manual reload of a tab left on that screen loads
  whatever answers at the address then; that page is not Hatchlock's, but it
  runs under the same origin and could ask for the master passphrase. The same
  holds for a tab the browser itself loads again, for example when it restores
  its tabs after a restart or reloads one it had discarded to save memory: no
  script of the old page runs before that, so the app cannot prevent it.
* **One script.** The page proof covers the tab's requests, not what the browser
  loads by itself: a script fetched later, such as a chunk loaded on demand,
  would come from whatever answers at the address by then and run in the open
  tab, with its token and everything typed. So the frontend is a single script
  that the page names, with nothing loaded on demand: the German catalog and
  zxcvbn with its dictionaries are part of it and only run when they are needed
  (about 3.4 MB over loopback; the first render does not wait for zxcvbn to run).
  The build has no code splitting (`web/vite.config.ts`), and a test builds the
  app and fails on a second script, a remaining `import()`, a worker or a
  preload (`web/src/test/bundle.test.ts`). After the start the browser fetches
  at most an icon from the address, which cannot run script; the one stylesheet
  comes with the page and refers to nothing at the address.

**Lock on wake.** The monotonic clock (`System.nanoTime()`) does not advance
while the computer sleeps on macOS and Linux, so an idle lock measured on it
alone would not count time asleep. The server therefore measures idle time as
the larger of the monotonic and the wall-clock time since the last request,
and it observes the wall clock (`System.currentTimeMillis()`) once a second, on
a thread of its own that never waits for the vault, and at the start of every
authenticated request. If two observations are more than 30 s apart, or the
clock went back by more than that, the process was not running in between
(the computer slept, the process was stopped) or the clock was set: the vault
locks. The lock itself is left to a request or the maintenance thread; a
request that comes while a jump's lock is pending waits until the vault is
locked, so the first request after waking finds it locked and cannot overtake
the next tick. The idle check, which may wait for the vault while a long unlock
runs, looks at the idle time again afterwards, so it never locks a vault that
was just unlocked. The threshold is far above one second because the observer
may be delayed without any sleep (memory pressure, a busy machine); a test runs
Argon2id with the work of a default unlock while observing the gaps. A false
alarm costs one unlock. The frontend asks for `GET /api/state` when its tab
becomes visible again, is restored from the back/forward cache, or its window
gets the focus again, so it shows the lock screen at once; that request does
not count as activity, nor does asking for a one-time code (`GET
/api/entries/{id}/fields/{field}/code`, at most once per period while a code is
visible), so that an open code view never keeps the vault unlocked, for the outcome of a join, or for the entries, the trash
and the unlock methods and new computers that wait, which a page loads again whenever the folder sync took something in: another computer in
use must not keep this vault unlocked. What the user does in the tab counts by `POST /api/ping`, the first time at once. Limits: the vault locks on wake, not before sleep, so
its keys stay in memory while the computer sleeps (on disk during hibernation,
protected only by full-disk encryption). A tab that stays visible and focused
through the sleep learns of the lock with its next request. A locked screen
without sleep is not noticed, and neither is Windows Modern Standby, during
which the process keeps running in short bursts without a gap of 30 s; the
idle lock covers both.

On the Java side the master passphrase arrives as raw bytes (not JSON) and
passwords leave as raw bytes, so neither becomes a `String` (section 7). A
suggested master passphrase leaves the same way as a password (`POST`, raw
`text/plain` body, `no-store`); its word count and bits travel in response
headers.

The strength meter for a new master passphrase (section 6.2) runs zxcvbn-ts
in the page; it and its dictionaries are part of the page's script and are set
up only by the create screen, "Change master passphrase" and the export dialog.

**What the web UI costs.** The browser is not under our control. The typed
master passphrase and every password that is shown or copied become
JavaScript strings, which cannot be wiped. The frontend asks for a password
only on an explicit click, hides a shown password again after 10 s, and clears
the clipboard after 20 s. The browser process memory is still outside the
memory hardening of section 7. Use the `hatch` commands in the terminal to stay
fully inside the hardened JVM.
