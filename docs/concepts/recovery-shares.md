# Concept: k-of-n recovery shares (Shamir secret sharing of the recovery code)

*Status: draft, December 2026 (revision 1, with the findings of an adversarial self-review folded
in, section 16). Nothing in it is built. It adds a second **form** of the recovery code of
[unlock-and-recovery.md](unlock-and-recovery.md) (section 3.3) and DESIGN 9.12: instead of one sheet,
the 32-byte recovery secret is split into `n` paper shares, any `k` of which give it back. The vault
file does **not** change: no new slot kind, no new `user_version`, no new reader rule. Section
numbers of the form "DESIGN 9.12" refer to [DESIGN.md](../../DESIGN.md), "F7 §4.4.1" to the format 7
specification ([docs/vault-format-7.md](../vault-format-7.md)), and "UR 3.3" to the concept
unlock-and-recovery. Sources are listed in section 20; `[n]` cites them.*

Every vault has exactly one recovery code: 256 random bits on one sheet of paper, the only way back
in when the master passphrase is forgotten. One sheet is one point of failure twice over: lost in a
fire, the vault is lost with it; found by the wrong person (together with a copy of the vault), the
vault is theirs. Shamir's secret sharing [1] removes both: the owner splits the code into, say, five
shares, keeps them in five places or gives them to five people, and any three of them restore it,
while any two reveal nothing at all. This concept specifies the construction, the paper encoding,
how shares are created, printed, combined and retired, how wrong or substituted shares are caught,
and how it relates to SLIP-0039 [2], the established standard for the same idea.

## 1. Goals and non-goals

Goals:

1. **Split the recovery secret into `n` shares with threshold `k`** (`2 ≤ k ≤ n ≤ 16`) by Shamir's
   scheme over GF(2^8). Any `k` shares give the 32-byte secret of F7 §4.4.1, which then opens the
   recovery slot exactly as a typed code does.
2. **`k − 1` shares reveal nothing about the secret**, information-theoretically (given uniformly
   random coefficients, 4.5): not a filter, not a checksum, not a hash. SECURITY.md's promise
   "every random key of the vault keeps at least 128 bits against Grover" stays literally true
   against `k − 1` colluding holders.
3. **No vault format change.** The shares are a text encoding of a value that is not in the file,
   like the code itself. Readers and writers of format 7 are untouched.
4. **Paper first.** Each share is a line of 65 characters in the alphabet and with the typing rules
   of the existing code (Crockford base32, aliases, hyphens and spaces ignored, typo located by
   group), with a per-share checksum, the share's index, the threshold and a share-set id.
5. **Wrong, mixed and substituted shares are caught when combining**, before any key derivation
   where possible, and the wrong share is named when the user brings more than `k`.
6. **Old shares die with their code.** A new recovery code, a recovery or a re-key makes every share
   of the old code useless against the current file.
7. **No new way out of the computer.** Shares are shown and printed locally; no network, no
   clipboard, no file written by Hatchlock.
8. **Pinned by known-answer vectors**, checked by the Java reference and by an independent Python
   script, as the other constructions are (section 17).

Non-goals:

* **Time-delayed emergency access** ("my sister may get in, but only if I do not object within
  seven days"). It needs a party that enforces the delay: a server that holds a key and a clock, or
  trusted hardware. Hatchlock is a local file and paper; whoever holds `k` shares and a copy of the
  vault can recover at once, and nothing local can make them wait. A delay must therefore be
  organisational (a notary or a will that releases a share), not technical. Out of scope.
* **Per-holder revocation without the others.** Shamir has no way to cancel one share; replacing the
  code and handing out a new set is the only way (8.3).
* **Groups of groups** (SLIP-0039's two-level scheme, "two of the family and one of the lawyers").
  One level only (13.3, open question 5).
* **Splitting the master passphrase or the key file.** The recovery code is the only factor that is
  meant to live on paper; the master is memorised, the key file is a file.
* **Splitting an existing code.** Shares are made only together with a new code (8.1).
* **Verifiable secret sharing with public commitments** (Feldman, Pedersen); rejected in 6.2.

## 2. What exists today

* The recovery secret `S` is 32 random bytes from the vault's DRBG. The code is
  `"spmr1:" || Crockford base32(S || first 19 bits of SHA-256("spmr1" || S))`, 55 characters in 11
  groups of 5 (F7 §4.4.1). The recovery slot wraps `DK` under
  `SK_R = HKDF-Expand(Argon2id(S, recovery salt, m, t, p), "…/slot/recovery", 64)`.
* The file holds nothing about the code except the salt, the Argon2id parameters and a sequence
  number (1 for the first code, one more for each that replaces it). There is no code id, on purpose
  (UR 3.3).
* The code is shown once, when it is made (with the vault, by `hatch recovery-code new` or
  *Security → Create a new recovery code* after a master re-entry, by the recover flow and by a
  re-key), confirmed by typing two randomly chosen groups, and then committed in one transaction
  that removes the old recovery slot. The vault holds the offered code until then and discards it on
  lock (DESIGN 9.12).
* The recover flow (`POST /api/recover/start`, `hatch recover`) reads the code, checks its checksum
  before Argon2id, opens the slot, verifies the vault and enters `RECOVERING`, which ends only with a
  new master **and a new recovery code** in one transaction.
* The print view shows the sheet alone and warns that "Save as PDF" puts the code on the disk.

Two facts of this design shape the concept. First, the application never knows the secret of an
existing code: it is held in memory only while offered. Shares can therefore only be made when a
code is made. Second, every successful recovery already replaces the code, so shares that were used
once are retired automatically.

## 3. Decisions in short

| # | Decision | Section |
|---|---|---|
| 1 | Shamir over GF(2^8) with the AES polynomial `x^8 + x^4 + x^3 + x + 1`, byte by byte; secret at `x = 0`, shares at `x = 1 … n` | 4.1, 4.3 |
| 2 | The shared value is `V = S || D` (35 bytes) with a 24-bit digest `D` of `S` **inside** the sharing, so `k − 1` shares reveal nothing about `S` or `D` | 4.2 |
| 3 | Own encoding, not SLIP-0039: one share is `"spms1:"` and 65 Crockford base32 characters in 13 groups of 5, read by the same rules as the code | 5, 13 |
| 4 | First group: 15-bit random share-set id (3 characters), threshold `k` (1 character), index `x` (1 character); human-readable | 5.1 |
| 5 | 20-bit checksum per share, over the share's own fields only | 5.1, 5.4 |
| 6 | No public commitment; the hidden digest plus the slot's 512-bit tag are the integrity checks; with `k + 1` shares a wrong one is named | 6 |
| 7 | `2 ≤ k ≤ n ≤ 16`; `n = k` allowed with a warning; suggested 2 of 3 or 3 of 5 | 7 |
| 8 | Shares are a form of a **new** code (vault creation, new code, recover flow, re-key); no splitting of an existing code, no second split of the same secret | 8.1 |
| 9 | The combined secret goes straight into the recover flow; the web app never shows it as a code | 4.4, 10 |
| 10 | One share per screen and per print job; no "print all", no copy, no file | 9 |
| 11 | Constant-time GF(2^8) arithmetic without lookup tables on secret operands | 4.6 |
| 12 | Coefficients and set id drawn from the vault's DRBG in a fixed order, so vectors pin the draw | 4.5, 17 |

## 4. Construction

### 4.1 Field arithmetic

GF(2^8) as in AES [5]: bytes are polynomials over GF(2) modulo `x^8 + x^4 + x^3 + x + 1` (`0x11B`).
Addition and subtraction are XOR. Multiplication is shift-and-add with reduction by `0x1B`. The
inverse of `a ≠ 0` is `a^254`; the inverse of 0 is not needed (it occurs only for equal indices,
which the reader refuses first) and is defined as 0 so that the operation has no branch. FIPS 197
gives two checks: `{57}·{83} = {C1}` and `{53}·{CA} = {01}` [5].

SLIP-0039 uses the same field and polynomial [2]; any GF(2^8) would do, this one has the best
supply of independent reference values.

### 4.2 The shared value

```
S = the 32-byte recovery secret (F7 §4.4.1)
D = first 3 bytes of SHA-256("spms1-digest" || S)          "spms1-digest": 12 ASCII bytes
V = S || D                                                 35 bytes
```

`V` is shared, not `S`. Each byte position of `V` gets its own polynomial of degree `k − 1`, so a
share is 35 bytes. Because `D` is inside the sharing, it is known only to someone who has already
combined `k` shares and so knows `S`; to anyone with fewer, `(S, D)` is uniformly distributed (4.3).
This is the difference to SLIP-0039, which keeps the shares as long as the secret by placing the
digest at a separate point of the polynomial and pays for it with 32 bits of information about the
secret in every `k − 1` shares (13.2).

24 bits are what fits (5.1). They are a fast pre-check and a way to name a wrong share (6.3), not
the security boundary: the recovery slot's tag (512 bits, after Argon2id) is the final judge of a
combined secret, exactly as for a typed code.

### 4.3 Splitting

```
input   S (32 bytes), k, n with 2 ≤ k ≤ n ≤ 16
draw    setId = 15 bits (4.5)
        c_1, …, c_{k−1}: each 35 uniformly random bytes (4.5)
f(x)    = V ⊕ c_1·x ⊕ c_2·x^2 ⊕ … ⊕ c_{k−1}·x^{k−1}       byte by byte in GF(2^8)
share i = (setId, k, x = i, y = f(i))  for i = 1 … n
```

Evaluation is Horner's rule from the highest coefficient. Every coefficient is used as drawn,
**including 0**, also as the leading coefficient: refusing zero coefficients (a common mistake in
implementations) would make the distribution of shares depend on `V` and leak; the uniform draw is
what makes `k − 1` shares independent of `V`. (The chance that a whole coefficient vector is zero is
2^-280 and needs no handling.)

Why `k − 1` shares reveal nothing: for any `k − 1` points with distinct non-zero `x` and any
candidate value `V*`, there is exactly one polynomial of degree `≤ k − 1` through the `k − 1` points
and `(0, V*)`; with uniformly random coefficients each of them is equally likely, so every `V*` (and
therefore every `S`) is equally consistent with what the holders see [1]. The index `x = 0` is the
secret itself and is never a share; a reader refuses index 0 (5.3).

### 4.4 Combining

Given `m ≥ k` shares with the same `setId` and `k` and distinct indices `x_1 … x_k`:

```
λ_i   = Π_{j ≠ i} x_j / (x_j ⊕ x_i)                       Lagrange coefficient at 0
V'    = ⊕_i λ_i · y_i                                       byte by byte
S', D' = first 32 bytes, last 3 bytes of V'
ok    = D' == first 3 bytes of SHA-256("spms1-digest" || S')   compared in constant time
```

If more than `k` shares are given, every further share must equal `f(x_j)` of the polynomial through
the first `k` (Lagrange evaluated at `x_j` instead of 0). The full procedure for inconsistent input
is in 6.3. `S'` is then handed to the recover flow exactly as the secret of a typed code: Argon2id,
`SK_R`, the slot's tag, the verification of the vault (F7 §5). Its code text
`"spmr1:" || Crockford(S' || check)` is computable and the vectors fix it, so that the result of a
combination can be compared with the existing recovery-code vectors; the web app never shows it,
and the command line only with an explicit flag (11, open question 2).

### 4.5 Randomness

Everything is drawn from the vault's DRBG (`Randomness.drbg()`, Hash_DRBG with SHA-256, SECURITY.md),
in this order, so that the vectors can pin the draw (17):

1. `setId`: 2 bytes, big-endian, the top bit cleared (`& 0x7FFF`).
2. `c_1`, then `c_2`, … `c_{k−1}`: 35 bytes each.

The secret `S` is drawn before, as today, when the code is offered. "Reveals nothing" holds exactly
for truly uniform coefficients; with the DRBG it holds up to the DRBG's strength (rated 256 bits),
the same assumption every key of the vault rests on.

`setId` is random and has nothing to do with `S`: it is safe to print and to show. It is not unique:
two sets of one owner share an id with probability 2^-15 per pair (13.2 for why 15 bits suffice).

### 4.6 Constant time and memory

* **Multiplication** runs a fixed eight rounds of mask-and-XOR (`p ^= a & -(b & 1)`;
  `a = (a << 1) ^ (0x1B & -(a >>> 7))`; `b >>>= 1`), no lookup table, no branch on data. Log and
  exponent tables are the usual implementation and leak operands through the cache; they are not
  used for any operand that depends on `S` or a coefficient. Inversion is `a^254` by the same
  multiplication (only public indices are ever inverted, but one code path is simpler to review).
* **Public versus secret.** The indices `x`, the threshold and the set id are public; the Lagrange
  coefficients depend only on them. Secret are `S`, `D`, `V`, the coefficients and the `y` values
  (each `y` is secret to everyone but its holder). Branches and loop bounds depend only on public
  values; the digest comparison uses `MessageDigest.isEqual`.
* **Java gives no guarantee** that the JIT keeps a branch-free method branch-free; this is the same
  residual as the rest of the code's constant-time comparisons. The Rust core uses the same
  formulation with `subtle`-style masks.
* **Memory**: `S`, `V`, the coefficients and decoded `y` values live in `byte[]` that are wiped in
  `finally`, as other secrets (DESIGN 7); typed share texts are `char[]` on the command line and, in
  the browser, strings that cannot be wiped (the same residual as the typed code today).

## 5. Share encoding on paper

### 5.1 Layout

```
bits   = setId (15) || k (5) || x (5) || y (280) || check (20)          325 bits, MSB first
check  = first 20 bits of SHA-256("spms1" || setId (2 bytes, big-endian) || k (1) || x (1) || y (35))
chars  = 65 characters: each 5 bits of `bits`, in order, from "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
text   = "spms1:" || the 65 characters in 13 groups of 5, joined by "-"
```

* **Group 1 is the header**: characters 1–3 are the set id, character 4 is the threshold `k`
  (`2` … `9`, `A` … `G` for 10 … 16), character 5 is the index `x` (`1` … `9`, `A` … `G`). All shares
  of a set start with the same four characters; the fifth counts them. A person can sort paper by
  eye.
* **Groups 2 to 12 and the first character of group 13** are `y` (56 characters).
* **The last four characters** are the checksum.
* There is no padding: 15 + 5 + 5 + 280 + 20 = 325 = 65 · 5.
* `n` is not encoded; it is printed on the sheet ("share 2 of 5"). Combining does not need it.
* The prefix `spms1:` differs from the code's `spmr1:`, and the length differs (65 against 55), so a
  share is never read as a code or the other way round.

An illustration (the secret of the first recovery-code vector of `format6-vectors.json`, set id
`0x1234`, `k = 3`, `n = 5`, coefficients `c_i` = first 35 bytes of
`SHA-512("example coefficient " || i)`; the vectors of section 17, not this example, are normative):

```
spms1:4HM31-4YR6T-S8FMX-F3PKM-Q9PDZ-R1V2D-E5QSW-N7RPE-770BA-KQHA6-RAMD0-JC6XN-F7ZXS
spms1:4HM32-YAF2B-SWF9Z-5EZDY-C78NH-CRHB6-H4V5F-HDYQD-QEG2F-A6W9G-2GEAC-W3E79-F8HX6
spms1:4HM33-HH4F0-MKQGM-TBV6V-J1J9Y-N535Q-PZ6D4-FAXKN-4TT6C-WEXPX-Y2FAZ-Q34GC-CGG8F
spms1:4HM34-AEN2K-FBXND-VFDME-69PJD-AHVR0-GXGXV-XQW88-GDCK4-TWT3R-EBHST-9FWKN-9D1TN
spms1:4HM35-5NYFR-245C6-4A9ZB-RFCE2-KC9PH-Q6DNG-3GZCG-3S6Q7-CMVWN-JSGS9-2FP4G-ANEWE
```

Any three of them combine to `S = 5966b8d0…6cf2` with `D = c62a0c`, whose code is
`spmr1:B5KBH-M7QDP-…-S6QB1`; any two combine to a value whose digest does not match.

### 5.2 Why this alphabet and not words

UR 3.3 chose Crockford base32 [4] over words for the code: a third of the keystrokes, aliases that absorb
handwriting confusions, one reader. The same reasons hold per share, and one reader for both forms
keeps the recover screen simple: it accepts a code or shares in the same field and tells them apart
by prefix or length. The cost: a 3-of-5 recovery is 195 characters typed instead of 55.

The alternative is words. SLIP-0039's 1 024-word list carries 10 bits a word, and a share of a
256-bit secret is 33 words there (13.1). Words are easier to read aloud and to write by hand, and its
checksum guarantees to detect up to three wrong words. If real users struggle with base32 shares,
a word form can be added later as a second text form of the same bits (open question 1); it changes
nothing in the construction or the vectors of `y`.

### 5.3 Reading a typed share

Rules 1 to 3 of F7 §4.4.1 apply unchanged, with the prefix `spms1:` (in any case, colon required)
instead of `spmr1:`: white space and hyphens ignored, either case, `O` as `0`, `I` and `L` as `1`,
`U` and every other character invalid with its group reported. Then:

4. Exactly 65 characters must remain (`LENGTH`).
5. The checksum must match (`CHECKSUM`). On a mismatch the reader tries every single substitution
   (65 positions × 31 other values = 2 015 candidates); if every candidate that passes the checksum
   **and** the header rules of step 6 lies in one group (1 to 13), it names that group. A false
   candidate passes with probability about 2 015 · 2^-20 ≈ 0.2 %; nothing is corrected silently.
6. Header: `k` must be 2 to 16 (`THRESHOLD`), `x` must be 1 to 16 (`INDEX`). A share that passes the
   checksum but fails here was not written by Hatchlock (or is a 2^-20 accident) and is refused.

The checksum is checked before anything is combined and before any key derivation, so a typo is
reported the moment the share is entered.

**Telling a code from a share.** In the recover field, a prefix decides; without one, 55 characters
are a code and 65 a share; any other length is a `LENGTH` error that names both expected lengths.

### 5.4 What a share reveals, and what the checks give away

* **To its holder**: the set id, `k`, its own index, and that its owner uses Hatchlock (and what
  the sheet prints: 9). Nothing about `S`.
* **The per-share checksum** is a function of the share alone. A share is independent of `S`
  (4.3), so its checksum is too. Like any checksum, it lets someone who has read most of a share
  discard wrong guesses for the rest (a factor of 2^20).
* **The digest `D`** is a function of `S`, but hidden inside the sharing: whoever does not already
  hold `k` shares learns nothing about it. Whoever holds `k − 1` shares **and** most of a `k`-th
  can use it as a second filter (2^24) without an Argon2id run.
* **Together**, someone with `k − 1` shares and all but `u` bits of the `k`-th share needs about
  2^(u − 44) Argon2id runs (1 GiB each) to find the secret. For the single code, SECURITY.md puts the
  point where its 19-bit checksum matters at "fewer than about 60 of the 256 bits unknown"; for a
  share it is fewer than about 85 bits, i.e. 17 of its 65 characters, and only for someone who
  already holds `k − 1` other shares. SECURITY.md's recovery-code row gets this sentence (phase 1).
* **Nothing computed over `S` is printed or stored outside the sharing.** This rules out a set id
  derived from the secret, a fingerprint of the set, a hash of the secret on each sheet, and public
  commitments (6.2): each would give every single holder, or a printer, an Argon2id-free verifier for
  the secret.

## 6. Integrity: wrong, mixed and substituted shares

### 6.1 What Shamir alone does not give

Shamir's scheme gives secrecy, not authenticity. Any `k` points with distinct indices interpolate to
*some* polynomial; a share that is damaged, from another set, or deliberately altered yields a wrong
secret without any error. Worse, because the scheme is linear, a holder who hands in
`y_i ⊕ δ` instead of `y_i` shifts the result by `λ_i · δ`; if the cheater then **sees** the wrong
result, they can compute the right one and keep it for themselves, while the honest holders are
left with garbage (Tompa and Woll [3]).

### 6.2 Options considered

| Option | Detects a wrong share | Names it with exactly `k` | Leaks | Verdict |
|---|---|---|---|---|
| A. Nothing: let the slot decide | yes, after one Argon2id run | no; with more shares only by Argon2id per subset | nothing | the floor, kept as the final check |
| B. Digest hidden in the sharing (`V = S || D`) | yes, before Argon2id (2^-24 miss) | no; with `k + 1` yes, without Argon2id | nothing below `k` shares | **chosen**, together with A |
| C. SLIP-0039's digest share at a separate point | yes (2^-32 miss) | as B | 32 bits of the secret to every `k − 1` holders (13.2) | rejected: breaks goal 2 |
| D. Set fingerprint on every share: a hash of all `n` shares (and so of the polynomial and `S`) | yes, even before combining | yes, by recomputing all shares | a public verifier of `S` on every sheet, without Argon2id | rejected: section 5.4's last point |
| E. Every share carries short hashes of all `n` shares | yes | yes | per-share verifiers; with `n = 16`, 52 more characters per share | rejected: length, and the partial-read filter grows |
| F. Feldman or Pedersen verifiable secret sharing (public commitments in a discrete-log group) [6][7] | yes, each share alone | yes | Feldman: `g^S`, which a quantum computer inverts; Pedersen: binding only computational | rejected: public-key cryptography, against SECURITY.md's "no public-key cryptography" and its post-quantum argument |
| G. A MAC under a key in the vault | yes | yes | — | impossible: the vault is locked when shares are needed |

Option B with A behind it gives everything the threat model needs (section 15): a wrong share cannot
make the vault open with a wrong secret (the slot's 512-bit tag decides), it is noticed before the
expensive step in all but 2^-24 of cases, and it is named as soon as one more share is brought.

**The Tompa–Woll attack** is answered by the flow, not by the cryptography: the combined value never
leaves the process that combined it. It is not shown (web app), not printed (command line, unless the
owner asks for it with a flag on their own computer, 11), not logged, not part of an error message.
An error names shares by their position and index, never a byte of the result. A cheater who hands
in an altered share learns one bit, "it did not combine", which they knew.

### 6.3 Combine procedure

Input: up to 16 typed shares, each already read by 5.3.

1. **Duplicates**: a share identical to one already entered is dropped with a note ("share 3 was
   entered twice").
2. **Set**: every share must have the set id and `k` of the first; a share that differs in either is
   refused at once (`OTHER_SET`: "this share belongs to another set (ABC, not 4HM)";
   `THRESHOLD_MISMATCH` when only `k` differs). Nothing is combined across sets. The message names
   both shares, and the user can remove any share entered so far, so that a wrong first share does
   not make every right one look foreign.
3. **Conflicts**: two shares with the same index and different `y` are both kept, marked
   (`CONFLICT`: "two different shares with index 3: one of them is wrong"), and never used together.
4. **Enough**: fewer than `k` distinct indices: `NOT_ENOUGH` with the number still needed.
5. **Fast path**: no conflicts; interpolate through the first `k` (in the order entered), check `D`,
   check that every further share lies on the polynomial. All pass: done.
6. **Search**: otherwise, every `k`-subset with distinct indices is interpolated (at most
   C(16, 8) = 12 870, well under a second) and its digest checked. Among the values that pass, the
   one whose polynomial contains the most entered shares wins; the shares not on it are named
   (`INCONSISTENT`: "share 4 does not fit the others: it is damaged, from another set with the same
   id, or was altered"). If none passes: `DO_NOT_COMBINE` ("at least one of these shares is wrong;
   with one more share Hatchlock can tell which"). If two values tie: `TWO_SETS` (two sets with the
   same id, 2^-15), the groups of shares are named, and nothing is combined.
7. **Slot**: the winning `S'` goes to the recover flow. If the slot's tag fails although the digest
   matched, the shares belong together but not to this vault's current code: "These shares do not
   open this vault. They may be from an older recovery code (this vault is at recovery code 4) or
   from another vault." The sequence number comes from the slot's public parameters (untrusted
   before the vault is verified, and used only for this message).

The message for an `INCONSISTENT` share also says what it may mean for security: a share that passes
its own checksum but does not fit was most likely written by something other than Hatchlock, so the
owner should ask its holder how it was kept. The recovery proceeds with the shares that fit.

## 7. Parameters

* `2 ≤ k ≤ n ≤ 16`. Sixteen keeps the index in one character and matches SLIP-0039's limit.
* `k = 1` is not offered: it would be `n` copies of the secret. A user who wants copies of the sheet
  prints the single code twice.
* `n = k` is allowed with a warning: "If any one share is lost, the code is lost." The default
  suggestions are **2 of 3** (the owner keeps two in different places, a trusted person the third;
  neither place alone suffices) and **3 of 5** (family or friends).
* The dialog explains `k` in both directions: "any 3 of these 5 can open your vault together with a
  copy of the vault file; any 2 cannot, and losing 2 is safe".
* Only one form at a time: a code is either one sheet or one set of shares. There is no single
  sheet "as well", because its existence would make the threshold meaningless.

## 8. Lifecycle

### 8.1 Shares are a form of a new code

Shares can be chosen wherever a code is made: with a new vault, *Create a new recovery code*, at the
end of the recover flow, and in a re-key. The steps are those of DESIGN 9.12 with the form chosen
first:

1. The vault offers a new secret `S` (as today), splits it (4.3) and holds `S`, the set id and the
   shares as the offered code, discarded on lock.
2. The shares are shown one at a time (9); each can be printed or written down.
3. **Confirmation**: for every share, the user types one group chosen at random from groups 2 to 13
   (the header group is checked by eye), compared as typed with the aliases. One group per share
   rather than the code's two: a set with `n > k` tolerates the loss of `n − k` shares; with `n = k`
   two groups per share are asked.
4. The commit is the existing one: new recovery slot (new salt, sequence + 1), old slot removed, one
   transaction. Nothing in the slot says that the code is split (no format change).

Splitting an **existing** code is not offered: the application does not have its secret, so the
user would have to type the code in (putting it on the computer again), and a second split of the
same secret would leave the first set valid beside it. A user who wants shares makes a new code in
share form; the old sheet becomes useless with the commit.

### 8.2 After a new code, a recovery or a re-key

Each of them writes a new recovery slot with a new secret. Old shares then interpolate to the old
secret, pass their digest, and fail at the slot's tag: step 7 of 6.3 says so and names the current
sequence number. As with the code (DESIGN 9.12, "What a new code or a recovery does not do"), old
shares still open **copies of the vault made before**, and those copies hold the same `DK` until a
re-key. Every flow that retires a set of shares ends with the list of known copies and the offer to
move them to the trash, as it does for the code today.

A successful recovery with shares therefore retires the set it used: every holder's sheet is
outdated, and the recover flow offers the new code in share form with the same `k` and with `n` set
to the highest index seen (the user can change both). This is intended: the combining computer has
seen `k` shares and the secret, and those should not stay valid.

### 8.3 Revoking a holder

A holder who should no longer hold a share (a falling-out, a lost sheet that may have been found)
cannot be cut out alone. The owner makes a new code in share form and hands out the new set; the old
set opens nothing in the current file. If the holder may also have a copy of the vault file, or `k`
old shares and an old copy are in reach of the same person, the advice is a re-key (DESIGN 9.20),
which the dialog offers.

### 8.4 Testing a set (later, phase 4)

Users should check now and then that their shares still work, but a recovery replaces the code and
retires the set. A test mode on the **unlocked** vault, after a master re-entry, would combine the
shares, open the recovery slot, compare the `DK` it yields with the vault's in constant time, wipe
everything and report "these shares open recovery code 4". It exposes the shares and `S` to a
computer that already holds `DK`, which adds little. Proposed as phase 4 (open question 4); the same
test would serve the single code.

## 9. Showing and printing

* **One share per screen and per print job.** The print view contains exactly one share (and its
  sheet text); the other shares are not in the page. There is no "print all", so that a single
  "Save as PDF" or a single spooled job never holds a whole set.
* **What a sheet says**: "Hatchlock recovery share", the vault name, the date, "recovery code 4",
  "share 2 of 5, any 3 together restore the code", an optional holder label typed by the owner (not
  stored; printed only), the share in 13 groups, and instructions for the holder: what this is; that
  it alone opens nothing; to keep it offline and not to photograph it; to hand it over only in person
  or as the owner's written instructions say; never to type it into a website, an e-mail, a chat or
  anything but Hatchlock on the computer with the vault; that nobody from Hatchlock will ever ask for
  it (there is no Hatchlock service).
* **Printing advice** on the screen before the first print: a printer connected directly or on the
  home network, not a cloud or office printer that stores jobs; or write the shares by hand. The
  "Save as PDF" warning of the code applies per share.
* **No clipboard**: no copy button for shares, as for the code. **No network**: the print view uses
  the app's existing content security policy and loads nothing from outside. **No file**: Hatchlock
  writes no share to disk.
* **Lock during the ceremony**: the idle lock and the lock on wake discard the offered set as they
  discard an offered code; the next screen says that every sheet of set `4HM` already printed opens
  nothing and should be destroyed. The keep-alive on real activity of the code screens applies.
* **Accessibility**: shares are read out by screen readers group by group, as the code is
  (docs/accessibility.md); the header group is announced as "set 4 H M, needs 3, share 1".

## 10. User flows: web app

**Creating** (new vault, *Security → Create a new recovery code*, recover flow, re-key):

1. "How do you want to keep the recovery code?" — *One sheet* (default, as today) or *Split into
   shares*.
2. For shares: `k` and `n` with the two suggestions and the explanation of section 7; optional
   holder labels.
3. Share 1 of `n`: the share, *Print this share*, *Next*. Repeated for every share.
4. Confirmation: one group of each share (8.1).
5. Commit; then, as today, the list of old copies (8.2).

**Recovering** ("Forgot your master passphrase?"):

1. One field: "Recovery code or recovery share". A code works as today.
2. The first share switches the screen to share mode: a list of the accepted shares ("set 4HM,
   share 2 — needs 3"), the field for the next one, and how many are still needed. Every share is
   read on entry (5.3) and checked against the set (6.3, steps 1 to 4); errors are shown at the share.
3. With `k` shares: *Continue*, and the hint "If you have more shares, adding them lets Hatchlock
   find a wrong one."
4. *Continue*: combine (6.3), Argon2id, the slot, `RECOVERING`, then the existing steps (new master,
   new code in the form of the user's choice, 8.2).

The combined secret is never shown. Shares are held by the browser only until *Continue* is sent
and then cleared from the form; the server holds nothing between requests (12).

## 11. User flows: command line

* `hatch init --recovery-shares 3/5` and `hatch recovery-code new --shares 3/5`: as the code (a
  terminal is needed; one share at a time with "press Enter for the next share", the screen cleared
  between shares where the terminal supports it, then one group of each typed back). The scrollback
  warning of the code applies. Without a terminal, nothing is created unless
  `--print-recovery-shares` is given; then the shares go to standard output, one per line, and
  everything else to standard error.
* `hatch recover`: "Recovery code or share:" without echo; a share leads to "share 2 of set 4HM
  accepted; 2 more needed" and further prompts; an empty line after `k` shares continues.
* `hatch recovery-shares check`: reads one share without echo, needs no vault, and prints its set
  id, threshold and index or the typo and its group. A holder can verify their own copy; it reveals
  nothing about the secret.
* `hatch recovery-shares combine --print-recovery-code` (open question 2): combines shares without a
  vault and prints the `spmr1:` code on standard output. Without the flag the command refuses (exit
  code 2). It exists for one case: an owner who wants to turn shares back into a single sheet on a
  computer they trust; everyone else uses `hatch recover`.
* `hatch recovery-code` (status) is unchanged: number and date; the form is not stored (open
  question 3).

## 12. API sketch

* `POST /api/recovery-shares/read` `{"share": "…"}` → `{"setId": "4HM", "threshold": 3,
  "index": 2}` or `400 RECOVERY_SHARE_TYPO` with `problem` (`LENGTH`, `CHARACTER`, `CHECKSUM`,
  `THRESHOLD`, `INDEX`) and `group` (1 to 13). Stateless; allowed before unlock like the recover
  start; it computes only what a holder can compute offline.
* `POST /api/recover/start` accepts `{"shares": ["…", …]}` (at most 16) instead of `{"code": "…"}`.
  New errors: `400 RECOVERY_SHARES` with `problem` (`OTHER_SET`, `THRESHOLD_MISMATCH`, `CONFLICT`,
  `NOT_ENOUGH` with `needed`, `DO_NOT_COMBINE`, `INCONSISTENT`, `TWO_SETS`, `TOO_MANY`) and
  `shares` (the positions concerned). `WRONG_RECOVERY_CODE` (401) gets `"shares": true` and the
  current `sequence`. An `INCONSISTENT` share that was set aside while the rest combined is reported
  in the success answer as `"setAside": [4]`.
* The endpoints that offer and confirm a code take `{"form": "shares", "threshold": 3, "count": 5}`
  and answer with the `n` shares; confirmation takes `[{"share": 2, "group": 7, "typed": "…"}]`;
  `RECOVERY_CODE_CONFIRMATION` names the share and the group.

## 13. Relation to SLIP-0039

### 13.1 What SLIP-0039 is

SLIP-0039 [2] is SatoshiLabs' standard for Shamir backups of wallet seeds, implemented by several
hardware wallets and by a reference Python library [8]. In short: a master secret (128 to 256 bits)
is first encrypted with an optional passphrase (a four-round Feistel network over PBKDF2-HMAC-SHA256
with an iteration exponent); the result is split by Shamir over GF(2^8) with the AES polynomial, in
two levels (groups, each with its own member threshold, and a group threshold); the secret sits at
`x = 255` and a digest share at `x = 254` holding `HMAC-SHA256(R, secret)[:4] || R`; each share is
encoded as words of a 1 024-word list (10 bits each) with a 15-bit identifier, the parameters, the
padded share value, and an RS1024 checksum (three words) that is guaranteed to detect up to three
wrong words. A share of a 256-bit secret is 33 words.

### 13.2 Comparison

| | SLIP-0039 | This concept |
|---|---|---|
| Field, polynomial | GF(2^8), AES polynomial | same |
| Limits | 16 members, 16 groups | 16 shares, one level |
| Integrity | digest share at `x = 254`, 32 bits | digest inside the shared value, 24 bits; the slot's tag behind it |
| `k − 1` shares reveal | 32 bits of the secret (below) | nothing |
| Encryption layer | Feistel with PBKDF2, optional passphrase | none: Argon2id sits in front of the slot already |
| Text | 33 words of 1 024 (about 200 letters; 4-letter prefixes unique) | 65 characters of base32, the code's rules and aliases |
| Checksum | RS1024, detects ≤ 3 errors with certainty | 20-bit hash, 2^-20 miss; consistent with the code |
| Identifier | 15 bits, random | 15 bits, random |
| Interoperability | wallets and libraries can combine shares | the Python script of this repository (17) |

**The 32 bits.** In SLIP-0039, with threshold `T`, the polynomial is fixed by `T − 2` random shares,
the digest share `D || R` (`R` random, `L − 4` bytes for an `L`-byte secret) and the secret. Count the
free random bytes: `L(T − 2) + (L − 4) + L = LT − 4`. `T − 1` shares fix `L(T − 1)` of them, leaving
`L − 4` bytes, i.e. `8L − 32` bits of uncertainty about an `8L`-bit secret: given `T − 1` shares, a
candidate secret determines the polynomial and so `D || R`, and only one candidate in 2^32 satisfies
the digest. For a 256-bit secret, 224 bits remain, 112 against Grover, below the 128 that SECURITY.md
promises for every random key without counting Argon2id. Practically harmless (224 bits are not
searchable), but it would turn a literal promise into a footnote. Appending the digest to the shared
value costs three bytes per share and keeps the promise.

### 13.3 Decision: own encoding, borrowing SLIP-0039's choices

* **As-is: no.** It would bring a passphrase layer with PBKDF2 that has no role here (with an empty
  passphrase it is obfuscation), two-level groups, a new 1 024-word list, RS1024, and the 32-bit leak,
  for one gain: that wallet tools could combine Hatchlock shares. That gain is doubtful (a wallet
  would treat the result as a wallet seed) and its risk is real (shares typed into wallet software or
  websites that "recover SLIP-39").
* **A subset** (one group, no passphrase, iteration exponent 0): still the digest leak, the word list
  and the Feistel step to be implemented bit-exactly, and still 33 words; the interoperability gain
  shrinks to "the library combines it". Rejected.
* **Own encoding**: the code's alphabet, reader and typo locator; perfect secrecy below `k`; the
  same field, polynomial, limit of 16 and 15-bit random identifier as SLIP-0039, so that its review
  history on those choices carries over. Independent combination is guaranteed by the specification
  and a standard-library Python script in the repository instead of by a foreign tool.

## 14. Out of scope

* **Time-delayed emergency access** (section 1): not enforceable locally. A user who wants a
  "dead man's switch" gives the shares to people and institutions whose rules supply the delay.
* **Proactive refresh** (new shares for the same secret that make the old ones useless): impossible
  without collecting `k` shares and making the old ones unusable, which is what a new code does.
* **Shares on hardware** (smart cards, wallets): out of scope; nothing prevents a holder from storing
  the 65 characters elsewhere, against the sheet's advice.
* **Remote combination** (holders sending shares to the owner): not supported by any flow; the sheet
  advises against it (15, T4).

## 15. Threat model

Assets: the recovery secret `S` and through it `DK` (with a copy of the vault file). Assumptions:
the computer that creates or combines shares is not compromised (DESIGN 1); the DRBG is sound; the
vault file's slot and manifest work as specified (F7).

| # | Attacker | Has | Gets |
|---|---|---|---|
| T1 | one share holder | one share | nothing about `S` (4.3); learns `k`, the set id, the sheet text |
| T2 | `k − 1` colluding holders | `k − 1` shares | nothing about `S`, information-theoretically; 256 bits, 128 against Grover |
| T3 | `k` colluding holders, or anyone who collects `k` sheets | `k` shares | `S`; with a copy of the vault (the owner's computer, a backup, a synced folder) the recover flow and `DK`. **Accepted**: that is the threshold. The parameter dialog says that `k` holders with access to a vault copy can open it |
| T4 | social engineer | messages to holders ("I lost my vault, send me a photo of your share") | `S` if `k` holders comply. The real-world attack on any threshold scheme; answered by the sheet's instructions (9) and by the owner's choice of `k` and holders. **Residual** |
| T5 | spy on the printer or print path | the print jobs | every share printed through it, so `S` if `≥ k` were printed there. Advice: home printer or handwriting (9); one job per share stops only accidental bundling. **Residual** for office and cloud printers |
| T6 | malware on the creating or combining computer | everything shown or typed | `S` (as for the code). Out of scope (DESIGN 1). A combination on an untrusted computer that is cancelled leaves the set valid; the screen advises a new set in that case |
| T7 | holder with an altered share | their share and the ability to hand in something else | denial of that share: detected (6.3) before Argon2id in all but 2^-24 of cases; named with `k + 1` shares; cannot make a wrong secret open the slot (512-bit tag); cannot learn `S` by Tompa–Woll, because the result is never shown (6.2) |
| T8 | someone who replaces sheets in storage | write access to some storage places | as T7 for each replaced sheet; replacing `n − k + 1` sheets denies recovery. Answered by testing (8.4) and by the per-share `check` command |
| T9 | partial reader (a photo, a glimpse) | parts of shares | nothing unless they also hold `k − 1` whole shares; then 2^(u − 44) Argon2id runs for `u` unknown bits of the last share (5.4) |
| T10 | finder of outdated shares | `k` shares of an older code | nothing in the current file; the old secret opens copies of the vault made before that code was replaced, with the same `DK` until a re-key (8.2) |
| T11 | mixer (honest error) | shares of two sets | refused by set id; on an id collision (2^-15) by the digest and `TWO_SETS` (6.3) |
| T12 | tampered vault file | write access to the file | as today: cannot plant a recovery slot without `DK`; can make recovery fail (denial) |
| T13 | quantum attacker, later | `k − 1` shares, a vault copy | nothing: `k − 1` shares carry no information; the slot as in SECURITY.md |

## 16. Attacker review

### 16.1 Self-review

An adversarial pass over sections 4 to 12 by the author, with the answers folded into this revision.
Severity as in the other concepts: critical, high, medium, low.

| # | Finding | Sev. | Answer (section) | Residual |
|---|---|---|---|---|
| 1 | A per-share or per-set value computed over `S` (fingerprint, hash, derived set id) gives every holder an Argon2id-free verifier and breaks "`k − 1` reveal nothing" | high | digest only inside the sharing; set id random; checksum over the share alone (4.2, 5.4, 6.2) | none |
| 2 | SLIP-0039's digest share leaks 32 bits to `k − 1` holders | medium | own construction with the digest appended to the shared value (13.2) | three bytes more per share |
| 3 | Refusing zero coefficients ("so that the polynomial has full degree") biases the shares and leaks | medium | coefficients used as drawn; explicit rule and a test with a stub DRBG that returns zeros (4.3, 17) | none |
| 4 | Index 0 is the secret; a reader that accepts index 0 lets a crafted "share" be the secret and, worse, a generator bug that emits `x = 0` would print the secret | high | generator uses `1 … n`; reader refuses 0 (`INDEX`); vector with a crafted index-0 share (4.3, 5.3, 17) | none |
| 5 | Tompa–Woll: a cheater who sees the wrong result computes the right secret | high | the combined value is never shown, logged or put in an error; CLI output only by explicit flag on the owner's computer (6.2, 11) | the flag, if the owner chooses it (open question 2) |
| 6 | Table-based GF(2^8) multiplication leaks operands through cache timing during split and combine | medium | mask-and-XOR multiplication, no tables on secret operands (4.6) | JIT behaviour, as for other constant-time code |
| 7 | Printing all shares in one job (or one "Save as PDF") puts a whole set in one spool file or one PDF | high | one share per page and per job, no "print all" (9) | a user who saves every share as a PDF; warned per share |
| 8 | Splitting the same secret twice leaves both sets valid; a holder of the old set still counts | medium | shares only with a new secret; no split of an existing code (8.1) | none |
| 9 | A successful recovery leaves the shares valid although the combining computer saw them | medium | the recover flow always replaces the code (existing rule); new set offered (8.2) | holders keep outdated sheets; harmless against the current file |
| 10 | Old shares plus an old vault copy still give `DK` | medium | same as the code: list of copies, re-key advice (8.2, 8.3) | as DESIGN 9.12 |
| 11 | Social engineering of holders is the cheapest attack | medium | sheet instructions; dialog text on choosing holders (9, 15 T4) | inherent in any threshold scheme |
| 12 | With exactly `k` shares a wrong one cannot be named; the user may give up | low | message asks for one more share; with `k + 1` the search names it (6.3) | `n = k` sets cannot name it |
| 13 | Subset search over many shares could pick a false polynomial (2^-24 per subset, up to 12 870 subsets) | low | the most-supported polynomial wins; ties refuse; the slot's tag is final (6.3) | at worst one extra Argon2id run that fails |
| 14 | 15-bit set id collides between two sets of one owner | low | digest and `TWO_SETS` (6.3); ids are a sorting aid, not a security property | none |
| 15 | The pre-unlock `read` endpoint could become an oracle | low | it computes only the share's own checksum and header, which a holder computes offline; stateless (12) | none |
| 16 | A 65-character share typed `k` times invites typos and abandonment | low | typo located by group on entry; shares read one by one; word form as a later option (5.2, 5.3, open question 1) | real-user feedback pending |
| 17 | Shares without the vault name encoded could be typed into the wrong vault | low | digest passes, slot fails with "another vault or an older code" after one Argon2id run; the sheet prints the vault name (6.3, 9) | one Argon2id run |
| 18 | The lock during a share ceremony leaves printed sheets of a set that never became the code; a holder could later think they are valid | low | lock message names the set id to destroy; combining such shares fails at the slot with the "older code or another vault" message (9, 6.3) | a confused holder |
| 19 | Confirmation of one group per share does not catch a printer that alters other groups | low | per-share checksum catches accidental changes at recovery; a malicious printer is T5; testing (8.4) | until phase 4 |
| 20 | A wrong or crafted share entered first defines the set, so every genuine share is refused as `OTHER_SET` or `THRESHOLD_MISMATCH` | low | the message names both shares; any entered share can be removed (6.3 step 2) | none |

The high findings a naive design would leave open (#1, #4, #5, #7) are closed by rules of this
design; none is accepted.

### 16.2 Points for an independent review

* The claim of 4.3 under the DRBG assumption, and that the appended digest leaves `(S, D)` uniform
  for `k − 1` shares (an argument, not a proof written out here).
* The count of 13.2 against SLIP-0039's own text and reference code.
* Whether 24 bits of digest and 20 bits of checksum are the right split of the 44 spare bits.
* The combine procedure of 6.3 against adversarial input: every error path must be free of
  result-dependent output.

## 17. Test vectors and tests

A new file `src/test/resources/vectors/recovery-shares-vectors.json`, produced by the Java reference
and checked by `RecoverySharesVectorsTest` and by `check_recovery_shares_vectors.py` (standard library only:
`hashlib` and a few lines of GF(2^8)), listed in the vectors README. As for the other files, a
mismatch is a finding, and the vectors are never written anew to make it go away.

| Key | Each item | Fixes |
|---|---|---|
| `gf256` | `mul`: pairs `a`, `b`, `product` (FIPS 197's `57·83 = C1` and `53·CA = 01`, 0, 1, `FF`); `inverse`: 256 bytes, the inverse of every byte (0 → 0) | the field |
| `splits` | `name`, `secret`, `digest`, `value` (`V`), `setId`, `threshold`, `count`, `coefficients` (hex, 35 bytes each), `shares` (`index`, `y`, `check`, `text`), `codeText` | split and encoding |
| `draws` | `name`, a DRBG output stream given as `seed` (generated as `SHA-512(seed || uint32 i)`, as in `format7-vectors.json`), `threshold`, `count`, the `setId` and `coefficients` it yields, `shares` | the draw order of 4.5 |
| `combines` | `name`, `typed` (list), `secret`, `codeText`, `setAside` | combination from every kind of subset, typed forms (prefix or not, case, aliases, white space, line breaks), duplicates, extra consistent shares, one inconsistent extra share |
| `combinesInvalid` | `name`, `typed`, `problem`, `shares` | `OTHER_SET`, `THRESHOLD_MISMATCH`, `CONFLICT`, `NOT_ENOUGH`, `DO_NOT_COMBINE` (a share with a recomputed valid checksum and an altered `y`), `INCONSISTENT` with exactly `k + 1`, `TWO_SETS`, `TOO_MANY` |
| `sharesInvalid` | `typed`, `problem`, `group` | `LENGTH`, `CHARACTER` (incl. `U` and U+00A0), `CHECKSUM` with and without a located group, `THRESHOLD` (`k` = 0, 1, 17), `INDEX` (`x` = 0, 17), a code typed where a share is expected and the reverse |

Every `splits` and `combines` vector of a secret that also appears in `recoveryCode` of
`format6-vectors.json` has the same `codeText` there, so that the chain share → secret → code → slot
is pinned end to end by vectors that already exist. Splits cover `k = 2` with `n = 2` and `n = 16`,
`k = 16` with `n = 16`, the secrets `00…00` and `FF…FF`, and a coefficient vector of zeros (finding
3).

Other tests:

* **Properties** (random secrets, `k`, `n`): every `k`-subset combines to the secret; every
  `(k − 1)`-subset together with `(0, V*)` for a random `V*` interpolates to a polynomial of degree
  `≤ k − 1` (the counting argument of 4.3 made executable); a share altered in one byte with a
  recomputed checksum is detected by the digest or named by 6.3 when `k + 1` shares are given;
  the combine procedure is independent of the order of input except for the reported positions.
* **Field**: the constant-time multiplication equals a table-based reference on all 65 536 pairs;
  `a · a^254 = 1` for every `a ≠ 0`.
* **Distribution**: for a fixed secret and `k = 2`, the byte values of share 1 over 2^20 splits pass
  a chi-squared test for uniformity, and the same for a second secret; a test that fails is a bug in
  the draw (finding 3).
* **Reader**: random strings pass the checksum and header rules with probability near 2^-20 · 15/32 ·
  16/32 (tested on 2^23 samples, as the code's checksum is).
* **No leak in output**: the error messages and API answers of all `combinesInvalid` vectors contain
  no byte of `S`, `D` or `V` in any encoding (hex, base32, base64), checked by search.

## 18. Phases

**Phase 1, construction and specification.**

* `RecoveryShares` (field, split, combine procedure of 6.3, encoding and reader), the vectors file,
  `RecoverySharesVectorsTest`, `check_recovery_shares_vectors.py`, the README row.
* F7 gets a section 4.4.2 "Recovery shares" with 4.1 to 4.5 and 5 of this concept (a text form of a
  value outside the file, like 4.4.1; the file itself is unchanged); SECURITY.md's recovery-code row
  gets the shares and the sentence of 5.4.
* Acceptance: Java and Python pass the vectors in CI; the property, field, distribution and reader
  tests pass; a reviewer confirms that no method of the field takes a table lookup indexed by a
  secret operand and that `S`, `V` and the coefficients are wiped in `finally`.

**Phase 2, vault service and command line.**

* The offered code holds a set of shares; the recover flow accepts shares; `hatch init
  --recovery-shares`, `hatch recovery-code new --shares`, `hatch recover` with shares, `hatch
  recovery-shares check`; the re-key offers shares.
* Acceptance (end-to-end on a fresh vault): create 3-of-5; `hatch recover` with shares {1, 3, 5}
  reaches `RECOVERING` and ends with a new code; shares {1, 2} say "1 more needed" without an
  Argon2id run; a share of another set is refused before any combination, naming it; four shares of
  which one has an altered `y` and a recomputed checksum recover and name the altered one; after
  `hatch recovery-code new` the old shares fail with the message naming the current sequence number
  after exactly one Argon2id run; a lock during the ceremony leaves the vault byte-identical; without
  a terminal and without the flag nothing is created and the exit code is 2.

**Phase 3, web app.**

* The form choice in every flow that makes a code, the share screens, the print view, the recover
  screen with share mode, the API of section 12, the user guide and backup documentation.
* Acceptance: the print view's DOM holds exactly one share's text and no other share (checked in a
  browser test for every index of a 3-of-5 set); no copy control on any share screen; no request to
  another origin during the ceremony (CSP report and network log empty); the idle lock discards the
  offer and shows the destroy message with the set id; recovering with shares in the browser and
  finishing gives a vault that opens with the new master; the accessibility check of
  docs/accessibility.md passes for the share screens.

**Phase 4, testing a set (if the owner agrees, open question 4).**

* Acceptance: on an unlocked vault after a master re-entry, a valid set reports its code number and
  leaves the vault byte-identical; a set of an older code reports "older code"; nothing is written,
  and the shares and `S` are wiped.

## 19. Open questions for the owner

1. **Words as a second text form?** Base32 is proposed (one reader for codes and shares, 65
   keystrokes per share). A word form (for example SLIP-0039's list, 33 words per share) is easier to
   write by hand and read aloud. Recommendation: base32 now, words only if users ask.
2. **`hatch recovery-shares combine --print-recovery-code`**: offer it (turn shares back into a sheet
   on a trusted computer), or only `hatch recover`? Recommendation: offer it, flag required, command
   line only; the web app never shows a combined code.
3. **Record the form in the slot meta** (a writer-only key `shares: {"threshold": 3, "count": 5}`,
   readers ignoring it, as the device-slot concept does for its keys), so that *Security* can say
   "recovery code 4, as 3-of-5 shares"? It is not readable before unlock and so does not help the
   recover screen. Recommendation: not now, to keep the format text untouched; the sheets say it.
4. **Testing a set on the unlocked vault (8.4, phase 4)**, and the same for the single code?
   Recommendation: yes; it is the only way to check shares without retiring them.
5. **Groups of groups** (SLIP-0039's two levels)? Recommendation: no; one level covers "owner plus
   family" with 2-of-3 and 3-of-5, and two levels double the explanations.
6. **Confirmation effort**: one group per share (two when `n = k`), or two groups for every share as
   for the code? Recommendation: one; a 3-of-5 set then asks for five groups.

## 20. Sources

1. A. Shamir, "How to share a secret", *Communications of the ACM* 22(11), 1979.
2. SatoshiLabs, *SLIP-0039: Shamir's Secret-Sharing for Mnemonic Codes*,
   https://github.com/satoshilabs/slips/blob/master/slip-0039.md
3. M. Tompa, H. Woll, "How to share a secret with cheaters", *Journal of Cryptology* 1(2), 1988.
4. D. Crockford, *Base 32*, https://www.crockford.com/base32.html
5. NIST, *FIPS 197: Advanced Encryption Standard (AES)*, section 4 (finite field arithmetic).
6. P. Feldman, "A practical scheme for non-interactive verifiable secret sharing", FOCS 1987.
7. T. P. Pedersen, "Non-interactive and information-theoretic secure verifiable secret sharing",
   CRYPTO 1991.
8. Trezor, *python-shamir-mnemonic* (reference implementation of SLIP-0039),
   https://github.com/trezor/python-shamir-mnemonic
