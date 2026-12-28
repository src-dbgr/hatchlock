# Concept: key slots, passkey unlock, recovery and re-keying

*Status: draft, December 2026 (revision 6: owner decisions of section 17
applied; findings of two rounds of adversarial review of the localhost move
and of the review of updates and migration folded in).
Phase 0 (lock on wake, the 5-minute idle lock and the instance file in a
private local folder) shipped in Hatchlock 1.3.2; DESIGN.md describes it as
built. Phase U, the compatibility release, is implemented for the next minor
release after 1.4.0 (version 1.5; this document called it "1.4" before 1.4.0
was taken by another release): `TOO_NEW` (DESIGN 9.11), the starter side of
`proto=2` with challenge v2, `hatch vaults restore` and the conflict-copy list
(DESIGN 9.4), draft releases (docs/RELEASING.md), the fixture harness
(`src/test/resources/fixtures/`) and the MSI downgrade check (15.1). Phase 1
(vault format 6, section 16) is implemented on the integration branch for 2.0;
DESIGN.md section 9 and the format 6 specification described it as built (historical: the key
slots now live on in format 7, [docs/vault-format-7.md](../vault-format-7.md), section 4, and
Hatchlock no longer reads or updates older formats; the update, pre-update copies, the grace
period and the lock and instance files in the vault folder described below are gone). Phase 2 (the mandatory recovery code, section 16) is implemented on the integration
branch as well: the code, its slot, the mandatory step with the grace period, the restricted
recover state, `hatch recover` and `hatch recovery-code` (DESIGN 9.12). Phase 4 (re-key and guided
rotation, section 9) is implemented after 2.2.0, as DESIGN 9.20 describes, with three decisions this
concept left open or could not foresee: the rotation list is derived instead of stored as a list of ids (9.2,
step 4), a re-key of this version removes passkey and device slots with the user's consent (9.2 step 3), and the forget step removes every previous password of the entries from before the
re-key (9.3). Phase 5 (memory hardening: `PR_SET_DUMPABLE` and `RLIMIT_CORE` through the Foreign Function
API, section 11) is implemented after 2.2.0, as DESIGN 7.2 describes, for the app, `hatch` and the relay; on
Windows nothing is done (DESIGN 7.2 says why). Phase 3 (passkey slots) is implemented after 2.3.0, as DESIGN 9.22
describes; section 16 lists the details this concept left open and what is not built. Everything else here is not implemented yet. Section numbers of the form
"DESIGN 9.1" refer to [DESIGN.md](../../DESIGN.md), which describes what the code
does.*

This concept replaces the single wrapped data key of format 5 by several **key
slots**, each of which opens the same data key `DK`. It adds three kinds of slot
(passkey via WebAuthn PRF, recovery code, and a device key for the native apps),
makes the master passphrase
optional, makes a recovery code mandatory, moves the web app from
`http://127.0.0.1` to `http://localhost`, and adds re-keying with a guided
rotation of passwords, locking on wake from sleep, further hardening of keys in
memory, and rules for painless updates.

## 1. Goals and non-goals

Goals (decided by the owner):

1. Several slots wrap the same random `DK`: master passphrase (optional),
   passkeys (several), recovery code. Daily unlock without typing the master.
2. Setting, changing or removing the master after unlocking with a passkey,
   without the old master.
3. "Forgot password": recovery with a recovery code, which can be regenerated.
4. Re-key (new `DK`) when a leak is suspected, with a guided rotation of every
   password.
5. An optional mandatory hardware factor, consistent with the existing key
   file.
6. Locking immediately on sleep, lid close and screen lock.
7. Further protection of `DK` in memory, and a frank statement of what no
   design prevents.
8. Updates are painless and never break anything for users (section 15).

Non-goals:

* **No server, no account, no e-mail reset.** Everything needed to open a vault
  is in the vault file plus what the user holds. Losing every slot secret loses
  the vault; that is the price of having no third party.
* **No secret sharing** (Shamir) of the recovery code in this concept, and no
  "trusted contact" recovery. Splitting the recovery code into k-of-n paper
  shares is specified in [recovery-shares.md](recovery-shares.md) as a second
  form of the code, without a new slot type or a format change.
* **No public-key cryptography in the vault** (SECURITY.md, *Post-quantum
  cryptography*). WebAuthn uses public keys internally; Hatchlock does not verify
  assertion signatures and stores no public key (7.2, 9.5).
* Detecting a rollback of the *whole* file stays out of scope (DESIGN 9.7).

## 2. Key hierarchy with slots

```
DK        = 64 random bytes, created once per vault (unchanged, DESIGN 9.1)
RK        = HKDF-Expand(DK, "…/v1/vault/record-key", 64)          (unchanged)
SK_i      = slot key of slot i, derived from what the user holds (section 3)
wrapped_i = seal(SK_i, aad_i, DK)                                  one per slot
```

`seal` is the record encryption of DESIGN 9.2. Opening `wrapped_i` is the check
of the slot secret: a wrong secret fails the 512-bit tag, so every slot gives a
clean "wrong …" error and never a silently wrong `DK`. Records, the keyring and
password derivation stay as they are; only how `DK` is reached changes.

**Consequence that runs through this whole document: the vault is exactly as
strong as its weakest slot.** Every slot is a complete way to `DK`. Adding a
slot can only add attack surface; it never makes another slot stronger.

**Consequence 2: removing or replacing a slot does not change `DK`.** As with a
master change today (DESIGN 9.1, *What a master change does not do*), whoever
holds a removed slot's secret *and* any copy of the file from before the
removal still gets `DK`, which opens the current file too. A clean break needs
a re-key (section 9).

## 3. Slot types

All labels below are new and follow the existing scheme. Existing labels
(`seed-perm-pw-mgr/v1/...`, `spm1:`, `spmk1:`, the aad `vault-dk`) never change;
format 5 vaults keep being read with them for the migration (4.5).

### 3.1 Master slot (0 or 1)

```
KEK  = Argon2id(master, kek salt, parameters)                 as DESIGN 9.1
SK_M = KEK                                                    without key file
SK_M = HKDF-Expand(HKDF-Extract(salt = key file, IKM = KEK),
                   "…/v1/vault/kek-with-keyfile", 64)         with key file (DESIGN 9.3, unchanged)
```

`SK_M` is exactly today's `UK`, so the migration re-wraps `DK` without an extra
Argon2id run (4.5). Public parameters: kek salt, Argon2id parameters, and the
key file id if the slot has a key file.

**Every change of master or key file writes a new master slot.** `SK_M` needs
`Argon2id(master)`, and the vault no longer keeps `KEK` after unlock (5.3), so
any operation that produces a master slot needs the master *typed* in that
request: set or change the master, turn the key file on, off or replace it.
The inputs are always the same: the new (or the same) master passphrase, and
optionally a key file. On a key-file vault, setting a new master after a
passkey unlock (goal 2) therefore asks for the key file too, or for an
explicit "remove the key file from this vault"; the slot is never written
silently without the factor it had.

### 3.2 Passkey slot (0 to 16)

```
PRF   = WebAuthn PRF extension, eval.first = prf salt (32 random bytes, per slot)
        → 32 bytes, computed by the authenticator
SK_P  = HKDF-Expand(HKDF-Extract(salt = slot id, IKM = PRF),
                    "…/v1/vault/slot/passkey", 64)
```

* **prf salt**: 32 random bytes per slot, stored in the slot, sent by the server
  only to the page that holds the session token, right before a ceremony.
* **credential id** stored per slot; ceremonies use `allowCredentials` with the
  stored ids, never an empty list.
* **User verification required** at creation and at every use. For roaming
  authenticators that implement PRF with CTAP2 `hmac-secret`, this is also
  cryptographic: `hmac-secret` keeps two secrets per credential, one for
  assertions with UV and one without, so an assertion without UV yields a
  different output, which fails the tag. This is specified from CTAP 2.1 on;
  for CTAP 2.0 keys it is to be verified per model. Platform authenticators
  (iCloud Keychain, Google Password Manager, Windows Hello) implement PRF their
  own way and always verify the user; whether their output depends on UV is
  not specified. The UV flag of `authenticatorData` is checked by the server
  as well (7.2), as a consistency check, not as a security boundary.
* **UV is often the device password.** Touch ID, Face ID and Windows Hello fall
  back to the device's passcode or PIN. A passkey slot is therefore at most as
  strong as "the authenticator + the device's unlock secret" (5.3, 12).
* The authenticator's public key, attestation and signature counter are not
  stored: possession is proven by the PRF output opening the slot.

No per-slot "pepper" is mixed in: it would be stored in the same row as the
wrap it protects, so it adds nothing against anyone who has the file, and
anyone without the file cannot use a PRF output anyway (7.1).

### 3.3 Recovery slot (exactly 1)

The recovery code is a random secret for printing or writing down. It does
exactly one thing: start the recover flow (5.2, 13.5). Every vault has one
(5.1).

```
secret   = 32 random bytes (256 bits, Randomness.drbg())
check    = first 19 bits of SHA-256("spmr1" || secret)
code     = Crockford base32(secret || check)  → 275 bits = 55 characters, 11 groups of 5
text     = "spmr1:" + code   (canonical form; the prefix may be omitted when typing)
SK_R     = HKDF-Expand(Argon2id(P = secret (32 bytes), S = recovery salt,
                                X = "seed-perm-pw-mgr/v1/argon2id", vault parameters),
                       "…/v1/vault/slot/recovery", 64)
```

**Length (owner decision 2: "bomb-proof").** 256 random bits: classically out
of reach, and 128 bits against Grover's search *without* relying on Argon2id,
so SECURITY.md's "every random key of the vault keeps at least 128 bits
against Grover" stays literally true.

**Encoding: Crockford base32, recommended over words.**

| | Crockford base32 | EFF Large Wordlist (12.925 bits/word) |
|---|---|---|
| Length for 256 bits + check | 55 characters, 11 groups of 5 | 20 words for 256 bits, + 1 word of check = 21 words, about 150 characters |
| Typing | 55 keystrokes; case-insensitive; `O`→`0`, `I`/`L`→`1` accepted; spaces and hyphens ignored | about three times as many keystrokes; a typo inside a word is a wrong word |
| Writing by hand, reading aloud | ambiguous glyphs mostly absorbed by the aliases | more robust |
| New dependency | none | the list exists already (DESIGN 6.1) |

Base32 is a third of the typing and fits on a printed line pair, and the
aliases absorb the usual handwriting confusions. The code is typed once in a
rare emergency, where short and forgiving matters more than pronounceable.
Words remain a possible alternative if real users struggle (18).

**Checksum: 19 bits.** It is checked before Argon2id, so a typo gets an instant
message. 55 characters hold 275 bits; 256 for the secret leaves 19, so the
checksum fills them and there are no padding bits to canonicalise. A random typo
passes with probability 2⁻¹⁹ and then fails after one Argon2id run as "wrong
recovery code", without harm. The checksum also lets someone with a partly
readable copy discard wrong candidates without an Argon2id run, by a factor of
2¹⁹; with 256 secret bits that matters only in the case below, and there
Argon2id outweighs it.

**Pointing to the typo.** On a checksum mismatch the app tries every single
substitution (55 positions × 31 other characters = 1 705 candidates) and, if
exactly one passes, highlights its group ("Check group 7"). It never corrects
silently: a false candidate passes with probability about 1 705 · 2⁻¹⁹ ≈ 0.3 %.
This works on the code the user typed and gives an attacker nothing.

**Does Argon2id still earn its place at 256 bits?** Yes, for one case: a code
that is *partly* exposed (a blurred photo, a sheet seen over a shoulder, some
groups typed in view). If an attacker knows all but 11 characters (55 bits),
`2^55` guesses through HKDF and HMAC alone take days to weeks on a GPU
cluster. Through Argon2id they do not: the checksum removes `2^19` of them,
which still leaves `2^36` runs of 1 GiB and about 1.5 s each, some 3 300 years
on one machine, and the memory per run limits how far that parallelises.
The cost is one Argon2id run per recovery, which is rare. `P` is the 32 raw
bytes, not the text. `X` is the existing associated data of `Argon2idKdf`: the
recovery salt is random and unique and the HKDF label separates `SK_R` from
every other use, so a second `X` would add a parameter to the KDF interface for
no gain.

**Nothing about the code in the file** but the salt and a sequence number.
There is no code id (a hash-derived id would be a cheap pre-filter for
guesses). The printed sheet carries the vault name, the date and the sequence
number ("recovery code 3"), so the user can tell which sheet is current.

**Regeneration** writes a new recovery slot (new secret, new salt, sequence
number + 1) and removes the old slot in the same transaction. The new code is
generated, shown and confirmed (the user types two randomly chosen groups)
**before** that transaction; until the commit the old code stays valid, so an
interrupted regeneration never leaves the user without a code. Afterwards the
old code no longer opens the current file or any later copy; it still opens
copies made before (section 2, consequence 2).

### 3.4 Additional factor: the key file

The existing key file (DESIGN 9.3) is **kept unchanged**, as an additional
factor of the master slot. Its purpose stays the same: no offline oracle for
the master passphrase. Passkey slots are possession-based by nature; the
recovery slot is standalone, since it must work when everything else is lost.

Options considered for a "mandatory hardware factor":

| Option | Verdict |
|---|---|
| A. One vault-wide factor mixed into every slot, recovery included | Rejected: losing the device loses the vault, and every slot needs one wrap per device |
| B. Key file as additional factor of the master slot (today's construction) | **Kept.** Works from the command line too |
| C. Replace the key file by a security key | Rejected: breaks existing vaults and the command line |
| D. A setting "require a device for daily unlock" (master must have a key file, synced passkeys refused by the backup-eligible flag) | Rejected: the BE flag is in unsigned `authenticatorData` and there is no attestation, so the app cannot tell a synced passkey from a device-bound one reliably |
| E. "Master + security key" as a second kind of factor | Later, if asked for (19) |

What the user can do with this design: a security key with UV *is* a hardware
factor plus a PIN whose attempts the hardware limits. A vault `{R, P…}` whose
passkeys are all on security keys, or `{M + key file, R, …}`, needs a device
for every daily unlock. The honest summary: *every daily slot needs a device;
the recovery code alone opens the vault, so keep it like a key to a safe.*

### 3.5 Device slot (0 to 16; for the native apps)

Owner decision 11 (17). The native apps for macOS and iOS (decision 10) unlock
with a key that never leaves the device:

```
device key = 32 random bytes (Randomness.drbg()), created by the native app at
             enrollment and kept only in the platform keychain of that device
             (device-only: never synchronised and never in a device backup, the
             "this device only" keychain classes; protected by the device's
             passcode or biometry, with the Secure Enclave where the platform
             offers it)
SK_D       = HKDF-Expand(HKDF-Extract(salt = slot id, IKM = device key),
                         "…/v1/vault/slot/device", 64)
```

* **What it does:** daily unlock **in the native app that holds the key**. The
  web app and `hatch` cannot use it; they show the slot (label, date, from the
  encrypted `meta` record) and can remove it, with a re-entry (5.3), for
  example after a lost phone.
* **Strength:** "the device + its passcode", like a passkey on a platform
  authenticator (3.2): whoever has the unlocked device (or its passcode and the
  device) and a copy of the file has `DK`. The key is not in the file, so the
  file alone gives nothing.
* **Re-key** (section 9) drops every device slot: the native apps enroll again
  with the new `DK`, as passkeys are touched again.
* **Not a replacement for the recovery code** (5.1): it lives on one device and
  is lost with it.
* **Never a re-entry** (5.3): a device slot unlocks for daily use only. Adding
  or removing a device slot, every other change of the slot set, export and
  re-key need a re-entry with the master or a passkey. Otherwise "the device +
  its passcode" would be enough to add a passkey of one's own or to change the
  master, the takeover 5.3 warns about.
* *To be refined by the native-app work:* how the keychain item is protected
  (Secure Enclave key wrapping the device key versus a keychain item with an
  access-control flag), what the app shows as the label, and how the app proves to the
  desktop which slot is its own. The construction of `SK_D` and the parameter
  encoding of 4.2 are fixed with format 6 (15.7, rule 1), with known-answer
  vectors like the other slots.
  The concept [device-slot.md](device-slot.md) refines these points (Secure
  Enclave key agreement, labels, the slot id as the link) without changing the
  format.

## 4. Vault format 6

### 4.1 Tables

```
vault (id = 1, token_salt, kdf_memory_kib, kdf_iterations, kdf_parallelism,
       keyring_record, state_record, manifest_record, created)    kek_salt, wrapped_dk, key_file_id dropped
slots (id BLOB PRIMARY KEY,      16 random bytes
       kind INTEGER NOT NULL,    1 master, 2 passkey, 3 recovery, 4 device
       params BLOB NOT NULL,     public parameters, canonical binary encoding (4.2)
       wrapped BLOB NOT NULL,    seal(SK, aad, DK)
       meta BLOB NOT NULL)       seal(RK, "vault-slot-meta/" || hex(id), JSON: label, created, transports)
entries, secrets                 unchanged
PRAGMA user_version = 6
```

* The vault-level KDF parameters remain: they are the format fields of vault
  tokens (DESIGN 9.1) and the default for new master and recovery slots.
* **`state_record`** = `seal(RK, "vault-state", JSON)`: everything the vault
  remembers besides entries and slots: the rotation list of a re-key (9.2),
  the date of the migration, which starts the grace period of 5.4, and future
  settings. One record, so that every piece of state is covered by the manifest
  without a new column each time.

**Plain text in the file:** the number and kinds of slots, salts (including the
recovery salt), Argon2id parameters, credential ids, the recovery sequence
number and the key file id. Anyone with the file therefore sees whether a
master slot exists, i.e. whether offline guessing is possible at all. None of
these values helps to guess a slot secret: salts are public by design. Labels
("iPhone", "YubiKey blue"), creation times and transports are in the encrypted
`meta` record: they are needed only while unlocked.

### 4.2 Slot parameters

Fixed-length fields, a version byte first, lengths as big-endian prefixes:

| Kind | params |
|---|---|
| master | version 1 · kek salt (32) · m (4) · t (1) · p (1) · key file (1: 0 none, 1 yes) · key file id (8, if yes) |
| passkey | version 1 · credential id (2 + n, n ≤ 1023) · prf salt (32) |
| recovery | version 1 · recovery salt (32) · m (4) · t (1) · p (1) · sequence number (4) |
| device | version 1 · platform (1: 1 macOS, 2 iOS, other values reserved) (the device key itself is never in the file; further public fields, if the native-app work needs any, are added before format 6 ships) |

Argon2id parameters are checked against the floor and ceiling of DESIGN 2.1
before any run, as for tokens, so a manipulated slot cannot make the program
cheap or slow.

### 4.3 Associated data per slot

```
aad_i = "vault-slot/" || kind name || "/" || hex(slot id) || "/" || hex(SHA-512(params_i))
        e.g. "vault-slot/passkey/3f2a…/9b41…"
        kind names: "master", "passkey", "recovery", "device"
```

The aad binds the wrapped key to the slot's kind, id and **every public
parameter**. Changing a salt, a credential id or the key file flag, or moving a
wrap to another slot, makes the tag fail: a slot opens only with exactly the
parameters it was created with. The key file is in any case mixed into `SK_M`,
so removing it by editing the flag is impossible, not merely detected.

### 4.4 Manifest

```
manifest = generation (8) || entry count (4) || secret count (4) || slot count (4) || digest (64)
digest   = SHA-512( "…/v1/vault/manifest-slots"
                    || SHA-512(token salt || token parameters)
                    || SHA-512(keyring record)
                    || SHA-512(state record)
                    || sorted (slot id || kind || SHA-512(params) || SHA-512(wrapped) || SHA-512(meta))
                    || sorted (entry id || SHA-512(entry record))
                    || sorted (secret id || SHA-512(secret record)) )
```

The record types of format 6, all of which are covered:

| Record | Sealed under | aad | In the digest as |
|---|---|---|---|
| slot wrap | `SK_i` | `vault-slot/…` (4.3) | `SHA-512(wrapped)`, with `SHA-512(params)` |
| slot meta | `RK` | `vault-slot-meta/<id>` | `SHA-512(meta)` |
| entry | `RK` | entry id | `SHA-512(entry record)` |
| secret | `RK` | `<entry id>/secret/<secret id>` | `SHA-512(secret record)` |
| keyring | `RK` | `vault-keyring` | `SHA-512(keyring record)` |
| state | `RK` | `vault-state` | `SHA-512(state record)` |
| manifest | `RK` | `vault-manifest` | (itself) |

Plain columns (token salt and parameters) are in the digest directly; `created`
is informational and not covered, as today. A new label, because the digest
input differs from format 5; `…/v1/vault/manifest` keeps its meaning for format
5. On unlock, after `DK` is opened through any slot, the manifest must describe
exactly the slot rows, entries, secrets, keyring and state; otherwise the
unlock fails and every key is wiped (DESIGN 9.7).

What this does and does not achieve:

* **Detected:** a removed slot (for example the recovery slot, so that a later
  recovery fails), a rolled-back slot (a revoked passkey written back into the
  current file), a swapped or edited slot, a slot from another vault, an old
  state record. Detection happens at the next unlock through any slot.
* **Not preventable by any format:** someone who holds a slot secret and *any*
  copy of the file in which that slot exists gets `DK`, with their own
  software, regardless of the manifest. The manifest protects the user's own
  Hatchlock from being tricked; it does not revoke anything. Revocation that
  holds against old copies is a re-key (section 9).
* **Before unlock** the slot list is untrusted input. It is used only to choose
  which ceremony or KDF to run, with bounded parameters; nothing is written and
  nothing is shown as trusted until the manifest verified.
* Adding a slot needs `DK` (to wrap it), so an attacker cannot add one without
  already having everything.

### 4.5 Migration from format 5 (and 2–4)

Automatic (owner decision 3), but **opportunistic**: only on an interactive
unlock, only for files that are not backups, only after a verified backup, and
never at the price of not opening the vault. *When* a vault is migrated, and
what happens when it cannot be, is in 15.3; the backup is in 15.4.

The format 5 → 6 step itself, in **one SQLite transaction**, after the full
verification of DESIGN 9.7:

1. Create `slots`. The master slot gets the current kek salt and parameters,
   the key file id, and `wrapped = seal(UK, aad_master, DK)` with the `UK` just
   derived. No Argon2id run beyond the unlock, no record re-encrypted, `DK`
   unchanged, **no password changes**.
2. Add `state_record` (initial state), drop `kek_salt`, `wrapped_dk`,
   `key_file_id` from `vault` (`secure_delete` overwrites the old page), write
   the format 6 manifest with generation + 1, `user_version = 6`.

A crash at any point leaves the format 5 file (SQLite rolls the journal back),
which is migrated again next time. Formats 2–4 first take the existing path to
format 5 (its own transaction, DESIGN 9.9), then this step: two transactions,
each leaving a valid file, with one backup before both. The legacy migration
code is not refactored.

The vault is then `{M}`, a transient set that the mandatory recovery-code step
(5.4) completes. Later additions to format 6 follow the rules of 15.7.

## 5. Slot policy and authority

### 5.1 Invariants

Checked on every change of the slot set, in the same transaction (a violation
found on unlock means tampering and is caught by the manifest first):

1. **Allowed slot sets: `{M, R}`, `{M, R, P…}`, `{R, P…}`, each with any
   number of device slots added (`{M, R, D…}`, `{M, R, P…, D…}`, `{R, P…,
   D…}`).** In words: every vault has exactly one recovery code, and a master
   or at least one passkey besides it; device slots (3.5) come on top and count
   for neither. `{M}` exists only transiently, for a vault migrated from
   format 5, until the mandatory step of 5.4. `{R, D…}` is not allowed: a
   device slot opens the vault only in one native app on one device, so the
   desktop would be left with the recovery code alone.
2. **Consequences for changes.** The recovery code can be replaced
   (regenerated), never removed. Removing the master is allowed when at least
   one passkey remains. Removing the last passkey of `{R, P}` requires setting
   a master first.
3. **New vaults** are created with a master and a recovery code, or (passkey
   first) with a passkey and a recovery code. There is no "skip".
4. Why `{M, P…}` without `R` is not allowed: once passkeys are used daily the
   master is rarely typed and easily forgotten, and a passkey's PRF output may
   stop matching (7.3), which together is a likely lockout.

### 5.2 What each slot may do

| Slot | Unlock for daily use | Re-entry for sensitive operations |
|---|---|---|
| master | yes | yes |
| passkey | yes (web app only) | yes |
| recovery code | **no**: only the recover flow (13.5) | no |
| device (3.5) | yes (in the native app that holds the key) | to be refined with the native apps (3.5) |

**The recovery code opens only the recover flow.** Using it unlocks the vault
into a restricted state in which the only possible actions are: set a new
master (or, if a passkey of the vault passes a test ceremony in this flow, keep
the vault without one), and replace the recovery code. Both are committed
together (13.5); only then is the vault normally unlocked.

**Master and passkey have equal authority.** Every slot yields `DK`, and whoever
has `DK` and the file can do anything with their own software. Restricting what
a passkey "may" do would only bind the honest user. A passkey can therefore
change or remove the master (goal 2), regenerate the recovery code, add or
remove passkeys and export, as long as the invariants hold.

### 5.3 Re-entry for sensitive operations

The restrictions protect against **someone at an unlocked, unattended
session**, as the master re-entry for export and key file changes does today
(DESIGN 9.3, 9.10).

* **Re-entry** means the request itself carries a master passphrase (one
  Argon2id run, then the master slot is opened and its `DK` compared with the
  held one in constant time) or a passkey's PRF output from a ceremony run just
  before (its slot is opened and compared the same way). There is no
  "re-authenticated for 5 minutes" state.
* **The user chooses (owner decision 1).** The re-entry dialog offers every
  kind the vault has: "Master passphrase" if a master exists, and "Passkey"
  with the vault's passkeys. Either is sufficient. The recovery code is never
  offered.
* **It is re-entry, not a fresh proof.** A PRF output is deterministic per
  credential and salt, and the challenge proves nothing without the signature (7.2), so a PRF output is a
  replayable bearer secret, exactly like the master passphrase. The frontend
  keeps it only for the one request and overwrites the `ArrayBuffer`.
* **Sensitive:** export (both kinds), every change of the slot set (set, change,
  remove master; key file on, off, replace; add or remove a passkey; regenerate
  the recovery code; add or remove a device slot), re-key. A device slot is
  never a re-entry (3.5). Operations that write a master slot need the new
  master typed anyway (3.1); the re-entry can be a passkey (for a forgotten
  master) or the current master.
  **Not sensitive** (as today): showing or copying a single password, editing,
  rotating, importing.
* **How strong a passkey re-entry is, stated in the UI.** UV on a laptop usually
  accepts the device password instead of the fingerprint. Someone at the
  unattended, unlocked laptop who knows the laptop password can pass a passkey
  re-entry, export everything and add a passkey of their own or change the
  master, which gives them lasting access to every later copy of the file. The
  dialog says so in one line; short unlocked times (section 10, idle lock 5
  minutes) limit the window.
* **No `KEK` kept any more.** Format 5 keeps `KEK` for master checks and key file
  re-wraps (DESIGN 9.1). With re-entry, every check re-derives what it needs,
  so after unlock the vault holds only `DK` and `RK`. One case needs care:
  importing a foreign token (DESIGN 9.5) checks the master against the vault's
  master slot; in a vault without a master the token's passphrase is asked
  twice instead, as there is nothing to compare it with.

### 5.4 The mandatory recovery code for migrated vaults

Every migrated vault starts as `{M}`. The recovery code is mandatory (owner
decision 4): `{M}` must not become a lasting state.

**The gate never blocks a vault that cannot take the slot.** The gate and the
grace period below apply only when the vault file and its folder are writable
and the vault was opened read-write. Otherwise (a read-only stick or folder, a
file opened from `backups/` or `.trash/`, a format 5 vault that could not be
migrated, 15.3) the vault opens **read-only** with a banner that says why no
recovery code can be created here. The same happens if committing the
recovery slot fails (disk full at that moment, the medium became read-only):
the code just shown is discarded (it was never stored, so it opens nothing),
the user is told so, and the vault opens read-only. A vault the user can read
is never kept locked by the gate.

**Web app.** Right after the unlock that migrated the vault, and at every unlock
of a vault that is still `{M}`, the vault does not open; instead a full screen:

> **Create your recovery code.** If you ever forget your master passphrase, this
> code is the only way back into this vault. There is no reset by e-mail:
> without the code, a forgotten master means every password in the vault is
> lost for good.
> Print it, or write it on paper, and keep it somewhere safe and offline, like
> a spare house key: not in a photo, a note app, a cloud document or an e-mail.
> Anyone with the code and a copy of your vault file can open the vault.

Then the code (print view, or write it down), and the user types two randomly
chosen groups to confirm. Only then is it committed; the vault is `{M, R}` and
opens. **"Cancel" keeps the vault locked**: "You can open the vault once you
have created the code; it takes about two minutes." There is no "Not now". The
way through is always in the user's own hands (write down 11 groups), so this
gate cannot lock anyone out for good.

**Command line, with a terminal** (standard input is a terminal; a script
started from a terminal inherits it and counts as interactive, so it is
prompted too): the same
explanation, then "Create it now? [Y/n]". Yes: the code is printed, two groups
are asked, the slot is committed, and the command continues. No: the command
stops without doing anything.

**Command line, without a terminal** (scripts, cron): an update must not
silently break automation, but the gate must end. Such runs keep working for
**14 days after the migration**, with one line on standard error per run:
"This vault has no recovery code yet; run `hatch recovery-code new` in a
terminal. Scripted use stops on <date>." After that date they fail with a
dedicated, documented exit code and the same message. Reading commands are
covered by the same rule only on a writable vault; on a read-only one they keep
working (above). Scripts rarely meet this state at all: only an interactive
unlock migrates (15.3), and every interactive path asks for the code at once.
Users who always pipe the master into `hatch` never trigger a migration
(15.3), so their vault stays format 5 and read-only until they open it once
interactively (owner decision 8 in 17).

The migration time is stored in UTC in the sealed state record (so editing the
file cannot move it) and compared with the local wall clock. A clock set
forward ends the grace period early, a clock set back extends it; both are
acceptable for a grace period. On vaults synced between computers the period
starts at the migrating computer's time.

## 6. Moving the web app to `http://localhost`

This section is written to be attacked: every step, address and failure case is
stated, so that an adversarial review can check each one. Today the app listens
on `127.0.0.1:<random port>` only and accepts exactly `Host: 127.0.0.1:<port>`
(DESIGN 10, `RequestGuard`, `BrowserLauncher`, `InstanceFile`, docs/API.md).
Revision 4 follows an adversarial review of revision 3; its findings are
folded in below.

### 6.1 Why

WebAuthn needs an RP ID that is a valid domain; an IP address is not one, so
WebAuthn cannot be used on `http://127.0.0.1`. `http://localhost:<port>` is a
secure context, `localhost` is an accepted RP ID, and the port is not part of
the RP ID, so credentials keep working although the port changes on every start
([WebAuthn L3](https://www.w3.org/TR/webauthn-3/), Chromium
`docs/security/origins.md`). The cost: the name `localhost` must be resolved,
and it may resolve to two addresses, `127.0.0.1` and `::1`.

### 6.2 Binding: both loopback addresses, one port

**The danger.** A browser may resolve `localhost` to `::1` first (Happy
Eyeballs; Chromium and Firefox try IPv6 first). If the app listens only on
`127.0.0.1:P`, any local process, of another user too, can listen on `[::1]:P`
and receive the browser's requests: the first page load (whose script can read
the `#token=` fragment), and every API request with the session token in its
`Authorization` header.

**Decide before binding, never from a bind error.** The JDK reports
"address in use" and "address not available" alike as `BindException`; only
the localised operating-system text differs. A rule that classifies bind
failures would therefore misread a squatted `[::1]:P` as "no IPv6" sooner or
later. Instead, on Linux only, a **probe** at start decides once whether the
system has an IPv6 loopback:

```
ipv6Loopback = a bind of [::1]:0 succeeds (the socket is closed again at once)
```

No `NetworkInterface` lookup: the bind is the real test, and the listing of
loopback interfaces is unreliable on Windows. **On macOS and Windows there is
no probe**: `::1` on loopback is always present unless an administrator removed
it, so the dual-bind branch (step 2) is always taken, and a missing `::1` shows
as "Could not find a free address".

**Start of a new instance**, step by step:

1. `HardenedJvm` pins `java.net.preferIPv4Stack=false` on the command line,
   which wins over `JAVA_TOOL_OPTIONS` and `JDK_JAVA_OPTIONS`. If it is still
   `true` (through `_JAVA_OPTIONS`, applied last, or a JVM started without the
   flags), the probe cannot be trusted: refuse web mode with the explanation page "IPv4-only Java setting"
   (6.8). The command line works.
2. **macOS, Windows, and Linux when the probe finds `::1`:** the
   instance must hold both addresses. Bind `127.0.0.1:0`, the system picks `P`;
   bind `[::1]:P`. **Any** failure of the second bind: close the first, try a
   new port. After 10 failures stop with "Could not find a free address"
   (6.8). Written to `.instance`: `hosts=127.0.0.1,::1`. Never an IPv4-only
   line in this branch, whatever the error.
3. **Linux, probe finds no `::1`.**
   * Linux with `/proc/net/if_inet6` absent (IPv6 disabled at boot,
     `ipv6.disable=1`, or no IPv6 module): `::1` cannot appear without a reboot
     or an administrator. Bind `127.0.0.1:P` only; `hosts=127.0.0.1`.
   * Otherwise (an IPv6 stack whose `lo` has no `::1`, typically
     `net.ipv6.conf.lo.disable_ipv6=1`): `::1` could appear while the app runs,
     through a network script or a configuration change, and then be taken by
     someone else. Refuse web mode with the explanation page "IPv6 loopback
     missing" (6.8). The command line works. The README's troubleshooting
     section gives the fix (`sysctl net.ipv6.conf.lo.disable_ipv6=0`, made
     permanent in the system's sysctl configuration).
   There is no "IPv6 appeared later" poll: it could only notice after a
   squatter had already received a page load, and the JVM fixes its IPv6
   capability at start anyway.
4. Never bind a wildcard address (`0.0.0.0`, `::`). Specific binds take
   precedence over another process's wildcard bind for traffic to the loopback
   address (to be confirmed on each system by the tests of phase L, 16).
5. **Exclusive binds.** On Windows another process can bind the same address
   and port unless the socket is exclusive; the JDK uses `SO_EXCLUSIVEADDRUSE`
   by default (`sun.net.useExclusiveBind`, default `true`). The launcher never
   changes it; a test asserts that a second bind of `127.0.0.1:P` and `[::1]:P`
   by another process fails on all three systems. (This applies to
   `127.0.0.1:P` today as well.)
6. **Two listeners, today's limits.** Two JDK `HttpServer`s share the handler,
   the guard, the token, the rate limiters, the 4 worker threads and the memory
   budget. `jdk.httpserver.maxConnections` applies per server and is 32, so a
   browser that reaches the app through one address has as many connections as
   before, 64 in all (`JdkServerLimits`). A local flood that fills them makes
   a request of the tab fail; the tab retries after five seconds before it
   gives up (6.5).

**Availability.** A local process (of any user) that binds `[::1]:Q` for every
ephemeral port `Q` makes step 2 fail ten times: Hatchlock does not start in web
mode. That is a denial of service by a local user, listed in section 12; it
never leads to a degraded, IPv4-only start.

### 6.3 Name resolution of `localhost`

Who resolves the name:

| Resolver | Behaviour (to be confirmed by the test plan, 7.1) |
|---|---|
| Chromium (Chrome, Edge) | resolves `localhost` and `*.localhost` to loopback itself, without the system resolver or `/etc/hosts` |
| Firefox | treats `localhost` as loopback by default |
| Safari, and other browsers using the system resolver | `getaddrinfo`, which reads `/etc/hosts` (Windows: `hosts`), and may fall through to DNS if no entry exists |
| Java (`InetAddress.getAllByName("localhost")`) | the system resolver, like Safari |

**Scope.** The hosts file, the resolver configuration and proxy settings are
controlled by the user and the administrator. An administrator is out of scope
(DESIGN 1). Hatchlock adds a **safety net** for misconfiguration, not a
guarantee:

* Before opening any `localhost` URL, the app resolves `localhost` with the
  system resolver and requires every returned address to be exactly
  `127.0.0.1` or `::1`. Anything else, including the `fe80::1%lo0 localhost`
  line that older macOS hosts files carried, refuses the launch with the
  explanation page "localhost is not set up as expected", which links to a
  README section; it does not tell the user to edit system files.
* The check has a gap between check and use: the browser may resolve
  differently (or later) than Java. Browsers that hard-code loopback are safe
  either way. A system with no `localhost` entry whose resolver asks DNS (for
  example through a search domain) is a broken configuration outside scope;
  phase L's tests check what each supported OS does by default.

**Proxies.** Browsers bypass configured proxies for `localhost`, `127.0.0.1` and
`::1` by default (Chromium's implicit bypass rules, Firefox's
`network.proxy.allow_hijacking_localhost = false`). Safari and CFNetwork with a
proxy auto-configuration (PAC) file may treat `127.0.0.1` and `localhost`
differently; a PAC file is user or administrator configuration and out of
scope, and phase L tests the default.

**DNS rebinding.** A page of `evil.example` whose name resolves to `127.0.0.1`
sends `Host: evil.example:P` and gets `403` for every request, static files
included. A page on `http://evil.localhost:P` (Chromium resolves it to
loopback) reaches *our* server with `Host: evil.localhost:P` and gets `403`.

### 6.4 Request rules (`RequestGuard`)

Comparisons are exact byte equality, no case folding, no trailing-dot
normalisation. Browsers send the host in lower case.

| Request | `Host` accepted | `Origin` accepted | Token |
|---|---|---|---|
| static files, `/api/*` | exactly `localhost:P` | absent, or exactly `http://localhost:P` | required for `/api/*` |
| `GET /api/proof` (page proof, 6.5) | exactly `localhost:P` | absent, or exactly `http://localhost:P` | none |
| `POST /api/instance` (challenge) | exactly the IP literal of the listener that received it: `127.0.0.1:P` on the IPv4 listener, `[::1]:P` on the IPv6 listener | **must be absent** | none |
| `OPTIONS` | never | – | – |

* Refused: `127.0.0.1:P` and `[::1]:P` for anything but the challenge,
  `localhost:P` for the challenge, `LOCALHOST:P`, `localhost.:P`, `localhost`
  without port, other ports, any other name; any challenge with an `Origin`
  (so no web page can call it).
* The challenge uses IP literals because the second start connects with
  `java.net.http`, which cannot set `Host` (a restricted header): it sends the
  literal it dialled. IP literals cannot be reached through DNS rebinding.
* **Challenge v2, bound to the listener.** For new instances the proof is
  `HMAC-SHA-256(key = token, message = nonce || 0x00 || A)`, where `A` is a
  **constant string per listener**, fixed when the listener is created:
  `"127.0.0.1:P"` for the IPv4 listener, `"[::1]:P"` for the IPv6 listener
  (ASCII, `P` in decimal without leading zeros). It is never produced by
  Java's address formatting, which would give `0:0:0:0:0:0:0:1` or a leading
  `/`. **The server takes `A` from the listener that accepted the connection
  (the socket's local address, fixed when the listener is created), never from
  the `Host` header**, which the client chooses: a squatter could otherwise
  send `Host: [::1]:P` to the IPv4 listener and relay the answer. The starter uses the same two strings for the address it dialled. A process squatting
  one address family therefore cannot relay the nonce to our listener on the
  other family and pass the proof off as its own. (Two-line `.instance` files
  of ≤ 1.3 instances are no longer read, 6.6.)
* The response is `{proof, vault, version}`. Any local user can call the
  challenge and learn the open vault's name and the app version, as the vault
  name today (section 12).
* `/api/proof` with another method or without a well-formed nonce gets no proof
  and counts against the rate limit of refused requests, not against that of
  the page proof: a website can send such requests (a plain `GET` without
  `Origin`), but not the nonce header, which needs a preflight.
* Everything else in DESIGN 10 is unchanged: no CORS headers, CSP, rate limits,
  constant `403` with `Connection: close`, body never read without the token.

### 6.5 The session token on the first page load

The path of the token:

1. The server creates the token (256 bits) in memory.
2. `BrowserLauncher` writes a redirect file with a `meta refresh` to
   `http://localhost:P/#token=…` (Linux and macOS: mode `600`; Windows: the
   user's private temporary folder) and asks the system to open it. The token
   never appears in a process list.
3. The browser resolves `localhost` and connects to `127.0.0.1:P` or `[::1]:P`,
   both ours (6.2). The fragment is never sent in the request; the page's
   script reads it, keeps it in `sessionStorage` of the origin
   `http://localhost:P`, and removes it with `history.replaceState`.
4. The redirect file is deleted after 30 s (`BrowserLauncher.GRACE_MILLIS`), or
   after 10 s when a second start hands off and exits
   (`HAND_OFF_WAIT_MILLIS`).
5. If no browser can be opened, the URL is printed to the terminal, as today.

Who can read it: the user (redirect file, terminal), the browser, and whichever
server answers at the address the browser connected to, which is why both
addresses must be ours. Also, as today with `127.0.0.1`: the browser's history
database and session restore may store the first URL with its fragment before
`replaceState` runs, and a synced browser history may upload it. The token is
valid only while that instance runs and only on loopback; a one-time launch
code exchanged for the session token would remove even that (19). Pages on
other `localhost` ports have other origins and cannot read this origin's
`sessionStorage`. Browser extensions with access to all sites can, as today.

**The tab after the server is gone.** Once the instance has quit, another user
can bind `127.0.0.1:P` or `[::1]:P`. **One of the two is enough:** nothing
listens on the other one any more, so a browser that tries it first is refused
and goes on to the one that answers. (While the instance runs, it holds both,
6.2.) A tab that is still open would send its
next request to them, with the session token in its header and perhaps the
master passphrase in its body; a reload of the tab would load *their* page
under the *same* origin, in a tab the user trusts, where it could ask for the
master or trigger a passkey prompt. The frontend therefore:

* **Proves the server before it sends anything (page proof).** Before a
  request that carries the token or a secret, the tab sends `GET /api/proof`
  with a fresh random nonce (32 bytes) and no token. The server answers
  `HMAC-SHA-256(key = token, message = "hatchlock page proof" || 0x00 ||
  nonce || 0x00 || origin)`, `origin` being `http://localhost:P`; the tab
  checks it with WebCrypto and the token it holds. Whoever does not know the
  token cannot answer, and the request reveals nothing about it. The label
  starts every message with a space, which no nonce contains, so neither
  instance challenge (6.4, 6.6) can be answered with a page proof or the
  other way round. Which requests: **every request with a body** (all secrets
  travel in bodies: unlock, master change, recovery, entries, exports), and
  every other request but a `GET`, gets a fresh proof right before it; a `GET`
  may use a proof verified less than a second earlier; and the tab asks again (a
  **heartbeat**) whenever it becomes visible, is restored from the
  back/forward cache or gets the focus, on every screen with a session, so a
  tab left open learns that the app is gone before anything is typed into it.
  Nothing is sent without a token at all.
* **Loads no code after the start.** The proof covers the tab's own requests,
  not a script the browser would fetch later: that one would come from whatever
  answers by then, and run in the open tab. The frontend is therefore one
  script, without chunks loaded on demand (DESIGN, section 10, "One script").
* **On a wrong or missing proof**, or an error status instead of one (other than
  `429` and `503`): nothing is sent; the tab forgets the token
  (in memory and in `sessionStorage`), replaces the page with "Hatchlock has
  stopped. Something else now answers at this tab's address, so the tab sent
  it nothing.", and after a few seconds navigates to `about:blank` with
  `location.replace`, so that neither a reload nor the back button reaches the
  port again. Whoever answers without a valid proof may be anyone, so no text,
  reason or value of that answer is used or shown, only its status.
* **On a `429` to the proof** (too many requests): it asks up to three more
  times within two seconds, each time with a fresh nonce, then says that nothing
  was sent; the tab stays as it is.
* **On a failed request** (no answer at all, to the proof or the request, or no
  proof within ten seconds, counted while the computer is awake): it
  retries once after five seconds, because transient failures exist (Chrome's
  `ERR_NETWORK_CHANGED` after a Wi-Fi change or wake, a local flood that fills
  the server's connections or rate limit). The retry asks for a fresh proof
  too; a wrong proof or a `503` on the retry counts as described here for any
  request. Only if the retry gets no answer either does it treat the server as gone: clear
  `sessionStorage` and replace the page with a static "Hatchlock has stopped.
  Start it again from your applications." (no unlock form, no further retry,
  no automatic reload).
* **On Quit, and on a `503` of a server that is shutting down**: it shows the
  message for a few seconds, then navigates to `about:blank` with
  `location.replace`. Quit counts as done without an answer too (the server may
  stop first), but only if the request went out; if the proof before it got no
  answer, it is a failed request as above. The tab is then empty; that is intended and the message
  said why.

What remains: the proof and the request that follows it are two requests, so
an instance that quits and a program that binds its port (one address is
enough) in the moment between them (a few milliseconds on loopback) would receive that one
request. A `GET` within a second of the last proof
carries the token, which ends with the instance and is
worthless then, and no secret (a `GET` carries none). A manual reload of a tab that was left on the
"stopped" screen after no answer at all loads whatever answers there; section
12 lists both.

### 6.6 Handing off to a running instance

**Where the instance file lives (fix for a problem that exists today).** Today
`.instance`, with port and session token, is written into the vault folder
(`InstanceFile.publish`). If that folder is synced (section 15.5 supports cloud
folders), the token is uploaded and copied to every device and every person
sharing the folder. Another account on the same computer that syncs the same
folder reads the token from its copy and calls `127.0.0.1:P` with the right
`Host`; on Windows that synced copy is even owned by the victim (their own sync
client wrote it) and passes an owner check. Therefore, from **phase 0** on (16):

* The instance file moves to a **per-user, local, never-synced directory**:
  `~/.local/state/hatchlock/instances/` on Linux (always this one, not
  `$XDG_RUNTIME_DIR`, which is set in a desktop session but often not under
  `ssh` or cron, so two starts could look in two places),
  `~/Library/Application Support/Hatchlock/instances/` on macOS,
  `%LOCALAPPDATA%\Hatchlock\instances\` on Windows.
* **Name:** `<hex SHA-256 of the UTF-8 bytes of the canonical folder path>`,
  with `.instance` and `.lock`. Canonical means `Path.toRealPath()` (links
  resolved; on macOS and Windows also the case of the names). Where one folder
  has several spellings that `toRealPath` does not unify (bind mounts, `subst`
  drives, two mounts of one share), two starts compute different names; the
  second one finds the first through the `folder=` line of its live local file
  (`Files.isSameFile`) and hands off to it, and a start that has already taken
  its own lock gives up when it finds such a file. Tests cover case variants on
  macOS and Windows and an instance under another name.
* **Directory creation:** each component of `hatchlock/instances` (Linux,
  macOS) or `Hatchlock\instances` (Windows) below the per-user base is created
  with its permissions set at creation (`700` through a file attribute, not
  dependent on the umask; on Windows an explicit owner-only ACL). An existing
  component that is a symbolic link or owned by someone else is refused, and
  web mode does not start ("The folder … is not private"). This covers a
  dotfiles setup that links `~/.local/state` into a synced folder.
* **Liveness of the local file.** The instance holds a lock on the local
  `<hash>.lock` for its whole life; that lock alone is the instance lock of the
  folder. A local `.instance` whose `.lock` is free is stale (left by a crash)
  and is ignored. A starter therefore never raises the squatter alarm because
  of a dead instance's leftover file. (An instance id written into the lock
  file would not work: on Windows the lock is mandatory, so another process
  cannot read a locked file, `VaultLock`.)
* **Nothing in the vault folder.** Up to version 2.1 the instance also held
  `<vault folder>/.instance.lock` (later also `.instance-p1.lock`), and
  starters read a two-line `.instance` of ≤ 1.3 instances there. All of that is
  gone: nobody runs a version that needs it, and a sync peer can delete a lock
  file in a synced folder at any time. Such files left in a vault folder are
  neither read nor deleted.
* **Which file counts.** A starter reads the local file if it is live, or else
  a live local file whose `folder=` line names the same folder.

Instance files and protocols:

```
proto=1                       written by phase 0 (16): 127.0.0.1 only, today's proof
port=53124                    HMAC-SHA-256(token, nonce)
token=<43 base64url characters>

proto=2                       written from phase L on: this section
port=53124
token=<43 base64url characters>
hosts=127.0.0.1,::1          or  hosts=127.0.0.1   (only as in 6.2, step 3)
```

**Forward compatibility.** Starters ignore `key=value` lines they do not know.
`proto` names the challenge and handoff protocol. Phase 0 starters know
`proto=1`; starters from the compatibility release (1.5) on know 1 and 2. Whether an instance is newer is
decided **only from `proto` in the user's own local file**, never from the
`version` in a challenge response, which is unauthenticated text from whatever
answered on the port. A starter that finds a `proto` it does not know says "A
newer Hatchlock is running; update this one or quit the running one"; with a
known `proto`, a failed proof is the alarm of step 6. The challenge v2 test
vectors are frozen in phase U, so that 1.5 starters and later instances
agree (`src/test/resources/app/hatchlock/web/challenge-v2-vectors.txt`, pinned
by its hash in `ChallengeV2VectorsTest`).

A second start (new version), step by step:

1. No live local file for the folder (its lock free, no live file of another
   spelling) → no instance; start one (6.2).
2. Otherwise read the instance file chosen as above only if it is trustworthy:
   * Linux and macOS (as today): a regular file, not a link, owned by the
     current user, mode `600`.
   * **Windows (new; today `InstanceFile.isTrustworthy` accepts any regular
     file there):** the owner is the current user (a non-administrator cannot
     make a file owned by someone else without `SeRestorePrivilege`, so this
     alone stops planting), and the file's ACL grants write to no one but the
     current user, `SYSTEM` and Administrators. The ACL check skips
     `INHERIT_ONLY` entries and treats `WRITE_DATA`, `APPEND_DATA`, `DELETE`,
     `DELETE_CHILD`, `WRITE_DAC`, `WRITE_OWNER` and any generic or unmappable
     permission bit as write: it fails closed. The folder's ACL is not
     checked: with the file in a per-user directory it adds nothing and would
     refuse legitimate folders (such as a drive root where Authenticated Users
     may append).

   Without these checks, someone who can write the vault folder could plant a
   file with their own token and port, and the starter would open their
   lookalike page at `localhost:Q`, whose passkey prompt for RP ID `localhost`
   looks identical.

   Valid contents: the old two lines, or `proto`, `port`, `token`, `hosts`
   (plus unknown lines). Anything else: wait briefly (a starting instance may
   be writing it), then report "Hatchlock is running but cannot be reached;
   quit it and start again".
3. **Old instance** (a local `proto=1` file): challenge (old proof) on
   `127.0.0.1:P`; a failure is the alarm of step 6. On
   success, open `http://127.0.0.1:P/#token=…`, that instance's own page,
   exactly as today; the old instance does not listen on `::1` and is not
   reached through `localhost`. The terminal notes that an older version runs.
4. **`proto=2`, `hosts=127.0.0.1,::1`:** challenge v2 on `127.0.0.1:P` and on
   `[::1]:P`; both proofs must verify against the address dialled and name the
   same vault. Then the resolution check (6.3). Only then open
   `http://localhost:P/#token=…`.
5. **`proto=2`, `hosts=127.0.0.1`** (Linux only): run the probe of 6.2 in
   the starter. It must say that `::1` does not exist and that
   `/proc/net/if_inet6` is absent; then challenge v2 on `127.0.0.1:P`, resolution check, open
   `localhost`. If the probe now finds `::1`, open nothing ("start Hatchlock
   again").
6. **Any check fails** (a wrong proof under a known `proto`, a timeout on one
   address, the probe): open nothing; show the explanation page "Another
   program is listening on this app's address, or Hatchlock is overloaded"
   (6.8) and print the same. A timeout alone may also mean a busy instance;
   the page says to try again in a moment, and to quit and restart if it
   persists.
7. The token is never sent by a starter, on any path; only nonces and proofs
   travel. If the running instance speaks an older `proto` than the starter,
   the starter says so itself ("An older Hatchlock is running; quit it to use
   this version"). The `version` from the challenge is shown only as
   information after the proof verified.
8. **Accepted window.** Between the last verified challenge and the browser
   loading the page (the starter exits, the system opens the redirect file,
   the browser connects), the instance could quit and another program bind
   its port, on one of the two addresses or both (6.5). The browser would then load that program's
   page, which can read the token from the fragment: worthless by then, since
   it ends with the instance, but the page could ask for the master in a tab
   that looks like Hatchlock's. The page proof (6.5) does not help here: the
   page is not ours. This needs the instance to quit at exactly that moment
   and is accepted (section 12).

### 6.7 Mixed versions running at the same time

One instance per vault folder (instance lock) and one process per vault (vault
lock) hold across the versions that keep both locks in the local folder only
(from 2.2 on), so two of them never write the same vault.

| Running | Starting | What happens |
|---|---|---|
| ≤ 2.1 | any | No longer supported: whoever starts Hatchlock starts the newest release. Instances and vault locks of this version live only in the local folder, so a ≤ 2.1 process would not see them, nor they its locks in the vault folder. |
| phase 0 instance (`proto=1`) or localhost instance (`proto=2`) | 1.5 or newer (compatibility release, 16 phase U) | 1.5 contains the starter of 6.6 (both protocols, Windows owner and ACL check, challenge v2), so it hands off correctly. |
| localhost instance (`proto=2`) | phase 0 starter (knows only `proto=1`) | "A newer Hatchlock is running; update this one or quit the running one". Nothing opened. |
| instance with an older `proto` than the starter | newer | handed off as in 6.6; the starter says that an older Hatchlock runs. |
| any | `hatch` command | vault lock: "vault is open in another instance", as today. |

The tab of an instance that has stopped shows the "Hatchlock has stopped"
screen (6.5) or, for an old instance, the browser's connection error. Bookmarks
do not exist (the port is random).

### 6.8 Failure cases and what the user sees

When the app is started from the Dock, Start menu or a desktop launcher, there
is no terminal. Explanations are therefore shown as a local page opened through
the redirect-file mechanism, and printed when there is a terminal. These pages
are **static text from the app**: no token, no port, no vault name, nothing
that came from the network or from another process. Each links to a
*Troubleshooting* section of the README.

| Case | Result | User sees |
|---|---|---|
| `[::1]:P` taken at start | new port (6.2, step 2) | nothing |
| no free port on both addresses after 10 tries | no web start | page "Could not find a free address" (possible cause: another program on this computer) |
| `java.net.preferIPv4Stack` set | no web start | page "IPv4-only Java setting" |
| Linux: IPv6 stack present without `::1` on loopback (6.2, step 3) | no web start | page "IPv6 loopback missing", README fix |
| `localhost` resolves to anything but `127.0.0.1` / `::1` | no browser opened | page "localhost is not set up as expected" |
| second start: a check of 6.6 fails | nothing opened | page "Another program is listening on this app's address, or Hatchlock is overloaded. Try again in a moment; if it persists, quit Hatchlock and start it again." |
| second start: unknown `proto`, or a newer instance's proof fails | nothing opened | "A newer Hatchlock is running; update this one or quit the running one" |
| second start: instance file not trustworthy (Windows owner or ACL) | no handoff | "Hatchlock is running but cannot be reached safely" |
| second start: old instance running | old page opened | old UI; terminal note |
| old starter, new instance | nothing opened | old message ("in use" / "does not answer") |
| request with `Host: 127.0.0.1:P` (typed by hand) | `403` | the browser's error page; the start message names `http://localhost:P` |
| server stopped while a tab is open, nothing answers | – | "Hatchlock has stopped" after one retry (6.5) |
| server stopped while a tab is open, something else answers there (at once or on the retry) | nothing sent | "Hatchlock has stopped", then `about:blank` (6.5, page proof) |
| server shutting down (`503`) or Quit | – | message, then `about:blank` (6.5) |

In every refused case the command line keeps working.

### 6.9 What stays the same

Session token, constant-time check, no CORS, `OPTIONS` refused, CSP, rate
limits and memory budget are unchanged. Another local web app on
`http://localhost:3000` is a different origin: its requests fail the `Origin`
check and lack the token, exactly as a foreign web site's do today. Cookies are
shared by all ports of `localhost`; Hatchlock uses none.

## 7. WebAuthn

### 7.1 The shared RP ID `localhost`

The one thing all local web apps share is the RP ID. Every page on
`http://localhost:<any port>` (dev servers, other tools, a compromised `npm`
dependency serving a page) may call `navigator.credentials.get()` for RP ID
`localhost`. If it passes the same PRF salt and the user completes the prompt,
it obtains **the identical PRF output** that Hatchlock gets. The prompt shows
only "localhost", not which app asks.

What such a page needs, and what stands against it:

1. **The PRF salt.** 32 random bytes per slot, kept in the vault file (mode
   `600`) and sent by the Java server only to the page that holds the session
   token, right before a ceremony. Without the salt, the page gets PRF outputs
   for other salts, which are independent and useless.
2. **The vault file.** The PRF output only opens `wrapped_P`, which is only in
   the file. A PRF output alone, even with the salt, opens nothing.
3. **The user's verification** on a prompt they did not ask for. Hatchlock names
   its credentials `Hatchlock · <vault>` so that the account chooser shows
   them, and the UI says that Hatchlock asks only after a click on "Unlock with
   passkey" or during a sensitive operation the user started.
4. **Credential ids and `allowCredentials`.** Hatchlock asks only for its own
   credentials. This does not stop another page from asking for discoverable
   credentials with an empty list; it does keep Hatchlock from ever using a
   credential that is not one of its slots.
5. **`user.id` random per slot** (16 bytes). Platform authenticators replace a
   discoverable credential with the same RP ID and `user.id`; a fixed or
   per-vault id would let one enrollment, or another local app using the same
   id, overwrite an existing Hatchlock passkey.

Result: a page on another localhost port that tricks the user into a prompt
learns a value that, without the vault file, opens nothing. An attacker who can
read the vault file either runs as the user (out of scope, DESIGN 1) or has a
cloud or backup copy; such an attacker still needs a localhost page, the salt
of the slot (in the file) and the user's verification on an unexpected prompt.
The passkey slot is therefore rated as **possession of the authenticator + its
user verification on a localhost prompt**, not as phishing-resistant in the
sense of web passkeys, whose origin binding does not exist here.

**A dedicated RP ID, `hatchlock.localhost`,** would remove the sharing:
origin `http://hatchlock.localhost:P`, RP ID `hatchlock.localhost`, which no
other app uses by accident. Chromium resolves every `*.localhost` name to
loopback and treats it as a secure context; whether Safari and Firefox do so on
every platform, without `/etc/hosts` entries, is not established. Test plan:
extend the existing PRF test page to be served on both
`http://localhost:P` and `http://hatchlock.localhost:P` and check, per browser
and OS: name resolution (IPv4 and IPv6, with and without a matching `hosts`
entry), `window.isSecureContext`, `create()` and `get()` with PRF on platform
authenticators and a security key, and how the Passwords apps list the
credential. It removes only *accidental* sharing: any local process that serves
`hatchlock.localhost:Q` (another port) or `x.hatchlock.localhost` gets the same
RP ID, so the row "a page on another `localhost` port" of section 12 applies
unchanged. One condition is strict, and it must be established by the browser
tests, because the runtime check of 6.3 cannot tell a hosts-file answer from a
DNS answer: every supported browser must resolve
`hatchlock.localhost` to loopback **by itself or from a static source**, never
by asking DNS. A browser that sent the name to a DNS server would let whoever
answers DNS (the network, a hotel Wi-Fi) point it elsewhere, and the first page
load carries the token. RFC 6761 asks resolvers to keep `.localhost` local, but
not every system resolver does. If the condition holds everywhere Hatchlock
supports, `hatchlock.localhost` replaces `localhost` in section 6 with the same
rules (the resolution check of 6.3 then applies to that name); otherwise
`localhost` stays.

### 7.2 PRF details

* **Ceremonies.** `create()` with `rp = {id: "localhost", name: "Hatchlock"}`,
  `user = {id: 16 random bytes, name: "Hatchlock · <vault>"}`,
  `pubKeyCredParams` ES256, EdDSA, RS256 (whatever the authenticator offers;
  the key is not used), `authenticatorSelection.userVerification = "required"`,
  `residentKey = "discouraged"` (Hatchlock always sends `allowCredentials`, so
  a security key need not spend a discoverable-credential slot; platform
  authenticators create discoverable passkeys regardless, which is to be
  confirmed per platform in the enrollment tests),
  `excludeCredentials` = the vault's credential ids,
  `extensions.prf = {eval: {first: prf salt}}`. `get()` with
  `rpId = "localhost"`, `allowCredentials` = the slots' ids,
  `userVerification = "required"` and
  `extensions.prf.evalByCredential = {<id>: {first: <that slot's salt>}}`.
* **Challenge.** 32 random bytes from the server. *As built:* the server checks it,
  with `type`, `origin` and `crossOrigin` of `clientDataJSON`: one it issued itself for this purpose,
  used once, valid for five minutes. Without the signature this is a consistency check like the flags
  below, not a proof of freshness: whoever has the PRF output can write any `clientDataJSON`.
* **No signature verification.** Verifying assertions would bring public-key
  cryptography (ECDSA, Ed25519, RSA) into the app for nothing: the PRF output
  opening an authenticated wrap is the proof of possession. The server still
  receives `authenticatorData` and checks `rpIdHash = SHA-256("localhost")`
  and the UP and UV flags. Since the browser could lie about unsigned data,
  this catches broken clients and providers, not attackers.
* **Enrollment never trusts capability flags.** `getClientCapabilities()` and
  `prf.enabled` are not reliable. The wrap key always comes from a `get()`
  assertion, the same path as an unlock: after `create()`, the frontend runs
  `get()` with the new credential id and the salt. If `create()` already
  returned `prf.results`, the two outputs must be equal, otherwise enrollment
  fails ("This passkey gives inconsistent results; use another"). Security keys
  without CTAP 2.2 `hmac-secret-mc` return no PRF result at `create()` at all,
  so the second ceremony is needed anyway. Cost: one more touch, once.
* **PRF output in the browser.** It arrives as an `ArrayBuffer`, is copied into
  the secret frame and both are overwritten after sending, like the key file
  today (docs/API.md, unlock body). It never becomes a string.
* **Hybrid (phone via QR/Bluetooth) and third-party providers** (1Password,
  Bitwarden, browser extensions) may intercept the ceremony and return a
  different PRF output or none. A wrong output fails the tag cleanly; no output
  is reported as "this passkey provider does not support unlocking".
* **Wrong output is never fatal.** Every vault has a recovery code (5.1), so a
  passkey that stops working means "use another way and re-enroll this
  device", never a lost vault.

### 7.3 Platform support

*State of December 2026, from the research for this concept. The matrix rests
largely on one third-party source; entries marked "low" or "medium" need a test
on real hardware before the UI promises them.*

**Specification.** WebAuthn Level 3, including the `prf` extension, is a W3C
Recommendation since 25 August 2026 ([W3C](https://www.w3.org/TR/webauthn-3/)).
`http://localhost` with any port is a valid origin with RP ID `localhost`;
`127.0.0.1` is not a valid RP ID (Chromium `docs/security/origins.md`).

**Browsers** (main source: [Corbado, "Passkeys & WebAuthn PRF"](https://www.corbado.com/blog/passkeys-prf-webauthn),
third-party, updated 29 September 2026):

| Browser | PRF support | Confidence |
|---|---|---|
| Chrome / Edge | since about 116 for security keys and platform authenticators; iCloud Keychain on macOS from about 132; Windows Hello PRF at `get()` from 146, at `create()` from 147 | high; Windows Hello medium |
| Safari | 18.0 on macOS 15 / iOS 18, for iCloud Keychain passkeys only; security keys only from about 26.4 and with open WebKit bugs (311099, 314934) | high for iCloud Keychain, low for security keys |
| Firefox | 135 (base, Windows), 139 (macOS), 148+ Windows Hello at `create()` and `get()`, 149 Android | medium |
| Any browser on iOS | WebKit, so Safari's support applies | high |

**Authenticators and providers:**

| Authenticator | PRF | Notes |
|---|---|---|
| iCloud Keychain (macOS 15, iOS 18) | yes, at `create()` and `get()` | avoid hybrid from iOS 18.0–18.3; see sync stability below |
| Google Password Manager | yes | synced |
| Windows Hello | hmac-secret reportedly only since the February 2026 update KB5077181 (per Corbado); not confirmed by Microsoft, reports inconsistent | low / medium |
| YubiKey 5 / Bio | hmac-secret yes; PRF at `create()` needs CTAP 2.2 `hmac-secret-mc`, so enrollment uses `create()` then `get()` (7.2) | high |
| 1Password as passkey provider | yes | |
| Bitwarden as passkey provider | partial, unreliable | |
| Linux | no platform authenticator; security keys, or a phone via hybrid | |

**Sync stability.** The PRF output of a synced passkey is meant to be identical
on every device of the account. Developer reports from April to July 2026
(Apple Developer Forums threads 822523, 774111, 764730) describe mismatches:
a passkey created on an iPhone giving another output on a Mac, and hybrid
(QR) versus local use giving different outputs. A fix has not been confirmed.
Consequences, all part of the design:

* Every vault has a recovery code (5.1).
* A wrong PRF output **fails the authenticated wrap cleanly** (2, 7.2); the UI
  then says "This passkey did not unlock the vault on this device. Unlock
  another way and add this device's passkey."
* **Enroll per device** rather than relying on sync: the passkey setup suggests
  one slot per device ("MacBook Touch ID", "iPhone"), each tested right away
  by the enrollment's `get()`. Each slot has a "Test" action that runs a
  ceremony and reports whether it still opens.

**How others do it.** Bitwarden derives a 64-byte key from the PRF output with
HKDF; it wraps a per-passkey RSA private key, whose public key wraps the user
key, so the user key can be rotated without a PRF ceremony. 1Password's passkey
unlock is server-based, not PRF. No PRF vault unlock was found for Proton Pass.
Whether Hatchlock should copy Bitwarden's asymmetric wrap is discussed in 9.5
(recommendation: no).

## 8. Command line

WebAuthn is a browser API; `hatch` cannot use passkeys.

* **Master vaults:** every command unlocks with the master (and `--keyfile`) as
  today.
* **A vault not yet migrated:** with a terminal, the unlock migrates it (15.3)
  and prints "Vault updated to format 6; backup: <path>" to standard error,
  then asks for the recovery code (5.4). Without a terminal, the vault is
  opened read-only in format 5: reading commands (`list`, `get`, `export`)
  work, writing commands fail with "This vault must be updated first; run any
  hatch command in a terminal, or open it in the app" and a dedicated exit
  code (owner decision 8, 17).
* **`{M}` vaults** (migrated, recovery code not created yet): with a terminal,
  the command offers to create the code first and stops if the user declines;
  without a terminal, the 14-day grace period of 5.4.
* **Files under `backups/` or `.trash/`** are opened read-only; `hatch vaults
  restore` takes one in as a vault (15.4).
* **`hatch recover`** is the command line's recover flow (13.5): it reads the
  recovery code like the master (`char[]`, no echo; checksum first), unlocks
  into the restricted state, asks for a new master twice (`hatch passphrase`
  is suggested) and the key file if the vault keeps one, prints a new recovery
  code, asks the user to type two of its groups, and only then commits the new
  master slot and the new recovery slot in one transaction. Ordinary commands
  do not accept the recovery code.
* **Vaults without a master** (`{R, P…}`): ordinary commands stop with "This
  vault has no master passphrase. Unlock it in the web app (`hatch`), or set a
  master there or with `hatch recover`." `hatch slots` and `hatch recover` work.
* **New commands:** `hatch slots` (list kinds, labels after unlock, sequence
  number of the recovery code), `hatch recovery-code new`, `hatch master
  --remove` (only if the invariants allow it), `hatch rekey` (master vaults
  only: passkeys cannot be re-wrapped from the terminal, so `hatch rekey` on a
  vault with passkey slots refuses and points to the web app).
* `hatch init` creates master + recovery code (no option to skip). Without a
  terminal it would have to print the recovery code to standard output, where
  it may end up in a log: it does so only with an explicit
  `--print-recovery-code`, and otherwise fails before creating anything.
* **Exit codes** for "too new" (15.6), "must be updated first" and "recovery
  code required" are new, distinct and documented, so scripts can tell them
  apart.

## 9. Re-key and guided rotation

### 9.1 Before a re-key: what leaked?

The re-key screen first asks what the user suspects, because the remedies
differ:

* **Only a slot secret, and no copy of the file can have left the machine**
  (for example the master was seen, the vault file is not synced or backed up
  elsewhere): replacing that slot is enough (change the master, regenerate the
  recovery code, remove the passkey). `DK` was not exposed.
* **A slot secret, and a file copy may be elsewhere** (cloud sync, backups, a
  lost laptop), **or `DK` itself** (malware while unlocked, a memory dump):
  re-key and rotate.

### 9.2 What a re-key does

In one transaction, after re-entry:

1. New random `DK'` and a new token salt; `RK'` from `DK'`.
2. The former `DK` goes into the keyring under the former token salt, exactly
   as the format 4 re-key did (DESIGN 9.20, `SqliteVault.rekey`): the
   former vault tokens become "foreign" tokens whose key is in the keyring, so
   **every password stays readable and identical**. Imported tokens keep their
   keyring keys. Stored passwords are re-sealed under `RK'`.
3. New slots for `DK'`: a new master (required if the vault had one, since a
   suspected leak may include it; the key file is kept or replaced as the user
   chooses), a new recovery code (always, shown and confirmed before the
   commit), and each passkey the user wants to keep, re-wrapped with a **fresh
   PRF salt** in one ceremony per passkey. Passkeys not touched are dropped.
   *As built:* passkeys are not wrapped anew yet: the re-key removes passkey and
   device slots, needs the user's consent to do so (`REKEY_REMOVES_SLOTS`), and always sets a master. The
   user adds the passkeys again afterwards. The re-entry can be a passkey.
4. The state record gets a **rotation list**: every entry whose current
   password was readable with the former `DK`: all generated entries with a
   token under the former salt, all stored entries, and entries with imported
   tokens (their keys were in the keyring under the former `RK`).
   *As built:* every entry of the vault at the re-key (notes, cards and the trash included). A list
   of ids does not fit into the state record (one record plaintext, 16 320 bytes, about 400 ids), so
   the state keeps `rotation = {"since": …, "entries": []}` and an entry is open while it was created
   before `since` and has no check mark `rotationDone` at or after `since` in its `ext`
   (vault-format-7.md 12.2, 16).
5. Manifest generation + 1.

Like the format 4 re-key, this needs no Argon2id run beyond the new master and
recovery slots.

**Keyring capacity.** Each re-key adds one former data key while tokens still
need it. Imports stop at 159 keys (DESIGN 9.5), leaving one place. A second
re-key while the first former key is still needed needs a second place: the
re-key is refused with a message ("finish the rotation of the previous re-key,
or delete entries with tokens made outside the vault") if the keyring cannot
take the key. The keyring already keeps only the keys some token needs.

### 9.3 Guided rotation

After the re-key, the app shows the rotation list as a checklist, sorted by
site:

* per entry: open the site's URL, **Rotate** (new generated password from `DK'`;
  the old one moves to the history, still derived from the former `DK` in the
  keyring), copy, and **"Changed at the site"**, which removes the entry from
  the list. A stored entry is rotated the same way or gets a new stored
  password.
* The order (new password in the vault first, then at the site) is safe: until
  the site has the new password, the previous one is one click away in the
  history.
* Entries can be deleted ("no longer used") or skipped (they stay on the list,
  shown as open).
* **Finish:** once the list is empty, the app offers "Forget passwords from
  before the re-key": it drops history entries whose token or secret dates from
  before the re-key; the former `DK` leaves the keyring with the last token that
  needs it (existing `Keyring.retain`). From then on the current file contains
  nothing derived from the former `DK`.
  *As built:* history items have no date, so the step removes every previous password of the entries
  from before the re-key, intermediate ones set after it included (by then every site has the new
  password); it is offered once no writable entry is open and asks for confirmation.
* Notes are listed too, with a hint: secrets kept in notes (security answers,
  recovery codes of other services, TOTP seeds) are exposed in the same way and
  need to be changed at their source.

### 9.4 What re-keying protects, and what it does not

* **Protected afterwards:** someone who has the former `DK` (or a former slot
  secret, or a file copy from before) cannot open the current file or any later
  copy: they are under `DK'`, and the slots that wrap it are new.
* **Not protected: old copies.** A copy of the file from before the re-key
  (backup, pre-update backup, sync history, a stolen laptop's disk, freed
  blocks) opens with the slot secrets of its time and yields the former `DK`:
  every entry, username, note, stored password and generated password of that
  time. No later action can change a file someone already has. The re-key
  screen lists the backups in the vault folder and offers to move them to the
  trash.
* **Re-key without rotation only half helps.** If the former `DK` leaked, the
  attacker can derive every generated password from the tokens and read every
  stored password, and **those passwords stay valid at the sites until they are
  changed there**. The re-key only stops the attacker from following the vault
  into the future (new entries, new passwords). The leak is closed only when
  every site has a new password; the UI says this before the re-key and keeps
  the open count visible until the list is empty.
* After a complete rotation, an old copy still reveals the list of sites,
  usernames and notes of its time. That metadata cannot be taken back.

### 9.5 Why not an asymmetric wrap for passkey slots

Bitwarden wraps the user key with a per-passkey public key, so a key rotation
re-wraps without touching each passkey. For Hatchlock:

* It brings public-key cryptography into the vault. A public key stored in the
  file is exactly what Shor's algorithm attacks: a file copied today could be
  opened by a future quantum computer through that slot, bypassing the PRF
  ("harvest now, decrypt later"). This is the one property SECURITY.md promises
  without reservation. A post-quantum KEM (ML-KEM) would avoid that, at the
  price of new code and a new primitive for a rare operation.
* Its benefit is small: a re-key is rare, the user is present anyway (new master,
  new recovery code), and touching each kept passkey once is part of deciding
  which devices are still trusted.
* A symmetric shortcut does not exist: whatever lets the app re-wrap for a
  passkey without its PRF output must be stored, and storing it under the
  former `DK` hands it to whoever holds the former `DK`, which is the attacker
  the re-key is for.

**Recommendation:** no asymmetric wrap. A re-key touches every passkey that is
kept; the others can be added again later.

## 10. Locking on sleep

### 10.1 The gap today

The server's auto-lock (`WebServer.lockIfIdle`, every second) measures idle time
with `System.nanoTime()`. On macOS and Linux that clock does not advance while
the computer sleeps (Linux `CLOCK_MONOTONIC` excludes suspend; on macOS HotSpot's
clock is understood to pause as well, to be confirmed by the manual check of
phase 0); Windows is to be verified. **Time asleep therefore does not count as
idle: a vault unlocked when the lid closes is still unlocked when it opens,
however long the computer slept.** The frontend's own idle timer
(`web/src/lib/useIdleTimeout.ts`) uses `Date.now()` and fires one second after
wake if the tab still runs and the idle time has passed, which covers part of
the gap, but only while the tab is open and only after the idle period.

### 10.2 Phase 0: lock on wake, idle lock 5 minutes

A standalone fix, shipped before everything else in this concept:

* The maintenance task records the **wall-clock** time of each run
  (`System.currentTimeMillis()`). If two consecutive runs are more than
  30–60 s apart (exact value set by tests), the process was not running: the
  computer slept (or the process was stopped, or the clock was set). The vault
  locks. The threshold is far above one second because the task can be delayed
  for seconds without any sleep: a 1 GiB Argon2id run or memory pressure must
  not lock the vault right after it was unlocked.
* The same check runs at the start of every authenticated request, so the first
  request after waking cannot overtake the next tick.
* Idle time itself is measured on the wall clock as well (or as the maximum of
  both clocks), so time asleep counts.
* **Default idle lock: 5 minutes** (owner decision 5;
  `WebServer.DEFAULT_IDLE_LOCK_SECONDS = 300`).

This works whatever the monotonic clock does. It locks **on wake**, not before
sleep: during sleep `DK` is still in RAM (10.4). False positives (a clock change)
only cause a lock. Tests use the injectable clocks `WebServer` already has.

### 10.3 Browser side

* After the server locks, the frontend learns it on its next request (`423`)
  and clears its state. To show the lock screen at once after wake, the
  frontend checks `/api/state` on `visibilitychange` to visible and on
  `pageshow` (today only `useReveal` listens to `visibilitychange`).
* **Closing the tab**: `pagehide` with `fetch(…, {keepalive: true})` to
  `/api/lock` (`sendBeacon` cannot send the `Authorization` header). A reload
  fires it too; that costs one unlock. Opt-in.
* **Idle Detection API** (Chromium, reports a locked screen) is not used: its
  permission is granted per origin, and the origin's port changes on every
  start, so the user would be asked every time.

### 10.4 Limits

* Only pre-sleep notifications of the operating system could wipe `DK`
  *before* RAM is frozen; they need native code per OS (19). Without them,
  everything locks on wake. During suspend-to-RAM, memory stays powered; an
  attacker with physical access and the means for a cold-boot or DMA attack
  could read it. Hibernation writes RAM to disk, protected only by full-disk
  encryption (FileVault, BitLocker, LUKS), which remains a requirement.
* A screen lock without sleep is not detected by the server; the idle lock
  covers it after 5 minutes.
* Locking wipes `DK` and `RK` in the JVM. The browser keeps whatever it showed as
  JavaScript strings (DESIGN 10).

## 11. Keys in memory

Today (DESIGN 7): every secret once in memory and wiped, Epsilon GC (nothing
moves), no attach, no JVM core dump, no perf data. Additions in this concept:

| Measure | Effect | Effort |
|---|---|---|
| Keep only `DK` and `RK` while unlocked (no `KEK`, 5.3) | one secret less | falls out of section 5 |
| Lock on wake, idle lock 5 minutes (10.2) | the vault no longer survives sleep; shorter unlocked time | small, phase 0 |
| Linux: `prctl(PR_SET_DUMPABLE, 0)` via FFM | no core dump, and other processes of the same user cannot `ptrace` the JVM or read `/proc/<pid>/mem` (without `CAP_SYS_PTRACE`) | small |
| `setrlimit(RLIMIT_CORE, 0)` (Linux, macOS) | no core dump from any signal, not just JVM crashes | small |
| macOS hardened runtime, if the app is signed (15.2) | other non-root processes cannot obtain the task port and read memory | comes with signing |

Rejected: encrypting `DK` in memory under a key held in the same process. That
is obfuscation; anything that can read one can read the other. Deferred (19):
off-heap locked memory for keys, process DACLs on Windows.

**What no design can prevent.** Malware running as the user while the vault is
unlocked can read `DK` from memory, call the API with the session token it reads
from the browser, read the screen and the clipboard. `DK` opens every past and
future password until a re-key *and* a rotation (section 9). What passkeys do
change: the slot secret lives in a secure enclave, TPM or security key and
cannot be copied out. Malware that misses an unlock gets nothing it can use
later, while a keylogger that sees a typed master keeps a permanent key to every
copy of the file. Malware can still wait for the next unlock, or trigger a
prompt itself; it cannot be stopped, only made to need the user's next touch.

## 12. Threat model

Attackers: **(a)** has the vault file; **(b)** has the file and the secret of
one slot; **(c)** controls the synced passkey account (for example iCloud,
including keychain recovery). "Everything" means `DK`: every entry, stored and
generated password of that file, and every later copy until a re-key.

| Slot | (a) file only | (b) file + this slot's secret | (c) passkey account |
|---|---|---|---|
| master, no key file | offline guessing, one Argon2id run (1 GiB) per guess (DESIGN 9.8) | everything | – |
| master + key file | nothing | master without key file: nothing; key file without master: offline guessing as above; both: everything | – |
| passkey on a security key | nothing (256-bit PRF output) | key + its PIN (attempts limited by the hardware): everything; key without PIN: nothing | – |
| passkey on a platform authenticator (Touch ID, Windows Hello) | nothing | the device + its UV, **which usually accepts the device password**: everything | if synced: see next row |
| passkey, synced | nothing | a device with the passkey + its UV: everything | account takeover with keychain recovery + the file: everything. **If the file is synced in the same account, the account alone suffices** |
| recovery code | nothing (256 bits + Argon2id; its salt is plain text, as every salt) | everything, through the recover flow or the attacker's own software | – |
| device (native app, 3.5) | nothing (the device key is not in the file) | the device + its passcode or biometry, with the app: everything; the key alone cannot be copied out where the Secure Enclave protects it (to be confirmed per platform) | – (the key is not synchronised) |

Combinations: **the vault is as strong as its weakest slot.**

| Slot set | (a) file only | Weakest point |
|---|---|---|
| `{M}` (transient, 5.4) | master guessing | master strength; no way back if it is forgotten |
| `{M, R}`, `{M, R, P…}` | master guessing (recovery code and passkeys add nothing against it) | master strength, recovery sheet, passkey devices |
| `{M + key file, R, P…}` | nothing | whichever of key file + master, recovery sheet, passkey device + device password is easiest to get |
| `{R, P…}` (no master) | **nothing: no offline oracle at all**, like a key-file vault | recovery sheet, passkey devices and their UV |
| any set + an old file copy (pre-update backups included) + a removed slot's secret | everything (`DK` unchanged) | re-key + rotation is the only remedy (9) |

Further attackers:

| Attacker | Can | Cannot |
|---|---|---|
| a page on another `localhost` port | trigger a prompt for RP ID `localhost`; with the salt and the user's verification, get a PRF output | open anything without the file (7.1); read the session token or call the API (6.4, 6.5) |
| a local process (any user) that binds loopback ports | while the instance holds both addresses (6.2): nothing; squatting `[::1]:P` for every port: no web start (availability, 6.2); squatting one family at a second start: a refused handoff (6.6); calling the challenge: learn the open vault's name and the app version (6.4) | receive the session token; relay a challenge (6.4) |
| a local user who binds the port after the instance quit (one of the two addresses is enough, 6.5) | serve a page at the same origin if the user manually reloads a tab left on the "Hatchlock has stopped" screen after no answer at all (6.5), and ask for the master there; receive the one request a tab sends in the moment between its page proof and that request, if the instance quits and they bind the port exactly then; receive the token (worthless once the instance is gone, and no secret) with a `GET` within a second of the last proof; serve their page to a second start that opened the browser just as the instance quit (6.6, step 8) | answer the page proof (they lack the token), so receive a secret or the token from an open tab, or put a text or a script into it (6.5): the tab checks a fresh proof before every request but a `GET`, before a `GET` one at most a second old, and again on every focus or return to the tab; on a wrong proof it sends nothing, forgets the token and leaves for `about:blank` (6.5) |
| another account that syncs the same cloud folder as the vault | **today**: read `.instance` with the session token from its synced copy and use the running app; fixed in phase 0 by the local instance directory (6.6) | after phase 0: get the token, which is never in the vault folder |
| someone who can write the vault folder (a shared folder) | before phase 0 / U: plant an instance file (on Windows, where no owner check exists today) and get a lookalike page opened | after: anything; the instance file is per user and checked (6.6) |
| someone at an unlocked, unattended session | show and copy passwords one by one (as today); **with the device password, pass a passkey re-entry**: export, add their own passkey, change the master (5.3) | anything sensitive without the device password or the master |
| someone with a lost phone or laptop | if they pass its UV and have a file copy: everything | anything without UV; anything without the file |
| malware running as the user | everything while unlocked (11) | copy a passkey's secret out of its hardware |

## 13. User flows (short)

1. **First setup (web).** Name → master passphrase with the strength meter (or
   "Use a passkey instead") → recovery code with the explanation of 5.4, shown
   once, as one sheet to print (a print view without anything else on the page)
   or write down; the user types two randomly chosen groups to confirm → offer
   "Unlock with Touch ID / Windows Hello / security key next time" (enrollment,
   7.2). CLI: `hatch init` with master and recovery code.
2. **First unlock after the update.** Unlock as usual → backup, verification,
   migration (15.3) → "Vault updated; a copy is in <path>" → the recovery-code
   screen of 5.4, which must be completed before the vault opens. If the
   migration cannot run (read-only folder, full disk), the vault opens
   read-only with a banner saying why.
3. **Daily unlock.** "Unlock with passkey" is the main button when the vault has
   passkey slots (a click, because Safari requires a user gesture for
   `get()`); below it "Use master passphrase" and "Forgot? Use recovery code".
   No Argon2id run, so no 1.5 s wait and no 1 GiB allocation.
4. **Add / remove a passkey.** Settings → Unlock methods → Add passkey →
   re-entry (master or passkey, the user's choice) → label → OS prompt → test
   ceremony → done. Remove → re-entry → invariant check ("You cannot remove the
   last passkey of a vault without a master; set a master first").
5. **Recover (forgot master).** "Use recovery code" → code (checksum feedback
   while typing) → restricted state → new master (and key file, if the vault
   keeps one), or "no master", which is offered only after one passkey of the
   vault passed a test ceremony in this flow (otherwise `{R, P}` with dead
   passkeys would send the user back here every time) → a new recovery code is
   generated and shown → the user confirms two groups → **one transaction**
   writes both and removes the old ones → unlocked. If the flow is abandoned
   before the commit, nothing changed and the old code still works. CLI:
   `hatch recover`.
6. **Lost device.** From another slot: remove that device's passkey. The app
   asks: "Could someone with that device also have a copy of your vault file,
   and unlock the device (passcode, fingerprint)?" Yes → re-key and rotation
   (9.1). For a synced passkey the slot is the same credential on every device;
   also remove the lost device from the account (Apple ID, Google).
7. **Re-key with guided rotation.** Settings → "Something leaked" → what
   leaked (9.1) → if a re-key is needed: explanation of 9.4 (old copies stay
   readable; passwords must be changed at the sites) → re-entry → new master →
   touch each passkey to keep → new recovery code, confirmed → re-key →
   checklist (9.3) with a visible count until it is empty → "Forget passwords
   from before the re-key".
8. **Lock on sleep.** Always on (10.2): after wake the app shows the lock screen.
   Opt-in: "Lock when this tab is closed".

## 14. API sketch

Additions to docs/API.md; frames as in *Secret frames* there. A **re-entry**
is a frame field group: kind (1 byte: 1 master, 2 passkey) followed by the
kind's fields (master: key file text, passphrase; passkey: a frame with credential id,
authenticatorData and clientDataJSON, then the PRF output). Both kinds have two
fields, so a re-entry is always three. docs/API.md describes the endpoints as built; for passkeys
they are `POST /api/passkey/options` (one for unlock, re-entry and test), `/api/unlock/passkey`,
`/api/slots/passkey/options`, `/api/slots/passkey`, `/api/slots/passkey/test`, `/api/slots/remove` and
`/api/vault/master/remove`. A **master slot spec** is: new master passphrase,
key file text (empty = no key file).

| Endpoint | Purpose |
|---|---|
| `GET /api/state` | adds `slots: {master, keyFile, passkeys, recovery}`, `readOnly` with its reason (15.3), and the states `RECOVERY_CODE_REQUIRED` (5.4), `RECOVERING` (the restricted state) and `TOO_NEW` (15.6) |
| `POST /api/instance` | challenge v2: `Host` the listener's IP literal, no `Origin`, proof bound to the local address; response adds `version` (6.4) |
| `POST /api/unlock` | master, unchanged |
| `POST /api/unlock/passkey/options` | `{challenge, credentials: [{id, prfSalt}]}`; locked state, token required |
| `POST /api/unlock/passkey` | frame: credential id, PRF output, authenticatorData |
| `POST /api/recover/start` | frame: recovery code → restricted state; response: a new recovery code, not yet stored |
| `POST /api/recover/finish` | frame: master slot spec, or empty for "no master", which needs a passkey's PRF output from a test ceremony in this flow that opens its slot; the two confirmed groups → commits both slots |
| `GET /api/slots` | unlocked: list with ids, kinds, labels, dates |
| `POST /api/slots/passkey/options`, `POST /api/slots/passkey` | enroll (re-entry + new credential's PRF output from `get()`, label) |
| `DELETE /api/slots/{id}` | re-entry; passkeys only; invariant errors `409 SLOT_POLICY` |
| `POST /api/slots/recovery/new`, `POST /api/slots/recovery` | a new code to show (re-entry, except in the mandatory step of 5.4, which follows an unlock); then the two confirmed groups → commit |
| `PUT /api/vault/master` | re-entry + master slot spec: set or change the master, and key file on, off, replace (replaces `PUT/DELETE /api/vault/keyfile`) |
| `DELETE /api/vault/master` | re-entry; only if the invariants allow it |
| `POST /api/vault/rekey/options`, `POST /api/vault/rekey` | fresh salts for kept passkeys; re-entry, master slot spec, PRF outputs, confirmed recovery groups |
| `GET /api/rotation`, `POST /api/rotation/{id}/done`, `POST /api/rotation/forget` | the checklist |
| `POST /api/export/…` | take a re-entry instead of the master |

New reasons: `WRONG_PASSKEY` (401, the PRF output did not open the slot),
`PASSKEY_NO_PRF` (400), `WRONG_RECOVERY_CODE` (401), `RECOVERY_CODE_TYPO` (400,
checksum), `RECOVERY_CODE_REQUIRED` (423, the mandatory step is due),
`SLOT_POLICY` (409), `NO_MASTER` (409, command line and master-only
operations), `VAULT_TOO_NEW` (409, 15.4).

## 15. Updates and compatibility

Goal 8: updating is painless, never locks anyone out and never loses data.

### 15.1 How users update today

There is no updater. The user downloads the new file from the latest GitHub
release ([docs/install.md](../install.md); built by `packaging/Package.java` with jpackage in
`.github/workflows/release.yml` on macOS, Windows and Linux, with build
provenance attestations):

| System | Package | Update |
|---|---|---|
| macOS (Apple Silicon) | `hatchlock-X-macos-arm64.dmg` | drag the app into *Applications*, replacing the old one; then **Open Anyway** in *Privacy & Security* (or `xattr -dr com.apple.quarantine`) **for every new version**, because the app is not signed |
| Windows (x64) | `hatchlock-X-windows-x64.msi` (per user, `%LOCALAPPDATA%\Hatchlock`) | run the new `.msi`; the fixed upgrade UUID (`Package.WINDOWS_UPGRADE_UUID`) replaces the old version in place; SmartScreen warns (unsigned). If Hatchlock runs and the user chooses "do not close" in the files-in-use dialog, the install stays mixed until a reboot: the README says to quit first. An *older* `.msi` installed over a newer one replaces it silently (downgrade allowed; see below) |
| Linux | `.deb`, `.tar.gz` | `sudo apt install ./hatchlock-X-linux-x64.deb` upgrades in place. The tarball must **replace** the old folder, not be unpacked over it (left-over files of the old runtime) |

**MSI downgrades (checked in phase U).** jpackage builds the `.msi` from its
own WiX template. In the JDK the release uses (25), `WinMsiBundler` defines
`JpAllowDowngrades` for every application installer (only runtime installers
leave it out), and with it `main.wxs` makes the `UpgradeVersion` entry for
newer installed versions a real upgrade entry (`OnlyDetect="no"`, `Minimum` =
the version being installed) and leaves out the `JpDisallowDowngrade` error
action. So installing an older `.msi` over a newer one removes the newer
version and installs the older one, without a message. This was read from the
JDK 25 sources (`WinMsiBundler.java`, `main.wxs`), not run on Windows; the
install-over test of 15.11 is to confirm it in CI. **Decision: allowed, as
it is.** Vaults are outside the installation and never touched by it; from
1.5 on, an older version shows `TOO_NEW` for a vault of a newer format and
changes nothing (15.6), and 1.0–1.4 do not start on such a default vault, also
without changing it. Going back to an older version on purpose (a broken
release) stays possible without uninstalling first. Blocking downgrades would
need our own copy of jpackage's WiX template, which would then have to follow
every JDK update.

Vaults live in `~/.hatchlock/` (Windows `%USERPROFILE%\.hatchlock\`), outside
the app, so installing or removing the app never touches them. The `hatch`
command is part of the same package (macOS: a link into the app bundle;
Windows: `hatch.exe` next to the app; Linux: `/opt/hatchlock/bin/hatch`), so the
app and the command line are updated together. A user who runs a separate jar
(`java -jar hatchlock-X.jar`) updates it separately; the format rules (15.4,
15.6) protect the vault either way.

### 15.2 macOS: quarantine and signing

Today every update repeats the Gatekeeper dance, which is the main pain.

| Option | Cost | What it changes |
|---|---|---|
| Stay unsigned | none | **Open Anyway** for every version; README instructions as today |
| **Developer ID signing + notarization** | Apple Developer Program, USD 99 per year; CI work | no Gatekeeper prompt for downloads |
| Homebrew cask | none | Homebrew is phasing out casks that fail Gatekeeper, so this also needs signing (to be confirmed) |

What signing involves, concretely:

* **Native code inside jars.** Notarization rejects unsigned native libraries,
  also inside jars. `sqlite-jdbc` carries its native libraries for every
  platform in the jar. Recommended: put the macOS library into the app bundle,
  sign it there and point `org.sqlite.lib.path` (and `org.sqlite.lib.name`) at
  it; strip the other platforms' libraries from the macOS build of the jar.
* **Entitlements.** The hardened runtime is required. jpackage's default
  entitlements include `allow-jit`, `allow-unsigned-executable-memory`,
  `disable-library-validation`, `allow-dyld-environment-variables` and
  `debugger`; the last three would allow code injection
  (`DYLD_INSERT_LIBRARIES`) or debugging. Hatchlock passes its own minimal set
  with `--mac-entitlements`, expected to be `allow-jit` and
  `allow-unsigned-executable-memory` (confirmed by the smoke test below).
  Bonus: the hardened runtime denies other non-root processes the task port
  (section 11).
* **Order in the release workflow.** Sign with `--mac-sign`, notarize with
  `notarytool` and **staple inside the package job**, before the build
  provenance attestation and the upload: stapling changes the DMG, so the
  attested file must be the stapled one. Secrets: the certificate and an App
  Store Connect API key.
* **Smoke test in CI:** launch the signed, stapled app (`spctl --assess`, then
  start the bundle headless and unlock a test vault), so a missing entitlement
  fails the release instead of the user.
* **Identity.** The certificate shows the enrolled legal name of the developer
  account in macOS dialogs.
* **Shipped as its own release**, so that a signing problem is never mixed with
  a format change.
* **Decision for now (17, decision 9): not done.** No Apple Developer Program
  yet; the builds stay unsigned and the README explains how to open and update
  them.

Windows: an Authenticode certificate (or Microsoft's hosted signing service, a
monthly fee) removes "unknown publisher"; SmartScreen reputation still builds
over time. Later. Linux needs nothing.

### 15.3 When a vault is migrated

Migration is **opportunistic**: it happens only when it is safe, and if it
cannot happen, the vault still opens.

A format 5 vault (or 2–4) is migrated only when **all** of these hold:

* the unlock is **interactive**: in the web app, or by `hatch` with a terminal
  on standard input. Never by a non-interactive `hatch` run (cron, scripts):
  on a vault synced between two computers, a scheduled command on one would
  otherwise update a file that the other, still on 1.x, then cannot open
  (15.5);
* the file is **not** under `backups/` or `.trash/` of a vault folder (those
  open read-only; 15.4);
* the file and its folder are writable.

Sequence, all while the vault lock is held:

1. **Settle the journal** with a write connection (`BEGIN IMMEDIATE; COMMIT`),
   so that no hot journal is left; `backupTo` uses a read-only connection,
   which could not roll one back.
2. **Backup** (15.4), then **verify** it.
3. **Migrate**: formats 2–4 to 5 with the existing code (one transaction, as
   today, DESIGN 9.9), then 5 to 6 (one transaction, 4.5). One backup before
   both. A crash between the two leaves a valid format 5 file, which is
   migrated to 6 next time.

**If anything fails** (read-only medium or folder, full disk, a cloud-only
placeholder that cannot be read for the copy, a failed verification) or the
unlock is not interactive: the vault opens **in format 5, read-only**. Reading,
showing and copying passwords and the encrypted export work. A banner says why,
with the exact reason, and the next interactive unlock tries again. Nothing is
written to the file, not even the journal settlement of step 1 if the folder is
read-only (today's best-effort `settleJournal` behaviour). The mandatory
recovery code (5.4) does not apply, since no slot can be written.

**Read-only never loses input.** Writing actions are unavailable from the
start, not refused at save time: the web app disables **every action that
writes the file**, with the banner's reason: new entry, edit, new password
(rotate), set or replace a stored password, import, delete entry, master
passphrase change, key file on, off or replace, and rename or delete of this
vault (whose file would be moved). Nobody types
a new site password into a form that cannot be saved. If a save is refused
anyway (the vault became read-only while a form was open), the form keeps its
content and offers *Copy* for every field, the password included. `hatch`
refuses writing commands before it asks for any input.

**A failure that repeats.** Some causes do not go away by themselves (a
`backups/` folder that is not writable, a cloud placeholder that is never
downloaded, a bug in the verification). After a failed attempt the banner
offers **"Save the backup to another folder"**: the user picks a folder, the
backup is written and verified there exactly as in 15.4, and the migration
runs. This is the one exception to "next to the vault" (15.4), and only on the
user's explicit choice. If the chosen folder looks like a cloud or shared
folder (a known sync client's folder, a network drive), the dialog warns: "This
copy opens with your current master passphrase for as long as it exists, also
after you change the master." The location is recorded in the vault's state
record, so that *Vaults → Backups* and the old-master reminder (15.4) still
list it. There is no path that migrates without a verified backup.

Why read-only instead of full format 5 support: keeping a second write path
for an old format doubles the code that writes vaults, for a state that is
meant to last until the next unlock. The format 5 *read* path exists anyway,
because the migration needs it, so read-only access costs nothing extra.

### 15.4 The backup before a migration

* **Where:** `<folder of the vault file>/backups/`, the folder `hatch vaults
  backup` already uses (`700`, files `600`). For a vault opened with
  `--vault <path>`, the `backups/` folder next to that file. Never anywhere
  else automatically: the backup is stored exactly where the vault already is,
  so it is synced only if the vault folder itself is synced. The only other
  place is a folder the user picks after a failed attempt (15.3), with a
  warning and a recorded location.
* **Name:** `<vault>-before-format-6-g<generation>-<digest>.db`, with the
  manifest generation of the verified vault and the first 8 hex digits of the
  SHA-256 of its manifest record. A generation alone is not unique: two
  computers, an old synced copy, a restored conflict copy or a re-created vault
  can share it.
* **Reuse:** an existing backup is reused, and nothing is written, only if its
  manifest record is **byte-identical** to the vault's (and it passes the
  verification below). Then it holds exactly the same records. Otherwise a new
  file is written. An unlock that fails to migrate again and again therefore
  never fills the disk, and a different vault never hides behind an old
  backup.
* **How:** `VACUUM INTO` after step 1 of 15.3.
* **Verification** before the migration starts: `fsync` of the file and the
  folder; reopen the copy; `PRAGMA integrity_check` is `ok`;
  `user_version` is the old format; with the keys already in hand, the copy's
  wrapped data key opens and its manifest verifies (DESIGN 9.7). Only then
  does the migration transaction begin.
* **Retention:** never deleted automatically. The app lists pre-update backups
  under *Vaults → Backups* with "opens with Hatchlock 1.x and the master
  passphrase of that time". When the master is changed or removed, or the vault
  is re-keyed, the app reminds the user that these backups still open with the
  old master and offers to move them to the trash (`.trash/`).
* **Files under `backups/` and `.trash/` are never migrated.** They open
  read-only (format 5 read path). To use one, the user restores it explicitly:
  `hatch vaults restore <file> [<name>]` (new in the compatibility release,
  1.5) copies it into the vault
  folder under a new name, where it is an ordinary vault.
* **The user is told:** after the migration, the web app shows once "Vault
  updated. A copy of the previous version was saved in <path>"; `hatch`
  prints the same line to standard error.

### 15.5 Two computers and synced vault folders

A vault folder synced between computers (a cloud folder) meets two versions:

* **Order of updates.** The release notes and the post-migration message say:
  "If you use this vault on another computer, update Hatchlock there too.
  Hatchlock 1.x cannot open the updated vault." (1.5 and later 1.x versions
  say that a newer version is needed; 1.4 and older do not start on it.) Since only an
  interactive unlock migrates (15.3), a scheduled `hatch` command never
  updates the file behind the user's back.
* **Conflict copies.** Sync services write copies such as
  `vault (conflicted copy 2026-12-24).db` or `vault 2.db`, whose names do not
  match the vault-name pattern `[a-z0-9][a-z0-9_-]{0,39}`
  (`VaultDirectory.NAME`), so the vault list never shows them and edits in them
  are stranded. New in 1.5: the vault list shows other `.db` files of the
  folder under "Possible sync conflict copies", with `hatch vaults restore` to
  take one in under a valid name.
* **A sync that brings back an older copy.** If the service replaces the
  format 6 file with an older format 5 copy, the recovery code created after
  the migration is not in that copy. The vault is then migrated again and asks
  for a new recovery code; the screen says: "If you created a recovery code
  before, your sync service restored an older copy of this vault. That earlier
  code does not open this copy; keep the new one."

### 15.6 Going back to an older version

* **Format 6 and Hatchlock 1.0–1.4.** `SqliteVault.open` reads
  `user_version`; any value other than 0, 2, 3, 4, 5 throws
  `VaultStorageException("Unsupported vault schema version 6")` before
  anything is written. In 1.0–1.4 that call happens in `Main`, outside every
  handler for that exception: **the web app does not start at all** when its
  default vault is format 6 (when started from the Dock or Start menu, nothing
  visible happens), and `hatch` ends with an uncaught error. Released versions
  cannot be changed; the release notes and the README say what to do: install
  the new version again, or open the pre-update backup with the old version
  (`--vault <backup file>`).
* **From the compatibility release 1.5 on (16, phase U):** an unknown higher
  format is a **vault state**, `TOO_NEW`, not an exception from the
  constructor: the web app starts and shows "This vault was updated by a newer
  Hatchlock (vault format 6). Install Hatchlock 2.0 or newer to open it; a copy
  from before the update is in <backups folder>." (`VAULT_TOO_NEW`); `hatch`
  prints the same and exits with a dedicated code. The format-to-version table
  is a constant in the code.
* **Never damage.** Opening runs `PRAGMA journal_mode = DELETE`,
  `secure_delete` and `foreign_keys` before the version check
  (`VaultRepository.connect`). This is harmless only because format 6, and
  every later format, keeps `journal_mode = DELETE`: a WAL vault would be
  converted by an old version's first connection. **Constraint: no future
  format may use WAL.** A test runs the released jars 1.0.0 to 1.4.0 against
  format 6 fixtures (web app start, every command) and asserts that the file is
  byte-identical afterwards (`src/test/resources/fixtures/newer/check-old-versions.sh`,
  results in the README there); the compatibility release itself is covered
  by unit tests on the same fixtures.

### 15.7 Rules for later format changes

Passkey slots (phase 3) and the rotation list (phase 4) arrive after 2.0. If
they changed the file under the same `user_version 6`, a 2.0 installation could
open a vault written by 2.2 and rewrite the manifest or the state record,
dropping what it does not know. Rules:

1. **Format 6 defines everything this concept needs from the start:** all
   four slot kinds (with the passkey and device parameters of 4.2) and the state
   record's keys (recovery-code state, rotation list), even though the UI for
   passkeys and re-keying comes later. 2.0 can therefore read, keep and
   rewrite every slot and every state key that later 2.x versions write. The
   passkey parameter encoding and `SK_P` are settled with known-answer tests in
   phase 1, before any passkey code exists; if phase 3 still has to change
   them, that is format 7 under rule 4, not a silent change of format 6.
   A version that knows passkey slots but cannot use them (2.0, before phase 3)
   and meets a vault without a master (`{R, P…}`, possible from phase 3 on)
   says on the unlock screen: "This vault is unlocked with a passkey. Use
   Hatchlock 2.x or newer (the version that added passkeys), or your recovery
   code." It does not offer only the recovery flow, which would consume the
   code for nothing.
2. **Unknown slot kind** (from a later format): the vault opens read-only, as
   in 15.3; nothing is written.
3. **Unknown keys in the state record's JSON** are kept unchanged when the
   record is rewritten.
4. **Anything an older reader of the same format could damage** gets a new
   `user_version`, with the backup and migration rules of 15.3 and 15.4 and a
   new row in the format-to-version table.

### 15.8 Running instance during an update

* macOS: Finder does not replace an app that is running; the user quits it
  first. Windows: the installer's files-in-use dialog names Hatchlock (15.1).
  Linux: `dpkg` replaces the files while the old process keeps running from
  the files it has open.
* Afterwards an old instance may still run. Section 6.7 defines every
  combination: a new start opens the old instance's page and says that an
  older version runs; an old start never opens a page of a new instance and
  never sends a token.

### 15.9 Update check

**Rejected** for now. The app makes no network requests at all ([docs/user-guide.md](../user-guide.md),
*Version and updates*), and that is worth more than a notification. An opt-in
check from Java to `https://api.github.com/repos/src-dbgr/hatchlock/releases/latest`
would send no data but the request itself, yet it would reveal to GitHub (and
the network) that this computer runs Hatchlock, add the first outgoing
connection to the code, and need a TLS client in the hardened process. The
footer's "Check for updates" link stays. To be revisited if users miss
security releases.

### 15.10 Releases

* **Release Please releases from `main` only.** Format 6 needs phases 1 and 2
  together (a format 6 vault without the mandatory recovery-code step must
  never ship). Recommended: an integration branch `format-6`; the small PRs of
  phases 1 and 2 are reviewed into it with full CI; it is merged into `main`
  once both are complete, and that merge produces 2.0. `main` is merged into
  `format-6` regularly (at least after every 1.x release), so the final merge
  holds no surprises. The commit that reaches `main` carries `!` or a
  `BREAKING CHANGE:` footer, so that Release Please bumps the major version.
  `main` stays releasable for 1.x fixes meanwhile. (Rejected: a feature flag, which would
  put a second, switched-off write path into security code; a 1.x maintenance
  branch, which Release Please would need extra configuration for.)
* **Order and spacing:** 1.5 (compatibility) first, then several weeks before
  2.0, since there is no updater and users update when they notice. Signing
  (15.2) as its own release, ideally before 2.0. Localhost (phase L) as its
  own release between them.
* **Draft releases.** Today Release Please publishes the release (marked
  *Latest*) when the release PR is merged, and `release.yml` uploads the files
  afterwards, so for a while the latest release has no downloads. Recommended:
  Release Please creates drafts; the workflow publishes after upload and
  attestation. Implemented in phase U (`draft` and `force-tag-creation` in
  `release-please-config.json`; docs/RELEASING.md).
* **Release notes of 2.0** start with *Upgrade notes*, written for users coming
  from any 1.x version (added to the release PR, `BEGIN_COMMIT_OVERRIDE` or an
  edit of the text; docs/RELEASING.md gets a checklist item): the vault format
  changes on the first unlock in the app; 1.x versions cannot open updated
  vaults, and versions up to 1.4 do not even start on them; where the automatic backup is;
  update every computer that uses the vault; the mandatory recovery code and
  why; the address is now `http://localhost:<port>`; quit the running app
  before installing.
* **Version number:** the format change ships as **2.0.0** (a commit with `!`
  makes Release Please bump the major version), so the number itself says that
  going back is not possible (owner decision 6, 17).

### 15.11 Test strategy for updates

* **Fixtures from every release.** A script builds the tagged jars 1.0.0 to
  1.4.0, creates vaults with each (`hatch init`, entries of every kind:
  generated, stored, imported tokens, history; with and without key file;
  several vaults in a folder) through the non-console input path, and commits
  the files with the expected passwords. All of 1.0–1.4 write format 5; the
  existing fixtures of formats 2–4 stay. Implemented in phase U with the
  released jars (`src/test/resources/fixtures/released/`, `ReleasedFixturesTest`).
* **Upgrade tests:** each fixture opened by the new version through the web
  app and through `hatch` with and without a terminal: every current and
  previous password unchanged; backup written and verified; the mandatory
  recovery-code step; format 6 verified; a non-interactive run leaves the file
  untouched and read-only.
* **Failure tests:** full disk, read-only folder, read-only file, an existing
  verified backup (reused only with a byte-identical manifest), a backup with
  the same generation but another manifest (a new file is written), an
  existing broken backup, a failed verification, a hot journal left by a
  crash, "save the backup to another folder": in each case the vault opens
  read-only in format 5, or migrates correctly, and never loses data.
* **Gate tests (5.4):** a `{M}` format 6 vault on a read-only folder, opened
  from `backups/`, and with a disk that fills at the recovery-slot commit: the
  vault opens read-only, never stays locked; after the 14 days, non-interactive
  reads on a read-only vault still work.
* **Read-only UI tests:** writing actions disabled from the start; a refused
  save keeps the form with *Copy*; `hatch add` refuses before prompting.
* **Crash tests:** a fault injected at every step (after the backup, inside each
  transaction, before each commit): the file is a valid format 5 (or 2–4)
  file, and the next interactive unlock migrates.
* **Downgrade tests:** 15.6, byte-identical file; web app start of 1.5 on a
  format 6 vault shows `TOO_NEW`.
* **Format evolution tests:** a vault with an unknown slot kind and with
  unknown state keys (15.7).
* **Instance tests:** every row of 6.7 with real old jars and fake listeners
  on `[::1]:P`.
* **Packaging:** an install-over test per OS in CI where feasible (MSI upgrade
  over the previous release's MSI, `dpkg -i` over the previous `.deb`), and
  the macOS smoke test of 15.2.

## 16. Implementation plan

Small pull requests, each with its DESIGN.md, API.md, README and SECURITY.md
changes in the same PR. Releases group them so that no release leaves users in
a half state.

0. **Fixes of problems that exist today**, independent of everything else;
   ship now:
   * lock on wake, idle lock 5 minutes (10.2; `DEFAULT_IDLE_LOCK_SECONDS` from
     600 to 300). Tests with the injectable clocks of `WebServer`; a manual
     check of sleep on macOS, Linux and Windows;
   * the instance file moves out of the vault folder into the per-user local
     instance directory as `proto=1` (127.0.0.1 only, today's proof), with its
     own `.lock`, the directory rules and the Windows owner and ACL check
     (6.6); the folder keeps its `.instance.lock`. The phase 0 starter already
     ignores unknown lines and reports an unknown `proto` as "a newer Hatchlock
     is running". Tests: a synced-folder simulation (the vault folder holds no
     token); a planted file with a foreign owner or a writable ACL on Windows;
     a symlinked or foreign-owned instance directory; a stale local file after
     a crash while a ≤ 1.3 instance holds the folder lock (no alarm, in-folder
     file used); a local file wins over a two-line in-folder file; case
     variants of the folder path on macOS and Windows; an unknown `proto`;
     ≤ 1.3 starters against such an instance.
S. **macOS signing and notarization** (15.2), its own release; waits (owner
   decision 9 in 17: no Apple Developer Program for now).
U. **Compatibility release (1.5)** (before any format change): `TOO_NEW` as a
   vault state (15.6); the starter side of the handoff of 6.6 (`proto=1` and
   `proto=2` files, unknown lines ignored, unknown `proto` → "a newer Hatchlock is
   running", challenge v2 with **frozen test vectors** that phase L must
   pass unchanged); `hatch vaults restore` and the
   conflict-copy list (15.4, 15.5); draft releases; the fixture, upgrade and
   downgrade test harness (15.11); the MSI downgrade check.
L. **localhost** (section 6), its own release after U, **after a second
   adversarial review of section 6 and the `hatchlock.localhost` test plan
   (7.1)**: probe and dual-stack bind, resolution check, `RequestGuard` table,
   challenge v2, `hosts=` line, explanation pages, the stopped-tab behaviour.
   Tests: the guard table of 6.4 (every accepted and refused Host and Origin);
   bind cases of 6.2 (squat `[::1]:P` and assert that `hosts=127.0.0.1` is
   never written; no IPv6 stack; IPv6 stack without `::1`; `preferIPv4Stack`;
   exclusive binds on Windows); handoff rows of 6.7 with old jars; a relaying
   squatter against challenge v2; that the server computes the v2 proof from
   the accepting listener and never from `Host` (a request to the IPv4
   listener with `Host: [::1]:P` gets the IPv4 proof); the constant `A` strings, and that
   `java.net.http` to `http://[::1]:P/` sends exactly `Host: [::1]:P` and the
   guard accepts it end to end; the probe on Windows and macOS (skipped) and
   Linux; `proto=` forward compatibility against the 1.5 starter; the
   non-synced instance directory; retry-before-wipe in the frontend; a forged
   instance file on Windows; resolution check with a fake resolver; a
   recording listener proves that no starter ever sends the token.
   *Implemented* (DESIGN 9.4 and 10). The RP ID stays `localhost` (7.1): Safari
   sends `*.localhost` through a configured proxy but not `localhost`, WebAuthn
   allows plain `http` only for `localhost`, and on Windows Java cannot check
   reliably how `*.localhost` resolves. The challenge is answered only when
   `Host` is the literal of the accepting listener, so a request to the IPv4
   listener with `Host: [::1]:P` gets `403`, not the IPv4 proof (stricter than
   the test wording above; the proof never depends on `Host` either way).
   The rows of 6.7 are tested against fake instances and starters that speak
   each protocol exactly (`proto=1` with challenge v1, `proto=2` with the
   frozen v2 vectors), not with real old jars: the build and CI run offline
   and hold no released jars, each released jar committed to the
   repository would add about 20 MB of binary, and building one from its
   tag inside a test would need a second build with its own frontend. The
   protocols those jars speak are pinned instead by the frozen vectors and by
   the fake instances of `InstanceFileTest` and `LocalhostHandOffTest`.
1. **Format 6** (on the integration branch, 15.10): `slots` table with all
   four kinds, state record with all keys, slot parameters and aad, manifest
   over every record (4.4), migration 5 → 6 after the existing 2–4 → 5 path,
   the opportunistic migration of 15.3 with backup and verification, read-only
   format 5 access, the rules of 15.7, `KEK` no longer kept,
   `PUT /api/vault/master` with a master slot spec. Tests: 15.11; the tamper
   suite of DESIGN 9.7 extended to slots and the state record (remove, insert,
   swap, roll back, edit params, slot from another vault, old `wrapped_dk`
   column put back).
2. **Recovery code** (integration branch; with 1 → 2.0): encoding, checksum and
   typo localisation, recovery slot, the mandatory step of 5.4 in the web app
   and the command line (terminal and grace period), restricted recover state,
   `hatch recovery-code new`, `hatch recover`. Tests: known-answer test of the
   encoding and of `SK_R`, recomputed independently in Python as for tokens;
   checksum rate 2⁻¹⁹ on a large random sample; typo localisation on every
   single substitution; Crockford aliases; abandoned flows leave the old code
   valid; the restricted state refuses every other endpoint; the grace period
   and its exit code with an injected clock; invariant property tests over
   random sequences of slot operations.
3. **Passkey slots** (needs L): enrollment (create then get), unlock, remove,
   test action, labels in meta records, re-entry with the user's choice of
   slot, removing the master. Tests: KAT for `SK_P`; server-side
   authenticatorData checks; frontend unit tests with a mocked
   `navigator.credentials` (no PRF result at create, mismatching results,
   provider without PRF); end-to-end tests in Chrome with a CDP virtual
   authenticator with PRF (`WebAuthn.addVirtualAuthenticator`, `hasPrf`),
   including UV off → refused.
   *Implemented* (DESIGN 9.22). Decided where this concept left it open, each time for the safer simple way:
   * The server checks `clientDataJSON` as well (7.2).
   * The re-entry of an enrollment comes with the request for the options, with the passkey's name; the offer is
     then good for one commit within this unlock (as for a new recovery code), so a mistyped master is found before
     a passkey is created, and nobody touches a passkey twice more.
   * Removing the master needs a passkey as the re-entry, not the master, and on a vault without a master the
     re-entry for removing a passkey must be another one that stays: proof that the vault can still be opened here. The
     recover flow asks for the same proof (5.2). Hence there is no `hatch master --remove` (section 8): the command
     line cannot give it.
   * A passkey cannot be renamed: a slot's meta record is written once, with the slot. Remove it and add it again.
   * The end-to-end test needs Playwright, which is no dependency of this project; it is a script to run by hand
     (`web/e2e/passkeys.mjs`), and unit tests cover the same logic.
   *Not built:* creating a vault with a passkey instead of a master, and the offer to add one right after
   creation (13.1), and keeping passkeys through a re-key (9.2). To confirm on real devices: section 7.3, and whether
   every browser asks for the second prompt of an enrollment (`get()` after `create()`) without another click; if one
   does not, the app shows a button for it. The same for unlock and every re-entry, above all in Safari, which wants a
   user gesture: `get()` follows the click only after the page proof and the request for the options, and in an export or
   a new master also after the strength check of the passphrase.
4. **Re-key and guided rotation**: "what leaked" step, re-key with kept
   passkeys, rotation list in the state record, checklist, forget step, backup
   reminder, CLI `hatch rekey` for master-only vaults. Tests: every password
   identical right after re-key; the former `DK` with the new file opens
   nothing; an old copy plus an old slot secret does not open the new file;
   rotation empties the list; "forget" removes the former key from the keyring;
   keyring-full refusal.
5. **Memory hardening**: `PR_SET_DUMPABLE`, `RLIMIT_CORE` via FFM. *Implemented* (DESIGN 7.2): the hardened
   JVM and the relay call them at start and read them back; a failure is one line on standard error and
   stops nothing; `PT_DENY_ATTACH` on macOS and a Windows Error Reporting exclusion are deliberately not used.

Throughout: every claim in DESIGN.md backed by a test, as today; no change to
any existing label; the hardened JVM flags unchanged.

## 17. Owner decisions

Recorded December 2026.

1. **Re-entry:** a passkey suffices for sensitive operations. The user chooses
   per operation which slot to re-enter with; the dialog offers every kind the
   vault has (master, passkey). The recovery code is never a re-entry (5.3).
2. **Recovery code:** 256 random bits, so that SECURITY.md's 128-bit statement
   holds without relying on Argon2id. Encoded in Crockford base32 with a 19-bit
   checksum, 55 characters in 11 groups; Argon2id stretching kept for partly
   exposed codes (3.3).
3. **Migration to format 6:** automatic, with a verified backup first; carried
   out on the first *interactive* unlock that can do it safely, otherwise the
   vault opens read-only until then (15.3).
4. **Recovery code mandatory:** allowed sets `{M, R}`, `{M, R, P…}`,
   `{R, P…}`; `{M}` only transiently after migration. The web app requires it
   before the vault opens; `hatch` in a terminal requires it; non-interactive
   runs get a grace period (5.4).
5. **Default idle lock:** 5 minutes (10.2).
6. **Version number of the format change: 2.0.0** (15.10), so that the number
   says "no way back". The compatibility release 1.5 already says "Install
   Hatchlock 2.0 or newer" for format 6 (`VaultFormat.FIRST_VERSION`), so
   format 6 never ships in a version below 2.0.
7. **Grace period for non-interactive runs on `{M}` vaults: 14 days** after
   the migration, then the dedicated exit code (5.4).
8. **Non-interactive writes on a vault not yet migrated are refused** until one
   interactive unlock (15.3), as designed: this protects synced vaults, at the
   price that a script that writes (`hatch add`, `rotate`) fails after the
   update until the user opens the vault once, and that users who always pipe
   the master into `hatch` stay read-only until then. The release notes say so.
9. **macOS signing and notarization: not for now** (the Apple Developer
   Program costs USD 99 per year). Phase S (15.2) waits; the builds stay
   unsigned, and the README explains how to open and update them. Windows
   signing: later.
10. **Native apps on a shared Rust core.** Native apps for macOS and iOS will
    be built on a core written in Rust, introduced in stages. The Java
    implementation stays the reference (the "oracle"): before any second
    implementation exists, language-neutral test vectors (plain files with
    inputs and expected outputs, produced and checked by the Java code, such as
    `challenge-v2-vectors.txt`) pin every construction, and the Rust core must
    pass them unchanged.
11. **Format 6 defines a fourth slot kind, "device"** (3.5): a random device
    key kept in the platform keychain of a native app (with the Secure Enclave
    where available) wraps `DK`. It is visible and removable from the desktop,
    a re-key drops it (the app enrolls again), and it makes the vault as strong
    as "device + its passcode", like a passkey. It does not replace the
    recovery code (5.1). Details the native-app work will refine are marked so
    in 3.5.

## 18. Open questions and risks

Owner decisions are recorded in section 17; what remains open is listed here.

1. **Section 6** was judged safe to implement by the second adversarial
   review, given the local instance directory and `proto=` (now in 6.6). The
   phase 0, U and L pull requests get the same adversarial review against
   the code.
2. **RP ID `localhost` versus `hatchlock.localhost`** (7.1): decided,
   `localhost` (16, phase L).
3. **Per-OS confirmations** (6.2, 6.3, 15.1): browsers' resolution of
   `localhost`, precedence of specific over wildcard binds, exclusive binds on
   Windows, Safari with PAC files, MSI downgrade behaviour.
4. **Platform support is uneven and partly unconfirmed** (7.3): Windows Hello
   PRF (low/medium confidence), Safari with security keys (buggy), Firefox
   versions, third-party providers. Which combinations does the README call
   supported?
5. **PRF output of synced passkeys is not reliably identical across devices**
   (Apple forum reports, 2026). Per-device enrollment is recommended; is that
   acceptable to users who expect sync to "just work"?
6. **`residentKey: "discouraged"`**: confirm in the enrollment tests that every
   platform authenticator still creates a passkey with PRF.
7. **`System.nanoTime` during sleep on Windows** (10.1): verify; the phase 0
   fix does not depend on it.
8. **Recovery code in words instead of base32** if usability tests show that
   55 characters are too error-prone (3.3).
9. **Command line on vaults without a master:** refuse (recommended), or let
   `hatch` route commands through a running web app instance.
10. **Risk: more slots, more surface.** Every added slot is a new way in. The UI
    should show the weakest slot plainly ("Anyone with your recovery sheet can
    open this vault"); device slots (3.5) add one way in per enrolled device.

## 19. Later or rejected

* **Master + security key** as a second kind of master-slot factor: later, if
  asked for. Needs WebAuthn (no command line); several keys mean several
  master slots and a master change touching each key.
* **"Require a device for daily unlock"**: rejected (3.4, option D); the app
  cannot tell synced from device-bound passkeys without attestation.
* **One-time launch code** instead of the session token in the URL fragment,
  exchanged by the page for the token, so that a URL kept in browser history
  is worthless (6.5): later.
* **Native OS signals** for screen lock and pre-sleep (macOS
  `CGSessionCopyCurrentDictionary` / `NSWorkspaceWillSleepNotification`,
  Windows WTS session state / `PowerRegisterSuspendResumeNotification`, Linux
  logind `PrepareForSleep` and `LockedHint`): later, one PR per OS, only if
  lock on wake proves insufficient.
* **Off-heap, `mlock`ed key memory** (and `MADV_DONTDUMP`): later; `Secret`,
  `Hmac` and `RecordCipher` work on `byte[]`, so every derivation would copy and
  wipe key blocks.
* **Windows process DACL:** later.
* **Idle Detection API:** rejected; per-origin permission and a new port on
  every start (10.3).
* **Polling for an IPv6 loopback that appears later:** rejected (6.2, step 3).
* **`POST /api/instance/newer`** (telling a running instance that a newer
  version was started): dropped; it needed the token or a second protocol,
  and the starter can say it itself (6.6, step 7).
* **Slot-change notices after unlock:** dropped; the slot list with labels and
  dates is enough.
* **Asymmetric wrap of passkey slots** (Bitwarden's approach): rejected (9.5).
* **Per-slot pepper:** dropped (3.2).
* **In-app update check:** rejected for now (15.9).
* **Full format 5 write support after the update:** rejected; read-only until
  migrated (15.3).
* **Own apt repository / auto-updater:** not now; downloads with attestations
  stay the only distribution.
