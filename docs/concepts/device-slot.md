# Concept: device slot with the Secure Enclave (Touch ID and Face ID)

*Status: draft, December 2026 (revision 2: the findings of an adversarial self-review and of an
independent adversarial review folded in, section 15). Phase J (the Java side, section 7) is built;
nothing else is. It refines the device slot of the concept
[unlock-and-recovery.md](unlock-and-recovery.md) (section 3.5, owner decisions 10 and 11 in
section 17), which left three points to the native-app work: how the device key is protected, what
the app shows as the label, and how the app recognises its own slot. The slot itself (kind 4) is
already part of vault format 7 ([docs/vault-format-7.md](../vault-format-7.md), section 4); this
concept does **not** change the format. Section numbers of the form "DESIGN 9.1" refer to
[DESIGN.md](../../DESIGN.md), "F7 §4.4" to the format 7 specification, and "UR 3.5" to the concept
unlock-and-recovery. Sources are listed in section 19; `[n]` cites them. Statements about Apple
platforms that the cited documentation does not settle are marked **(spike)** and are answered by
phase 0 (section 17) before anything else is built.*

The native apps for macOS and iOS (UR decision 10: a shared Rust core, the Java app stays the
reference) should open a vault with Touch ID or Face ID, as other password managers do, without
typing the master passphrase every time. Format 7 already reserves a slot for this: a 32-byte
device key, kept on one device and never in the file, wraps the data key `DK`. What is missing is
how that device key is kept so that only the enrolled user, on that device, after a biometric
match, can use it; what the Java app does with such slots; and what is possible without the paid
Apple Developer Program.

## 1. Goals and non-goals

Goals:

1. **Daily unlock with Touch ID or Face ID** in the native macOS and iOS apps, through the device
   slot of format 7, with no change of the vault format and no new `user_version`.
2. **The secret behind the slot never leaves the Secure Enclave in usable form.** The device key is
   not stored anywhere; it is recomputed for each unlock from operations that only the Secure
   Enclave of that device can perform, and only after a biometric match.
3. **Keep SECURITY.md's post-quantum promise.** Whatever the device stores must not let a future
   quantum computer, together with a copy of the vault, reach `DK` (section 4.3).
4. **One construction on both platforms**, pinned by language-neutral test vectors that the Java
   reference produces and the Rust core passes unchanged (UR decision 10).
5. **The desktop stays in charge.** The Java app (web app and `hatch`) lists every device slot,
   removes one after a lost or stolen device, keeps them on every write, and never needs to open
   one.
6. **Works without the paid Apple Developer Program on the Mac**, with an ad-hoc signed local build
   (UR decision 9). The iPhone app's requirements are stated so that the owner can decide on the
   program when that app is due.

Non-goals:

* **No change of what a device slot may do.** It unlocks for daily use in the app that holds it and
  is never a re-entry (UR 3.5, 5.3). Adding or removing a slot, export and re-key still need the
  master or a passkey.
* **Not a replacement for the master, a passkey or the recovery code** (UR 5.1: device slots count
  for neither part of the slot policy).
* **No synchronisation of the device key** (no iCloud Keychain, no device backup, no transfer to a
  new device). A new device enrolls anew.
* **No unlock of the desktop apps through the phone** ("approve on iPhone"). That would be a new
  slot kind with its own protocol and is out of scope.
* **No attestation** that a key really lives in a Secure Enclave. Apple's App Attest is checked by
  a server, which Hatchlock does not have, and the threat it answers (a modified app lying about its
  key storage) is out of scope: a modified app has `DK` anyway.
* **Native-app design beyond unlock** (autofill extension, browser integration, UI) belongs to
  later concepts.

## 2. What exists today

* **Format 7, kind 4 `device`** (F7 §4): 0 to 16 slots per vault; `params = 01 · platform` (1 byte:
  `01` macOS, `02` iOS), length 2; `SK_D = HKDF-Expand(HKDF-Extract(salt = slot id, IKM = device
  key (32)), "seed-perm-pw-mgr/v1/vault/slot/device", 64)`; `wrapped = seal(SK_D, aad, DK)` with
  `aad = "vault-slot/device/" || hex(id) || "/" || hex(SHA-512(params))`; `meta` sealed under `RK`
  with the optional keys `label` and `created`. The device key is described as "32 random bytes
  kept in the platform keychain of one device, never in the file". A platform other than `01` or
  `02`, or a version byte other than `01`, makes the slot *not understood*, and that makes the
  whole vault read-only for the reader (F7 §4.2, §19 rule 2).
* **Known answers** for the device parameters, their aad and `SK_D` are in
  `src/test/resources/vectors/format6-vectors.json` (section `deviceKey`), and the manifest vector
  of `format7-vectors.json` contains a device slot.
* **The Java reference** parses and validates device slots (`SlotParams.Device`), derives `SK_D`
  (`SlotKeys.device`, used only by tests), counts them (`SlotSummary.devices`, shown as a number in
  `GET /api/status`), enforces at most 16 (`SlotPolicy`), keeps them on every write, and a re-key
  removes them only with the user's consent (`REKEY_REMOVES_SLOTS`, DESIGN 9.20). It cannot list
  them one by one, show their labels, or remove a single one; no code creates one.
* **No native app** exists yet; the Rust core does not exist yet either.

## 3. Decisions in short

1. **Secure Enclave key agreement, not a keychain item.** The app creates two keys inside the
   Secure Enclave: a P-256 key-agreement key and an ML-KEM-768 key. At enrollment it encapsulates
   to both from software; at unlock the Secure Enclave performs the ECDH and the decapsulation after
   one biometric match. The device key is derived from both shared secrets (section 4.4); it is
   never stored.
2. **Hybrid (P-256 + ML-KEM-768), not P-256 alone**, because the device stores public keys and a
   P-256 key alone would fall to Shor's algorithm (section 4.3). This requires macOS 26 or iOS 26,
   the first versions whose CryptoKit offers ML-KEM in the Secure Enclave [8].
3. **Access control: `privateKeyUsage` + `biometryCurrentSet`, no passcode fallback** by default
   (section 4.5). Adding or removing a finger or a face invalidates the keys [3], which defeats the
   thief who watched the passcode. The fallback is the master passphrase (or a passkey), not the
   device passcode.
4. **The device-local state is a small file, not a keychain item** (section 5.2). CryptoKit hands
   the app an opaque, Secure-Enclave-bound blob for each key [7]; the app keeps these blobs and the
   public values in a file of its own. If this needs no keychain entitlement, it needs no
   provisioning profile on the Mac, which is what would make an ad-hoc signed Mac build possible.
   **This decision is conditional on spike S1**: Apple's TN3137 lists "Protecting a key with the
   Secure Enclave" among the features that require the data protection keychain [1], which needs a
   provisioning profile; only third-party evidence suggests that CryptoKit keys kept outside the
   keychain do not (section 13.2). If S1 fails, S7 decides between a Personal Team build and the
   paid program.
5. **No format change.** The vault slot stays kind 4 version 1 exactly as F7 defines it; only the
   wording "32 random bytes" in F7 §4.4 is clarified (section 6). Three optional slot-meta keys are
   added (section 5.1) under writer-only rules: readers accept any value in them (section 6).
6. **Java lists, shows and removes device slots** (section 7); it never creates or opens one.
7. **Slot id is the link** between the vault slot and the device-local record, and a binding tag
   under the vault's `RK` tells which vault a record belongs to (5.2). No new vault identifier is
   needed.
8. **Mac first, ad-hoc signed with the hardened runtime, local builds** (if S1 passes). The iPhone app waits for the owner's decision on the
   paid program (section 13.3, open question 1).

## 4. Key hierarchy

### 4.1 Layers

```
Secure Enclave of the device (keys created inside it, never exported) [2]
  ├─ E = SecureEnclave.P256.KeyAgreement.PrivateKey   public key Q_se (65 bytes, uncompressed)
  └─ K = SecureEnclave.MLKEM768.PrivateKey             public key ek_se (1 184 bytes)
        both created with the same access control (4.5)

Enrollment (software, in the Rust core):
  e      = fresh P-256 scalar;  Q_e = e·G
  ss_ec  = x(e·Q_se)                       32 bytes
  (ct, ss_kem) = ML-KEM-768.Encaps(ek_se)  ct 1 088 bytes, ss_kem 32 bytes
  e is wiped; ss_ec, ss_kem are used once (4.4) and wiped

Unlock (Secure Enclave, one biometric match for both operations):
  ss_ec  = x(d_E · Q_e)                    SecureEnclave ECDH with the stored Q_e
  ss_kem = ML-KEM-768.Decaps(K, ct)        SecureEnclave decapsulation of the stored ct

device key = DeviceKey(slot id, ss_ec, ss_kem, Q_e, Q_se, ct, ek_se)          4.4
SK_D       = HKDF-Expand(HKDF-Extract(slot id, device key), ".../slot/device", 64)   F7 §4.4, unchanged
DK         = open(SK_D, aad, wrapped)                                          F7 §4.3, §7, unchanged
```

Nothing below `SK_D` changes: the vault sees a format 7 device slot and nothing else.

### 4.2 Options considered

| Option | What the device keeps | Mac without paid program | Post-quantum | Verdict |
|---|---|---|---|---|
| **K: keychain item.** The 32-byte device key as a generic password in the data protection keychain, with a `SecAccessControl` (biometry) | the key itself, encrypted by the keychain's class keys; released to the app after the Secure Enclave approves the match [10][18] | **no**: the data protection keychain, and biometric protection of an item, need entitlements authorised by a provisioning profile [1] | yes (symmetric) | simplest on iOS; rejected for now because it does not work for an ad-hoc Mac build; reconsidered with the paid program (open question 2) |
| **A: Apple's ECIES** (`eciesEncryptionCofactorVariableIVX963SHA256AESGCM` with a Secure Enclave P-256 key [2]) | a ciphertext of the device key | yes **(spike S1)** | **no**: the public key is stored, and Shor recovers the private key from it | rejected: breaks SECURITY.md's promise; its KDF and IV handling are Apple's, so vectors for a second implementation would pin Apple's details rather than ours |
| **E1: own ECDH + HKDF**, P-256 only | `Q_e`, `Q_se`, the SE blob | yes **(spike S1)** | **no**, for the same reason | rejected |
| **E2: hybrid ECDH + ML-KEM-768** (this concept) | `Q_e`, `ct`, the public keys, two SE blobs | yes **(spike S1)** | yes, while ML-KEM-768 holds; classically secure while either part holds | **chosen** |
| **E3: ML-KEM-768 alone** | `ct`, `ek_se`, one SE blob | yes **(spike S1)** | yes | rejected for now: ML-KEM in the Secure Enclave is new (2025), and the P-256 half costs one more SE operation under the same match; revisit if the spike finds the hybrid slow or flaky |

### 4.3 Why the hybrid: the post-quantum argument

SECURITY.md promises: no public-key cryptography in the vault, so a vault file stolen today stays
protected against a future quantum computer. The device slot keeps that promise *for the vault
file*, since `SK_D` is a symmetric derivation. The device-local record is the new exposure. Suppose
an attacker obtains, today, a copy of the vault and of the device-local record (an unencrypted Mac
backup that included it by mistake, a forensic image of an unlocked device, a sync tool that copied
the app's folder) and, later, a quantum computer:

* With **P-256 only**, the record contains `Q_e` and `Q_se` (it must: the unlock needs `Q_e`,
  and `Q_se` is bound into the derivation). Shor's algorithm gives `e` from `Q_e`;
  `ss_ec = x(e·Q_se)` follows without the Secure Enclave, and with it the device key, `SK_D` and
  `DK`. The Secure Enclave would protect nothing against this attacker.
* With the **hybrid**, `ss_kem` is still needed. It comes only from decapsulating `ct` with the
  ML-KEM private key, which exists only inside the Secure Enclave. The attacker needs to break
  ML-KEM-768 (or to have that device and the user's biometry).

The record is also excluded from backups and protected at rest (section 5.2), so this attacker is
unlikely; the hybrid makes the promise hold without relying on that.

### 4.4 The derivation

```
DeviceKey(slot id, ss_ec, ss_kem, Q_e, Q_se, ct, ek_se):
  ikm = "seed-perm-pw-mgr/v1/device/se-hybrid\0"
        || ss_kem (32) || ss_ec (32) || ct (1 088) || Q_e (65) || Q_se (65) || ek_se (1 184)
  device key = HKDF-Expand(HKDF-Extract(salt = slot id (16), IKM = ikm),
                           "seed-perm-pw-mgr/v1/device/key", 32)
```

* **Primitives** are those of F7 §2 (HKDF with HMAC-SHA-512) plus P-256 ECDH (SEC 1, the shared
  secret is the 32-byte big-endian x-coordinate, which is what CryptoKit's `SharedSecret` holds and
  `ECDHKeyExchangeStandard` returns) and ML-KEM-768 of FIPS 203 [21].
* **The combiner** follows the reasoning of X-Wing [22]: both shared secrets go into one KDF; the
  ECDH ciphertext `Q_e` and the ECDH public key `Q_se` are bound because ECDH alone does not bind
  them; `ct` and `ek_se` are bound as well, which costs nothing (2.3 KiB of HMAC input once per
  unlock) and spares an argument about ML-KEM's binding properties. The label prefix and the slot
  id as salt keep the output specific to this construction and this slot.
* **Encodings:** points uncompressed (`04 || x || y`, 65 bytes); `ek_se` and `ct` in the byte
  encodings of FIPS 203. Every length is fixed, so the concatenation is unambiguous.
* **Why 32 bytes:** F7 §4.4 fixes the device key at 32 bytes; `SK_D` stretches it to 64.
* **Why derive instead of wrap a random device key:** a random key wrapped under a KEM-derived key
  adds a second AEAD and a second secret on disk, and gains nothing: the vault slot's 512-bit tag
  already tells a wrong device key from a right one, and each enrollment produces a fresh device key
  anyway (fresh `e`, fresh encapsulation, fresh slot id). To anyone without the Secure Enclave the
  derived key is computationally indistinguishable from a uniformly random one, as long as ML-KEM-768
  or the P-256 Diffie-Hellman problem holds and HKDF is a pseudorandom function (section 6).
* **Point validation:** `Q_se` and `Q_e` are parsed with validating decoders (CryptoKit's
  `P256.KeyAgreement.PublicKey(x963Representation:)` on the device, the Rust core's P-256 decoder
  in software); the point at infinity, a point not on the curve, a compressed point or any other
  length is refused before any Secure Enclave operation. An all-zero shared secret is refused.
* **Enrollment randomness** (`e`, the ML-KEM encapsulation seed, the slot id) comes from the
  operating system's generator through the Rust core; ML-KEM key generation happens inside the
  Secure Enclave.

### 4.5 Access control of the two Secure Enclave keys

Both keys are created with the same `SecAccessControl`, passed to CryptoKit's
`init(accessControl:authenticationContext:)` [7][8]:

| Part | Value | Why |
|---|---|---|
| protection class | `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly` | usable only while the device is unlocked and has a passcode; items of this class are not backed up, not synced, not escrowed, and "if the passcode is removed or reset, the items are rendered useless by discarding the class keys" [18][9] **(spike S3: confirm that this holds for CryptoKit Secure Enclave keys kept as blobs outside the keychain)** |
| `privateKeyUsage` | required | without it a Secure Enclave key can be created but not used [6] |
| `biometryCurrentSet` | **default** | "the item is invalidated if fingers are added or removed for Touch ID, or if the user re-enrolls for Face ID" [3] |
| `biometryAny` | not offered | survives a newly enrolled finger or face [5], which is exactly the thief's move after watching the passcode (section 14, T2) |
| `userPresence` (= `biometryAny` or `devicePasscode` [4]) | not offered | the device passcode alone would open the vault |
| `devicePasscode` | only as the explicit option "passcode only" for Macs without Touch ID (open question 3) | a Mac's login password protects less than a match, but more than nothing for a Mac without biometry; labelled as such |
| `or`, `and`, `applicationPassword`, `watch`, `companion` | not used | an application password would be a second master; companion devices widen who can approve |

**The fallback is the master, not the passcode.** When the match fails, is cancelled, or biometry is
locked out, the app offers the master passphrase (and later a passkey). This is the same rule
Apple applies to its own stored passwords under Stolen Device Protection: "biometric
authentication with Face ID or Touch ID — with no passcode alternative or fallback" [19].

**One match per unlock.** The app creates one `LAContext`, sets
`touchIDAuthenticationAllowableReuseDuration = 0` (no reuse of the device unlock [10]) and
`localizedFallbackTitle` to "Use master passphrase" (the fallback button would otherwise offer the
device password [23]; the app handles `LAError.userFallback` by showing its master field). It
evaluates the context once with `evaluateAccessControl(_:operation: .useKeyKeyExchange,
localizedReason:)` against the keys' access control [24] — or, if S2 shows that this does not
authorise the ML-KEM key, with the policy `.deviceOwnerAuthenticationWithBiometrics`, which has no
passcode branch — and then loads both keys with
`init(dataRepresentation:authenticationContext:)` [7][8] passing that same context, so that one
match authorises both operations **(spike S2: which evaluation authorises both keys with exactly one
prompt)**. The context is invalidated right after the two operations.

**iOS needs `NSFaceIDUsageDescription`** in the app's `Info.plist`; without it the system does not
allow Face ID [10].

### 4.6 Invalidation and its handling

| Event | Effect on the keys | What the app does |
|---|---|---|
| a finger or face added or removed, Face ID reset | both keys invalidated [3] | the unlock fails with an invalidation error **(spike S4: the exact CryptoKit / `LAError` codes)**; the app says "Touch ID changed on this device, so Touch ID unlock was turned off. Unlock with your master passphrase to turn it on again." After that unlock it offers to enroll again; the new enrollment removes the dead slot in the same transaction (section 8) |
| device passcode removed | class keys discarded [18] **(spike S3)** | as above, and enrollment is refused until a passcode is set |
| biometry locked out (too many failed matches) | keys intact; the system needs the passcode to re-enable biometry | the app offers the master; it does not trigger the system's passcode prompt itself |
| device erased (Find My, "Erase all content") | keys gone with the device's keys | nothing; the slot is dead and is removed from the desktop (section 10) |
| app deleted | the record file is deleted with the app's container; the Secure Enclave keys are orphaned and unusable without their blobs | on reinstall: no record, so no Touch ID unlock; the old slot shows in the list and should be removed |
| restore of a device backup to another device | the record is excluded from backups (5.2); the keys are device-only | enroll again; remove the old slot |
| OS update | keys intact | nothing |

`LAContext.evaluatedPolicyDomainState` [14] could tell "biometry changed" from other failures in
advance. It is not needed (the invalidation error says it) and it is process-specific; the app does
not store it.

## 5. What is stored where

### 5.1 In the vault (format 7, unchanged)

| Column | Content |
|---|---|
| `id` | 16 random bytes, new for every enrollment |
| `kind` | `4` |
| `params` | `01 · 01` (macOS) or `01 · 02` (iOS and iPadOS) |
| `wrapped` | `seal(SK_D, aad, DK)` (F7 §4.4) |
| `meta` | `seal(RK, …, JSON)` with `label`, `created` and the two new optional keys below |

New optional slot-meta keys. Their rules are **writer rules only** (section 6): a reader accepts any
JSON value under these keys (within the depth and number rules of F7 §8.1 that every meta value
already follows), shows a value of another type or an unknown string as "unknown", and never
refuses a vault because of them. A writer bug can therefore not make a vault unreadable.

| Key | Written as | Meaning |
|---|---|---|
| `protection` | string `"biometry"` (the default of 4.5) or `"passcode"` (the Mac option of 4.5) | how the device key is guarded |
| `model` | string of at most 64 code units (a writer rule; readers cut what they show) | the device family as the app reads it without special entitlements ("iPhone", "iPad", "Mac"); never a serial number or the user-assigned device name |
| `construction` | string `"se-hybrid-1"` | the device-local construction of section 4.4, so that a later one (option K, another KEM) can be told apart in the slot list; reserved now |

The `label` defaults to the model and the date ("iPhone, 14 Dec 2026"); the user can change it
before the slot is written. Since iOS 16, `UIDevice.name` returns only the generic model name unless
the app holds an entitlement for the user-assigned name; the app does not ask for it, so that the label
does not put the user's name (often "Anna's iPhone") into every copy of the vault by default.

Meta is sealed under `RK`, so whoever holds `DK` could write any meta; it is informational and never
a security decision. What the slot list derives from it (section 7, item 5) is only as true as the
app that wrote it was genuine.

### 5.2 On the device: the enrollment record

One file per enrolled vault slot, named `<hex(slot id)>.hdev`, in the app's private data folder:

* macOS: `~/Library/Application Support/Hatchlock/devices/` (mode `0700` folder, `0600` files),
  never in or beside the vault folder (which may be synced, DESIGN 9.4);
* iOS: `Library/Application Support/devices/` in the app container, with
  `NSFileProtectionComplete` (unreadable while the device is locked, [18]).

The **`devices` folder** carries `isExcludedFromBackupKey` (and, on iOS, the protection class
`NSFileProtectionComplete`, which new files in it inherit); the temporary file of an atomic write
gets both attributes set explicitly before it is renamed, so that the rename never leaves a record
without them. iCloud Backup, a computer backup and Time Machine should then not copy it **(spike
S5: confirm the exclusion for Time Machine, for encrypted Finder backups, and find out what APFS
local snapshots keep)**. A copy would be useless without the Secure Enclave anyway, but it should
not travel.

**Deleting a record is not revocation.** APFS and Time Machine local snapshots, or malware that
copied the file, may keep the blobs, and the keys inside the Secure Enclave stay usable as long as
some copy of a blob exists and the enrolled biometry is unchanged. Revocation is the removal of the
**vault slot** (section 10): without it, a surviving blob opens nothing that was written after the
removal. Re-enrolling biometry (adding or removing a finger, resetting Face ID) invalidates the keys
themselves (4.6). Deleting the record and the blobs is housekeeping.

```
record = "HLDV" (4) · version 01 (1) · platform (1) · access policy (1: 01 biometry, 02 passcode)
         · slot id (16) · binding (32) · Q_se (65) · ek_se (1 184) · Q_e (65) · ct (1 088)
         · len_E (2) · blob_E (len_E) · len_K (2) · blob_K (len_K) · checksum (32)

binding  = first 32 bytes of HMAC(RK, "seed-perm-pw-mgr/v1/device/record-binding\0" || slot id)
checksum = SHA-256(everything before it)
```

* `blob_E`, `blob_K`: CryptoKit's `dataRepresentation` of the two Secure Enclave keys [7], opaque,
  each at most 4 096 bytes. They are usable only by the Secure Enclave that created them [2].
* The **checksum** is a plain SHA-256, keyed by nothing and no protection against an attacker; it
  only detects a truncated or corrupted file, so that the app says "damaged" instead of asking for a
  match that cannot work.
* The **binding** ties the record to one vault (and one `DK`): only after a verified unlock of a
  vault can the app compute it, using that vault's `RK`. It reveals nothing about `RK` (HMAC-SHA-512
  is a pseudorandom function, `RK` is 512 random bits). It is the only basis on which the app ever
  deletes a record by itself (section 8, *Housekeeping*).
* A reader refuses any other magic, version, length, a platform different from its own, or a record
  whose inner slot id differs from the `hex(slot id)` in its file name.
* **What the record does not contain:** the device key, `SK_D`, `DK`, any shared secret, the vault's
  path or name. It links to the vault through the slot id and the binding.
* At unlock the app also compares `Q_se` and `ek_se` with the public keys the Secure Enclave
  reports for the two blobs **(spike S6: reading the public key from a blob without a prompt)**; a
  mismatch means a damaged or mixed-up record.

Writes of the record are atomic (write a temporary file in the same folder, `fsync`, rename).

### 5.3 What exists nowhere

The device key, `SK_D`, `ss_ec` and `ss_kem` exist only in the app's memory during an enrollment
or an unlock and are wiped right after (`zeroize` in the Rust core). CryptoKit's `SharedSecret` is
copied once into a Rust-owned buffer; the copy inside CryptoKit cannot be wiped by the app, the same
residual as DESIGN 7.3 states for the JVM. `DK` and `RK` live in the app's memory while the vault is
unlocked, as in every other client.

## 6. Format impact and compatibility

**None.** The construction of section 4 happens entirely on the device. The vault sees a kind 4,
version 1 slot whose 32-byte device key happens to be derived; a reader cannot tell, and need not.
Therefore:

* **No new `user_version`**, no new slot version, no new platform value. F7 §19 rule 5 (a change of
  a slot needs format 8) is not triggered.
* **Every format 7 reader understands these slots** (F7 §19 rule 1), so a vault with device slots
  stays **writable** for the Java app. This matters: a slot a reader does not understand would make
  the whole vault read-only for it (F7 §19 rule 2), so any later variant of the device-local
  construction (option K of 4.2, a different KEM) must again stay behind the unchanged vault slot,
  with its own record version.
* **Platform values stay `01` and `02`.** iPadOS writes `02`; an iOS app running on a Mac writes
  `01` (the device is a Mac). A new platform (visionOS, say) would be a new value, which format 7
  readers do not understand, and therefore needs format 8; nothing here needs one.
* **Wording change in F7 §4.4** (a clarification, no reader effect): "Device. 32 bytes that only one
  device can produce, never in the file. The native apps derive them from Secure Enclave key
  agreement (docs/concepts/device-slot.md); to anyone without that device they are uniformly
  random." The `SK_D` vectors stay valid.
* **F7 §4.5** names `protection`, `model` and `construction` with a sentence that keeps them out of
  the reader rules: "These keys have writer rules only: a reader accepts any JSON value under them
  and shows a value it does not expect as unknown; the rule *reject a known key of another type*
  does not apply to them." Without that sentence they would become *known keys* whose wrong type
  makes the vault damaged (F7 §4.5, §18.2 step 4), which is a new reader rule and would need format
  8 (§19 rule 5). §19 rule 4 is extended by "keys of a slot meta, with writer rules only" in the list
  of what a later version may add without a new format.
* **SECURITY.md** changes with phase J: its statement "no public-key cryptography" stays true for
  the vault, the passwords and the key file, and gains a sentence for the native apps: "The device
  slot of the native apps uses a hybrid key agreement (P-256 and ML-KEM-768) inside the Secure
  Enclave, on the device only; its post-quantum strength rests on ML-KEM-768, its classical strength
  on either part. The vault file contains no public key." The device slot is listed with its
  strength (the 32-byte device key, about 128 bits against Grover, and in practice the device and
  its biometry).
* **Older Java versions** (2.x before phase J) keep device slots, count them, and remove them only
  through a re-key with consent; they just cannot list or remove a single one.

## 7. The Java app and device slots

The Java reference **never creates and never opens** a device slot; it has no Secure Enclave. It
must:

1. **Keep them** on every write and never rewrite them (F7 §19) — already so.
2. **List them**, each with platform, label, `model`, `protection`, `created` and the first 8 hex
   digits of the id (to match what the device shows), in the web app's *Unlock methods* and in
   `hatch slots`. New endpoint `GET /api/slots` (each slot of every kind with its public data and
   meta; unknown kinds as "from a newer version") behind the session token, no re-entry (it shows
   no secret).
3. **Remove one** with a re-entry (master, later a passkey; UR 5.3): `POST /api/slots/remove` with
   the slot id and the re-entry, and `hatch slots remove <id prefix>`. Only slots of kind 4 with
   version 1 parameters (passkeys later, with their own concept); never a master or recovery slot
   (they have their own flows) and never a slot of an unknown kind or version (F7 §19: a writer never
   drops what it does not understand; such a vault is read-only anyway). One transaction,
   `SlotPolicy` checked (removing a device slot never violates it). The confirmation says: "This device can no
   longer unlock the current vault. Copies of the vault made before now can still be opened with
   that device. If the device may be in someone else's hands, also re-key the vault." (section 10).
4. **Re-key**: unchanged (device slots are removed with consent, DESIGN 9.20); the outcome screen
   lists them by label, so the user knows which devices to enroll again.
5. **Show the weakest way in** (UR 18 item 10): with a `passcode` device slot, the slot list says
   "Anyone who knows the login password of <label> and has that Mac can open this vault". This rests
   on the meta the native app wrote, so it is only as true as that app was genuine (5.1); a slot
   whose `protection` is missing or unknown is shown as "protection unknown", never as biometric.

## 8. Enrollment (one device, one vault)

Precondition: the vault is unlocked in the native app, the Rust core holds `DK` and `RK`.

1. **Re-entry.** Adding a slot is a change of the slot set (UR 5.3): the request carries the master
   typed for it (on the unlock screen the checkbox "Use Touch ID next time" makes the typed master
   serve as the re-entry of that same request; nothing is cached for later).
2. **Checks.** `SecureEnclave.isAvailable`; biometry available and enrolled
   (`LAContext.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics)`); a passcode set; OS 26
   or later; room for one more device slot (16 at most, counting the replacement of step 7); the
   vault writable.
3. **Keys.** Create `E` and `K` in the Secure Enclave with the access control of 4.5.
4. **Derive.** Slot id, `e`, encapsulation in the Rust core (4.1, 4.4); compute the device key.
5. **Prove it before writing.** Run the unlock operations once (one match, 4.5) and check that they
   give the same device key. A user who cannot complete the match, or a Secure Enclave that behaves
   unexpectedly, is found before anything is written.
6. **Write the record** (5.2) with its binding under the vault's `RK`, atomically.
7. **Write the slot** in one vault transaction (`BEGIN IMMEDIATE`, manifest compared, F7 §19):
   add the new device slot; if the record folder held a record of this device for a slot of this
   vault (an earlier enrollment), remove that slot in the same transaction. `SlotPolicy` checked.
8. **On any failure** after step 3: if step 7 reported an error, read the slots again (a commit can
   succeed although its result was lost, for example on a full disk during the final `fsync` or a
   crash of the sync client); delete the record and both blobs only if the new slot is absent. If
   it is present, keep the record: the enrollment succeeded. Wipe everything either way.

Order 6 before 7 is deliberate: a crash between them leaves an orphan record (harmless), never a
vault slot no device can open.

**Housekeeping of records.** The app deletes a record by itself only after a **verified master or
passkey unlock** (F7 §5 step 3, not a Touch ID unlock and not before verification) of a vault whose
`RK` reproduces the record's binding **and** whose verified slots lack the record's slot id: then
the slot was removed from this vault (on another device or by the desktop) and the record is dead.
A record whose binding matches no vault the app has unlocked is never deleted automatically; the
settings list it as "Touch ID data for another vault, or for a vault before a re-key" with a delete
button. An older copy of a vault, or a vault planted in a synced folder, therefore cannot make the
app delete a working record: it either fails verification or does not reproduce the binding. A vault
slot whose record is missing is listed as "not on this device".

**One live slot per device and vault.** A second enrollment replaces the first (step 7).

## 9. Unlock

1. Read the vault's slots as untrusted (F7 §5 step 1) and the records in the device folder; pick the
   record whose slot id is a device slot of this vault with the device's own platform. None: no
   Touch ID button.
2. Validate the record (5.2) and its points (4.4).
3. One `LAContext` evaluation, then both keys loaded with that context, ECDH with `Q_e` and
   decapsulation of `ct` in the Secure Enclave (4.5).
4. Derive the device key, `SK_D`, open `wrapped`; then verify the whole vault in one read
   transaction (F7 §5 step 3). Wipe the shared secrets, the device key and `SK_D` at once.

| Failure | Message and action |
|---|---|
| the user cancels | back to the unlock screen; master offered |
| match failed, lockout | "Touch ID did not match." master offered |
| keys invalidated | section 4.6 |
| no record matches a device slot of this vault | no Touch ID button; after a master unlock the housekeeping of section 8 runs and enrollment is offered |
| tag of `wrapped` fails | "This device's Touch ID does not open this vault file." Means a swapped or rolled-back record, or a tampered slot; nothing deleted; master offered |
| record damaged | "Touch ID data on this device is damaged." Record deleted after confirmation; master offered |
| no Secure Enclave, OS too old | no Touch ID option |

Failed matches are limited by the system (biometric lockout); the app adds no counter of its own,
because a failure does not reach the vault.

## 10. Revocation, lost or stolen device

* **From the device:** *Turn off Touch ID unlock* removes the vault slot (one transaction, with a
  re-entry — removing is a change of the slot set, UR 5.3); that removal is the revocation. Deleting
  record and blobs afterwards is housekeeping, not destruction of the keys (5.2): copies of the blobs
  may survive in snapshots. A user who wants the keys themselves dead re-enrolls a finger or resets
  Face ID (4.6).
* **From the desktop:** remove the slot as in section 7, step 3.
* **What removal achieves** (UR 2, consequence 2): the current vault and every later copy no longer
  open with that device. Every copy from before the removal still does, and the lost device usually
  *holds* such a copy (the iPhone app keeps one locally). Whoever has the device and can pass its
  match opens that copy and has `DK`, which opens the current vault too.
* **When to re-key:** if the device may be in the hands of someone who can pass its match (the owner
  under coercion, a family member whose finger was enrolled, or anyone who knows the passcode of a
  `passcode` slot), re-key the vault (DESIGN 9.20) and rotate the passwords. If the device is
  erased (Find My) or its keys were invalidated before it was lost, removal is enough. The lost-device
  flow in the web app asks exactly this question and offers the re-key.
* **Stolen with the passcode** (the observed-passcode theft that Stolen Device Protection answers
  [19]): with `biometryCurrentSet`, the thief can change the passcode and enroll their own face, but
  that invalidates the keys (4.6). Without the owner's biometry the slot is dead.

## 11. Re-key

* A re-key in the Java app removes every device slot with the user's consent (DESIGN 9.20) — as
  today. The native app then finds no device slot for its record (section 9 table) and offers
  enrollment after a master unlock. The old record no longer reproduces a binding (the re-key changed
  `RK`), so it is listed as "for another vault, or for a vault before a re-key" and deleted by the
  user (section 8, *Housekeeping*).
* A later re-key **in the native app** may keep its own device slot: it can repeat the Secure Enclave
  operations (one more match within the re-key request), derive a device key for a new slot id (a
  slot is never rewritten, F7 §19; the slot id is the salt of the derivation and of `SK_D`), wrap
  the new `DK'` under that `SK_D`, and write a new record. Simpler and recommended: drop it like the
  others and enroll again after the re-key.
* A re-key never keeps the slot of another device: it cannot (it lacks that device key), and should
  not (deciding which devices are still trusted is part of a re-key, UR 9.5).

## 12. Backup, restore and sync

* **Vault backups** (DESIGN 9.4, the user's own copies) contain the device
  slots. Without the device they are useless. Restoring an old backup brings back the device slots
  it had, including ones removed since; the app lists them after the restore and asks to remove
  those whose devices are gone (threat T9, finding 9 of 15.1).
* **Device backups and new devices.** The record is excluded from backups and the keys are
  device-only, so a restored or new device has no Touch ID unlock and enrolls again; its old slot is
  listed as "not on this device" and offered for removal.
* **Synced vault folders.** A slot added on one device syncs to the others like any write; they can
  neither use nor damage it. Concurrent writes follow the format's rules (manifest compare, conflict
  copies, DESIGN 9.4). An enrollment that loses a conflict leaves an orphan record, deleted at the
  next start.
* **iCloud Keychain** is never used: the record is a file, the keys live in the Secure Enclave.

## 13. Apple platform requirements and signing without the paid program

### 13.1 What needs what

| Capability | Needs | Source |
|---|---|---|
| Secure Enclave key created by CryptoKit, kept by the app as `dataRepresentation` in its own file | **unknown; spike S1.** Apple says the opposite in general terms: TN3137 lists "Protecting a key with the Secure Enclave" among the features that require the data protection keychain [1]. Against it stands only third-party evidence: age-plugin-se keeps CryptoKit Secure Enclave keys in a plain file and ships outside the App Store [20]; its README does not say how its binaries are signed, so it does not prove that an ad-hoc build works | [1], [7], [20] |
| Secure Enclave key stored in the keychain (`kSecAttrIsPermanent`) | the data protection keychain | [1] |
| data protection keychain on macOS | "these entitlements must be authorized by a provisioning profile", and an app-like bundle to embed it in | [1] |
| keychain item protected by Touch ID or Face ID | the data protection keychain | [1] |
| `keychain-access-groups` (sharing items between an app and its extensions) | the Keychain Sharing capability | [13][12] |
| app groups (shared container) | the App Groups capability | [12][16] |
| Touch ID prompt (`LAContext`) | no entitlement on macOS; on iOS `NSFaceIDUsageDescription` for Face ID | [10] |
| Secure Enclave hardware | iPhone with A7 or later; Mac with Touch ID and Touch Bar, or Apple silicon [2]. Intel Macs with the T2 chip run macOS 26 too; whether their Secure Enclave offers ML-KEM is spike item S10. Until S10 passes on a T2 Mac, the Mac app requires Apple silicon | [2] |
| ML-KEM-768 in the Secure Enclave | iOS 26, iPadOS 26, macOS 26 | [8] |

Apple's capability tables list Keychain sharing and App groups for all three membership columns,
including the free "Apple Developer" (Personal Team) one [16]; but a Personal Team's provisioning
profiles expire after 7 days [15].

### 13.2 macOS without the paid program

Everything in this section is **conditional on spike S1** (13.1, first row). S1 runs before any
work that assumes the Mac app (phase M), and if it fails, S7 becomes mandatory and the owner
decides between a Personal Team build (7-day profiles) and the paid program.

* **Local builds, ad-hoc signed with the hardened runtime** (`codesign -o runtime -s -`). An ad-hoc
  signature has no team identity and cannot carry restricted entitlements, so the data protection
  keychain, keychain access groups and app groups are out of reach [1]. The design tries to need
  none of them: the record is a file and the keys are CryptoKit blobs (5.2). **(spike S1: create,
  persist, reload and use both Secure Enclave keys with biometry from an ad-hoc signed app with the
  hardened runtime, and from a rebuilt app with a different code hash.)**
* **Why the hardened runtime is required.** Without it, any process running as the user can start
  the genuine app with `DYLD_INSERT_LIBRARIES` and run code inside it, which then unlocks through
  the genuine app's own, genuine-looking prompt. The hardened runtime makes the dynamic loader
  ignore such variables and refuses debuggers to attach. The Rust core is linked statically, so the
  app loads no library of its own that library validation could trip over (S1 checks that the app
  starts and that `DYLD_INSERT_LIBRARIES` is ignored).
* **App Sandbox, optional.** A sandboxed ad-hoc app gets a private container, but the container's
  owner is identified by the code signature, which for an ad-hoc build is its code hash; whether a
  rebuild keeps access to the container (or macOS asks the user each time) is spike item S1b. If it
  works, the record moves into the container and other same-user processes lose plain file access
  to it; if not, the record stays in Application Support.
* **Rebuilds do not lose the enrollment.** The blobs are not bound to the app's code signature, so a
  rebuilt (re-signed) app still uses them **(spike S1)**. The file-based login keychain, by
  contrast, ties its access lists to the code identity, and an ad-hoc identity changes with every
  build.
* **The cost of no binding to the app.** Any process running as the same user can read the record
  and ask the Secure Enclave to use the blobs. It still needs the user's match, but it controls the
  prompt: its own app name and icon and the reason text, so it can pass for Hatchlock. One phished
  match gives it `DK`, and with `DK` it can seal a slot of its own (a master slot, a passkey slot)
  with its own software: access to every later copy of the vault, **until a re-key**. Recovery is a
  re-key and the rotation of every password (DESIGN 9.20). Malware running as the user is out of
  scope (DESIGN 1: it can also read `DK` from the unlocked app, or the master from the keyboard),
  so this is not a new class of attack, but it is a cheaper path (threat T7, finding 8). With the
  paid program the keys could move into the data protection keychain under the app's access group,
  which binds them to the team's signature (open question 2).
* **Distribution.** Unsigned and un-notarised builds, as for the Java app today (UR decision 9):
  the user approves the first start in System Settings, *Privacy & Security*, *Open Anyway*.
  Developer ID signing and notarisation need the paid program [15]. The release attestations
  (SECURITY.md, *Outside the app*) remain the integrity check.
* **A Personal Team build** (free, Xcode signs with an Apple Development certificate and a 7-day
  profile [15]) is the fallback if S1 fails; whether an expired profile stops the app from
  launching on macOS is spike item S7, **mandatory if S1 fails**.

### 13.3 iOS without the paid program

* There is **no ad-hoc install** on iOS: every app on a device needs a provisioning profile. Without
  the paid program the only way is Xcode's Personal Team: profiles and App IDs expire after 7 days,
  at most 3 devices and 3 apps per device, 10 App IDs [15]. The app then stops launching until it
  is rebuilt and reinstalled from Xcode.
* Whether the record (in the container) and the Secure Enclave blobs survive such a reinstall with
  the same bundle id and team is **(spike S8)**; app data normally survives an over-the-top install.
* No TestFlight, no App Store, no distribution to anyone else [15].
* The Simulator has no Secure Enclave **(spike S9: confirm `SecureEnclave.isAvailable` is false)**;
  tests use a software implementation of the same interface, compiled only into test targets, never
  into a release build.
* **Consequence:** an iPhone app for the owner's own phone is possible for free with a weekly
  rebuild; anything beyond that needs the paid program. That is the decision the owner deferred
  (open question 1).

## 14. Threat model

Assets: `DK` (everything follows from it), the vault's contents. Assumptions: the Secure Enclave and
the OS's biometric stack work as documented [17][18]; the app is genuine; the device is not
jailbroken.

| # | Attacker | Has | Gets |
|---|---|---|---|
| T1 | thief | the locked device | nothing: the record is unreadable while locked (iOS, 5.2) and the keys need a match |
| T2 | thief | the device and its passcode | nothing via the device slot: a new face or finger invalidates the keys (4.5, 4.6); a `passcode` slot (Mac option) falls |
| T3 | coercer, or someone with access to the sleeping owner | the device and the owner's finger or face | `DK` through the local vault copy; Face ID's attention check makes a sleeping owner harder; **accepted** (as for every biometric unlock); advice in the docs: press side and volume buttons to require the passcode |
| T4 | partner or family member | an enrolled finger or face of their own | `DK`; **accepted**: whoever is enrolled on the device is trusted by the user's choice; `biometryCurrentSet` at least stops later additions |
| T5 | file thief | a vault copy (sync, backup) | nothing new: the device slot needs the device |
| T6 | forensic or backup copy | a vault copy and the record | nothing: the blobs work only in that Secure Enclave [2] |
| T7 | malware as the user (Mac) | the record, the user's session | can request a Secure Enclave operation under a prompt it controls (name, icon, reason) and phish a match; one match gives `DK`, and with `DK` a slot of its own: persistent access until a re-key; recovery is a re-key and password rotation (13.2). Out of scope (DESIGN 1): it can read the unlocked app or the keyboard anyway |
| T8 | quantum attacker, later | T6's copies, recorded today | nothing while ML-KEM-768 holds (4.3) |
| T9 | old vault copy | a copy from before a slot removal, plus the removed device and its match | `DK`; answered by the re-key advice (10) |
| T10 | tampered vault file | write access to the synced file | denial of service; cannot plant a usable device slot without a device key (it would need `SK_D`), cannot change what Touch ID opens without failing the tag |
| T11 | someone at the unlocked, unattended native app | the app's UI | what any unlocked client shows; cannot add a device slot or change the master without the master (UR 5.3) |

## 15. Attacker review

### 15.1 Self-review

An adversarial pass over sections 3 to 13 by the author. Severity as in the browser-extension
concept: critical, high, medium, low.

| # | Finding | Sev. | Answer (section) | Residual |
|---|---|---|---|---|
| 1 | The obvious Apple recipe (ECIES to a Secure Enclave P-256 key) stores a public key from which a future quantum computer recovers the private key; with the record and the vault, `DK` falls without the Secure Enclave. Contradicts SECURITY.md | high | hybrid with ML-KEM-768 in the Secure Enclave (4.2, 4.3) | requires OS 26; devices on older systems get no Touch ID unlock |
| 2 | `userPresence` or a passcode fallback turns "device + biometry" into "device + passcode", the classic observed-passcode theft | high | `biometryCurrentSet` without passcode fallback; master as fallback (4.5, 10) | the Mac `passcode` option, if the owner allows it, is labelled as weaker (7, item 5) |
| 3 | `biometryAny` keeps the key valid after the thief adds a face | high | not offered (4.5) | none |
| 4 | Two Secure Enclave keys may mean two prompts, and users who see double prompts learn to approve prompts blindly | medium | one `LAContext`, reuse duration 0, passed to both operations (4.5) | depends on spike S2; fallback: one key (option E3) |
| 5 | A crafted record (invalid point, point at infinity, wrong length) fed to the Secure Enclave could act as an oracle on its key | medium | validating decoders before any operation, fixed lengths, all-zero secret refused (4.4, 5.2); the shared secret never leaves the app | the Secure Enclave's own checks, not visible to us |
| 6 | A slot whose record is lost, or a device that is gone, stays in the vault and is forgotten, adding ways in | medium | the list shows "not on this device" and model and date; lost-device flow; cap of 16 (7, 9, 12) | users who ignore the list |
| 7 | Removing a device slot looks like revocation but does not change `DK`; the lost iPhone even carries a vault copy | high | the removal dialog and the lost-device flow say so and offer a re-key (7, 10) | users who decline the re-key |
| 8 | Ad-hoc builds cannot bind the keys to the app; any same-user process can request an operation and phish a match | medium | out of scope (DESIGN 1); hardened runtime against code injection into the genuine app; optional App Sandbox (S1b); option K with the paid program (13.2). Revised after R2 | a user who approves a look-alike prompt; one such match gives persistent access until a re-key |
| 9 | Restoring an old vault backup silently brings back removed device slots | medium | after a restore the slot list is shown with "devices restored from the backup" (12) | as #6 |
| 10 | Order of writes: a crash between vault write and record write could leave a slot no device can open, or a record pointing to nothing | low | record first, slot second; housekeeping only after a verified unlock (8; revised after R3) | a dead slot if the record is deleted later by the user; removable from the desktop |
| 11 | The device slot could be used as a re-entry to add a passkey, change the master or export, so that "device + biometry" becomes permanent control | high | never a re-entry (UR 3.5, 5.3); enrollment itself needs the master (8) | none inside the genuine app; re-entry binds only honest software, so whoever obtains `DK` (a phished match, T7) can write a slot of their own with other software; recovery is a re-key and password rotation |
| 12 | A label with the user's name (iPhone names) leaks personal data into every vault copy | low | default label from the model, no device-name entitlement (5.1) | a user who types their name |
| 13 | A device slot of a new platform value (visionOS) would make every vault read-only for format 7 readers, including the Java app used to remove the lost device | high | platform values fixed at `01` and `02` for format 7 (6) | none |
| 14 | Unlock reads slot data before the vault is verified; a swapped slot table could steer the app | medium | slots untrusted until F7 §5 step 3, re-read in the verifying transaction; the wrap's aad binds id and parameters (9) | none |
| 15 | Shared secrets and the device key linger in memory (Swift `Data`, CryptoKit internals) | low | one copy into a Rust buffer, `zeroize`; the CryptoKit copy is a residual like DESIGN 7.3 (5.3) | as DESIGN 7.3 |
| 16 | The Personal Team's 7-day profiles lock the iPhone user out of the app weekly | low (availability) | the vault stays usable on the desktop; the master works in the app after a rebuild (13.3) | weekly rebuild until the paid program |
| 17 | The local record could be backed up to Time Machine or a computer backup and reach a place where T8 applies | low | backup exclusion, and the hybrid makes it harmless anyway (4.3, 5.2) | depends on spike S5 |
| 18 | A tampered record (Mac, same user) could point the app at an attacker's ciphertext so that the app derives a key the attacker knows | low | the device key from such a record does not open the vault slot (512-bit tag); the attacker learns at most whether the user completed a match (9) | none |
| 19 | Test code with a software "Secure Enclave" ends up in a release build, silently storing keys in software | high | the software implementation exists only in test targets; the release build refuses to enroll without `SecureEnclave.isAvailable`; a CI check greps the release binary for the test type (13.3, 17) | none |
| 20 | Forgetting the master: with Touch ID every day, the master is rarely typed (UR 5.1 point 4) | medium | proposed: the app asks for the master every 14 days (open question 4); the recovery code stays mandatory either way | none beyond UR 5.1 |

The high findings a naive design would leave open (#1, #2, #3, #7, #11, #13, #19) are closed by rules
of this design; none is accepted.

### 15.2 Independent review

An independent adversarial review of revision 1 found nothing critical or high and judged the
cryptographic construction (4.4) sound. Its medium and low findings and nits, each folded into
revision 2:

| # | Finding | Sev. | Resolution (section) |
|---|---|---|---|
| R1 | The new meta keys `protection` and `model` would become known keys, so a wrong type would make the vault damaged (F7 §4.5 "reject a known key of another type", §18.2 step 4): a new reader rule under format 7, against F7 §19 rule 5, and a writer bug could brick vaults | medium | writer-only rules; readers accept any value and show it as unknown; no reader bound on `model`'s length; the F7 §4.5 wording says so (5.1, 6) |
| R2 | T7 was overstated: same-user malware controls the prompt's app name, icon and reason; an ad-hoc build without the hardened runtime lets it inject code into the genuine app with `DYLD_INSERT_LIBRARIES`; with `DK` it can seal a slot of its own, persistent until a re-key | medium | the "prompt names the app" argument dropped; ad-hoc signing **with the hardened runtime** required and tested in S1; App Sandbox evaluated in S1b; T7, findings 8 and 11 state the persistence and that recovery is re-key plus rotation (13.2, 14, 15.1) |
| R3 | Automatic deletion of records "whose slot is missing" was ill-defined: records had no vault binding, it contradicted section 9 step 1, and an older copy or a planted vault in a synced folder could trigger it before verification | medium | a binding `HMAC(RK, "seed-perm-pw-mgr/v1/device/record-binding\0" \|\| slot id)` in the record; automatic deletion only after a verified master or passkey unlock of the vault whose `RK` reproduces it; otherwise listed as "for another vault" (5.2, 8, 9, 11) |
| R4 | TN3137, the concept's own source, lists "Protecting a key with the Secure Enclave" among the features needing the data protection keychain and hence a profile; age-plugin-se's README does not prove an ad-hoc build works | medium | decision 4 and 13.2 marked conditional on S1 with the contrary sentence cited; S7 mandatory if S1 fails; S1 ordered before any phase that assumes the Mac app (3, 13, 17) |
| R5 | SECURITY.md ("no public-key cryptography", key strengths) becomes inaccurate | medium | the SECURITY.md change is part of phase J, with its wording (6, 17) |
| R6 | Deleting the blobs does not destroy the keys (APFS and Time Machine local snapshots, malware copies); the temporary file of an atomic write drops `isExcludedFromBackupKey` and the file protection class | medium | attributes on the `devices` folder and on the temporary file before the rename; S5 covers local snapshots; *Turn off Touch ID unlock* revokes through the vault slot, re-enrolled biometry kills the keys (5.2, 10, 17) |
| L1 | After an error in step 7 the record was deleted although the commit might have succeeded | low | re-read the slots; delete only if the slot is absent (8) |
| L2 | The `LAContext` hand-over was imprecise | low | the context goes into `init(dataRepresentation:authenticationContext:)`; the evaluation (`evaluateAccessControl` with `.useKeyKeyExchange`, or `.deviceOwnerAuthenticationWithBiometrics`) is chosen by S2; `localizedFallbackTitle` leads to the master passphrase (4.5, 9, 17) |
| L3 | The "weakest way in" text trusts meta the native app wrote | low | stated; missing or unknown `protection` is shown as unknown, never as biometric (5.1, 7) |
| L4 | The slot-removal API was not restricted by kind | low | kind 4 version 1 only; never master, recovery, or an unknown kind or version (7) |
| L5 | A later device-local construction could not be told apart | low | meta `construction: "se-hybrid-1"` reserved (5.1) |
| L6 | Intel Macs with T2 were not covered | low | spike item S10; Apple silicon required until it passes (13.1, 17) |
| N1 | "as random as a random one" | nit | "computationally indistinguishable from uniformly random" with its assumptions (4.4) |
| N2 | The file name's `hex(slot id)` was not checked against the record's slot id | nit | a mismatch refuses the record (5.2) |
| N3 | Section 9's "colliding id" row | nit | now "a swapped or rolled-back record, or a tampered slot" (9) |
| N4 | The record's keyless "HMAC tag" was misleading | nit | now a plain SHA-256 checksum (5.2) |

## 16. Test vectors and acceptance of the construction

A new file `src/test/resources/vectors/device-vectors.json`, produced and checked by the Java
reference (`DeviceVectorsTest`), passed unchanged by the Rust core, and recomputed by
`check_crypto_vectors.py`:

* **Inputs fixed:** the Secure Enclave P-256 scalar `d_E`; the ML-KEM-768 key-generation seed
  (`d || z`, 64 bytes, FIPS 203); the ephemeral scalar `e`; the 32-byte encapsulation message `m`;
  the slot id; `DK`; the `seal` nonce.
* **Outputs:** `Q_se`, `ek_se`, `Q_e`, `ss_ec`, `ct`, `ss_kem`, `ikm` (as SHA-512, to keep the file
  short, plus one full `ikm`), the device key, the `params`, the aad, `SK_D`, `wrapped`, a meta record
  with `protection`, `model` and `construction`, the record binding for a fixed `RK`, and a whole
  enrollment record (5.2) with fixed placeholder blobs and its checksum.
* **Both directions:** encapsulation (from `ek_se` and `m`) and decapsulation (from the private key
  and `ct`) must give the same `ss_kem`; ECDH from both sides must give the same `ss_ec`.
* **Negative cases:** `Q_e` or `Q_se` not on the curve, the point at infinity, compressed points,
  wrong lengths (each refused before any key operation); one changed bit in `Q_e`, `ct`, `ek_se`,
  `Q_se` or the slot id (each gives a different device key, so the slot's tag fails); records with
  a wrong magic, version, platform, length, blob length over 4 096, checksum, or a slot id that
  differs from the file name; a binding computed under another `RK`.
* **How Java produces them:** JDK 25 has P-256 ECDH (`KeyAgreement "ECDH"`) and ML-KEM (`KEM
  "ML-KEM"`, JEP 496); determinism comes from a fixed `SecureRandom` that returns exactly the seed and
  `m` (that the JDK draws them in exactly these portions is checked against FIPS 203's own known
  answers before the file is trusted). The Python check uses the `cryptography` package already pinned in `requirements.txt` for
  P-256 and HKDF; whether it covers ML-KEM decapsulation is to be checked when the file is written
  (if not, the ML-KEM part is checked by Java and Rust against FIPS 203's known answers).
* **On the device:** an XCTest runs CryptoKit's *software* P-256 (and ML-KEM-768, if CryptoKit
  accepts the vector's private key or seed) on the vector inputs and must reproduce `ss_ec`,
  `ss_kem` and the device key through the Rust core, proving that the Swift-to-Rust boundary passes
  the bytes as the vectors assume (encodings, x-coordinate only).

## 17. Phases

**Phase 0, spike (Mac, ad-hoc signed, throwaway).** A small SwiftUI app, ad-hoc signed, built
locally; nothing of it is merged. It answers, with the result recorded in this section:

| | Question | Pass |
|---|---|---|
| S1 | Ad-hoc signed app with the hardened runtime (`codesign -o runtime -s -`): create both Secure Enclave keys with biometry, persist the blobs in a file, quit, relaunch, use them; rebuild with a changed binary and use them again; start it with `DYLD_INSERT_LIBRARIES` set | all operations succeed with a Touch ID prompt; no entitlement in the binary (`codesign -d --entitlements -` shows none); `codesign -d -v` shows the runtime flag; the inserted library is not loaded |
| S1b | (optional) the same app with the App Sandbox: does a rebuild keep its container, or does macOS ask | documented answer |
| S2 | Which evaluation (`evaluateAccessControl` with `.useKeyKeyExchange`, or `.deviceOwnerAuthenticationWithBiometrics`) passed to `init(dataRepresentation:authenticationContext:)` authorises both keys; the fallback button | exactly one prompt per unlock; the fallback button leads to the app's master field |
| S3 | (phase I, iPhone) removing the device passcode makes the blobs unusable, as for keychain items of the class | blobs fail after passcode removal |
| S4 | Adding a fingerprint invalidates both keys; the error codes | both fail with a distinguishable error |
| S5 | Backup exclusion of the `devices` folder holds for Time Machine backups, also after an atomic rewrite; what APFS local snapshots keep | the file is absent from a Time Machine backup; local-snapshot behaviour documented |
| S6 | Public keys can be read from the blobs without a prompt | no prompt |
| S7 | (**mandatory if S1 fails**, or if option K is wanted) does a Personal Team profile's expiry stop a Mac app; does a Personal Team build get the data protection keychain | documented answer |
| S8, S9 | (phase I) reinstall keeps record and keys; Simulator has no Secure Enclave | documented answers |
| S10 | (if a T2 Mac is available) ML-KEM-768 in the Secure Enclave of an Intel Mac with T2 on macOS 26 | works, or the Mac app requires Apple silicon |

Exit: S1, S2, S4, S6 pass; a review of the spike's results. S1 runs first and gates phase M: if it
fails, S7 runs, and the Mac design falls back to option K with a Personal Team or the paid program
(owner decision) before any Mac app code is written. Phases J and R do not depend on S1.

**Phase J, Java (independent of the native apps; can start now):**

* `GET /api/slots`, `POST /api/slots/remove`, `hatch slots`, `hatch slots remove`; the slot list in
  *Unlock methods* with the text of section 7; the lost-device flow with the re-key offer.
* F7 text changes of section 6 (including the writer-only rule for the new meta keys) and the
  SECURITY.md change of section 6; `device-vectors.json` and `DeviceVectorsTest`.
* Acceptance: a fixture vault with three device slots (one with `protection: "passcode"`, one with an
  unknown `protection` value and an unknown meta key, one with `protection: 7` and `model` as a
  500-character string) opens, stays writable and is listed with all fields, the odd values shown
  as unknown or cut; removing a master, recovery or unknown-kind slot through the removal API is
  refused; removing one
  writes one transaction, keeps the other byte-identical, and passes `SlotPolicy` property tests
  extended by device-slot removal; a re-key's outcome names the removed device slots; the vectors
  file is checked by Java and Python in CI.

**Phase R, Rust core (with the core's format 7 writer):**

* The derivation (4.4), the record with its binding (5.2), slot creation and removal with the writer
  rules of F7 §19, housekeeping of records (8).
* Acceptance: `device-vectors.json` passes unchanged; a vault with a device slot written by the Rust
  core opens in the Java reference, passes its 18.2 verification, lists the slot with its meta, and
  stays writable; the Java reference removes it and the Rust core then reports "removed" (9);
  fuzzing of the record parser (no panic, every malformed record refused) for one hour in CI.

**Phase M, macOS app:**

* Enrollment (8), unlock (9), invalidation handling (4.6), *Turn off Touch ID unlock* (10), the
  `passcode` option only if the owner decides so (open question 3).
* Acceptance on a Touch ID Mac: enroll, lock, unlock with one prompt; add a fingerprint, the next
  unlock says Touch ID changed and offers the master; after the master, enrollment replaces the dead
  slot in one transaction (the vault then has exactly one device slot of this Mac); the desktop
  removes the slot and the app reports it at the next unlock; a re-key in the Java app does the
  same; killing the app between record and vault write leaves no dead slot; a record bound to
  another vault is never deleted automatically, and an older copy of the vault opened by master does
  not delete a working record; the release binary is signed with the hardened runtime and contains
  no software Secure Enclave type (CI check).

**Phase I, iOS app** (after open question 1): as phase M, plus Face ID's `NSFaceIDUsageDescription`,
`NSFileProtectionComplete`, S3, S8 and S9, and the 7-day profile limits documented in the README if
the Personal Team route is taken.

## 18. Open questions for the owner

1. **Paid Apple Developer Program for the iPhone app** (USD 99 per year). Without it: the owner's own
   iPhone only, via Xcode, rebuilt every 7 days, no distribution (13.3). With it: TestFlight,
   distribution, Developer ID and notarisation for the Mac as well (UR decision 9 would then be
   revisited), and option K.
2. **Option K with the paid program:** move the keys (or a symmetric device key) into the data
   protection keychain under the app's access group, which binds them to the signed app (finding 8
   of 15.1)?
   Recommendation: keep the hybrid for its post-quantum property and its independence from signing;
   add the access-group binding only if the keys can be kept in the keychain *as Secure Enclave keys*
   (`kSecAttrTokenIDSecureEnclave`), which changes nothing in the vault or the vectors.
3. **Macs without Touch ID** (Apple silicon desktop Macs without a Touch ID keyboard): offer the
   `passcode` option (the Mac's login password protects the key; weaker, labelled so), or no device
   slot there? Recommendation: no device slot; such a Mac uses the Java app or the master.
4. **Periodic master check:** ask for the master every 14 days (or another interval) even when Touch
   ID works, so that it is not forgotten (finding 20 of 15.1)? Apple's own Face ID asks for the passcode after
   48 hours without an unlock; 14 days is a suggestion.
5. **Minimum OS 26** for both apps (ML-KEM in the Secure Enclave). Acceptable, or is a P-256-only
   device slot on older systems wanted, with the post-quantum exception stated in SECURITY.md?
   Recommendation: OS 26 only.
6. **Hardware coverage of ML-KEM in the Secure Enclave:** Apple documents the API from OS 26 but not
   which Secure Enclave generations implement it (Intel Macs with T2 included, S10); if some supported
   devices lack it, should those get no device slot (recommended) or the P-256-only variant?

## 19. Sources

1. Apple, *TN3137: On Mac keychain APIs and implementations* (revised 2026-09-24).
   https://developer.apple.com/documentation/technotes/tn3137-on-mac-keychains
2. Apple, *Protecting keys with the Secure Enclave*.
   https://developer.apple.com/documentation/security/protecting-keys-with-the-secure-enclave
3. Apple, `SecAccessControlCreateFlags.biometryCurrentSet`.
   https://developer.apple.com/documentation/security/secaccesscontrolcreateflags/biometrycurrentset
4. Apple, `SecAccessControlCreateFlags.userPresence`.
   https://developer.apple.com/documentation/security/secaccesscontrolcreateflags/userpresence
5. Apple, `SecAccessControlCreateFlags.biometryAny`.
   https://developer.apple.com/documentation/security/secaccesscontrolcreateflags/biometryany
6. Apple, `SecAccessControlCreateFlags.privateKeyUsage`.
   https://developer.apple.com/documentation/security/secaccesscontrolcreateflags/privatekeyusage
7. Apple, CryptoKit `SecureEnclave.P256.KeyAgreement.PrivateKey` (`dataRepresentation`,
   `init(accessControl:authenticationContext:)`, `sharedSecretFromKeyAgreement(with:)`).
   https://developer.apple.com/documentation/cryptokit/secureenclave/p256/keyagreement/privatekey
8. Apple, CryptoKit `SecureEnclave.MLKEM768` (iOS 26.0, macOS 26.0).
   https://developer.apple.com/documentation/cryptokit/secureenclave/mlkem768
9. Apple, `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly`.
   https://developer.apple.com/documentation/security/ksecattraccessiblewhenpasscodesetthisdeviceonly
10. Apple, *Accessing keychain items with Face ID or Touch ID*.
    https://developer.apple.com/documentation/localauthentication/accessing-keychain-items-with-face-id-or-touch-id
11. Apple, *Restricting keychain item accessibility*.
    https://developer.apple.com/documentation/security/restricting-keychain-item-accessibility
12. Apple, *Sharing access to keychain items among a collection of apps*.
    https://developer.apple.com/documentation/security/sharing-access-to-keychain-items-among-a-collection-of-apps
13. Apple, *Keychain Access Groups Entitlement* (`keychain-access-groups`).
    https://developer.apple.com/documentation/bundleresources/entitlements/keychain-access-groups
14. Apple, `LAContext.evaluatedPolicyDomainState`.
    https://developer.apple.com/documentation/localauthentication/lacontext/evaluatedpolicydomainstate
15. Apple, *Developer account overview* (Personal Team limits; features by membership).
    https://developer.apple.com/support/compare-memberships/
16. Apple, *Supported capabilities (macOS)* and *(iOS)*.
    https://developer.apple.com/help/account/reference/supported-capabilities-macos,
    https://developer.apple.com/help/account/reference/supported-capabilities-ios
17. Apple Platform Security, *The Secure Enclave*.
    https://support.apple.com/guide/security/secure-enclave-sec59b0b31ff/web
18. Apple Platform Security, *Keychain data protection*.
    https://support.apple.com/guide/security/keychain-data-protection-secb0694df1a/web
19. Apple Support, *About Stolen Device Protection for iPhone*. https://support.apple.com/en-us/120340
20. R. Tronçon, *age-plugin-se* (Secure Enclave keys in a file, access-control options including
    current biometry). https://github.com/remko/age-plugin-se
21. NIST, *FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard*.
    https://csrc.nist.gov/pubs/fips/203/final
22. D. Connolly, P. Schwabe, B. Westerbaan, *X-Wing: general-purpose hybrid post-quantum KEM*
    (IETF CFRG draft). https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/
23. Apple, `LAContext.localizedFallbackTitle`.
    https://developer.apple.com/documentation/localauthentication/lacontext/localizedfallbacktitle
24. Apple, `LAAccessControlOperation` (`useKeyKeyExchange`) and
    `LAContext.evaluateAccessControl(_:operation:localizedReason:reply:)`.
    https://developer.apple.com/documentation/localauthentication/laaccesscontroloperation
