# Security policy

## Supported versions

Only the [latest release](https://github.com/src-dbgr/hatchlock/releases/latest) gets
security fixes. Fixes are not backported; update to the newest version.

## Report a vulnerability

Please report vulnerabilities **privately**, never in a public issue, pull request or
discussion: open the repository's *Security* tab and click **Report a vulnerability**
(GitHub private vulnerability reporting). Only the maintainers see the report, and we can
work on a fix and an advisory together before anything is public.

Please include:

- the affected version (`hatch --version`) and operating system,
- what an attacker can do, and what they need for it (local access, a stolen vault file,
  a malicious web page, …),
- steps to reproduce or a proof of concept,
- if you have one, a suggested fix.

Never send real vaults, key files or passwords; create a test vault for the report.

We aim to reply within a week. Once a fix is released, the advisory credits you
unless you prefer otherwise. There is no bug bounty.

## Scope

What Hatchlock protects against, and what it deliberately does not (for example malware
already running on the computer), is described in the threat model in
[DESIGN.md](DESIGN.md) (section 1) and in [docs/security.md](docs/security.md). Reports about
the release process are in scope too: the release files are built only by GitHub Actions
and carry build provenance attestations, and a release is published only once all its
files are uploaded (see [docs/RELEASING.md](docs/RELEASING.md)).

## Cryptography

*Last reviewed: 5 December 2026. This section is updated when the algorithms change or when
new research concerns them.*

### Status

On 5 December 2026, no practical attack had been published on any algorithm in
Hatchlock's code, as Hatchlock uses it. The vault, the passwords and the key file use no
public-key cryptography (the device slot of the native apps adds a hybrid key agreement on the
device only, below), so the move to post-quantum algorithms, which governments and industry called in December 2026
to speed up, requires no change to it: vaults, tokens, passwords and key files stay
valid. This is not a guarantee: see *Undisclosed findings* and *Basis of this
assessment* below.

### Algorithms

Details are in [DESIGN.md](DESIGN.md), sections 2, 4, 6, 8, 9 (9.10 for the export) and 10.

| Purpose | Algorithm | Against Grover's algorithm |
|---|---|---|
| Master passphrase to key | Argon2id, by default 1 GiB memory and 2 passes | About half the passphrase's bits in the worst case; each guess is still a full Argon2id run |
| Data key of a vault | 512 random bits | 256 bits |
| Key slots: wrapping the data key | The record encryption below, under a slot key: the master slot's key from Argon2id (with the key file mixed in by HKDF-SHA-512); the recovery slot's key from Argon2id over the recovery code's 256 random bits, then HKDF-SHA-512; the slot keys of passkeys and device slots from HKDF-SHA-512 over 256-bit secrets. The associated data binds each wrap to its slot's kind, id and parameters | Master slot: limited by the master passphrase; the others: 128 bits |
| Passkey (WebAuthn PRF extension) | A 256-bit value the authenticator computes from a random 256-bit salt of the slot (with CTAP2 `hmac-secret`: HMAC-SHA-256 under a secret per passkey that never leaves it). Hatchlock verifies no signature and stores no public key: opening the slot is the proof. The browser and the authenticator use public-key cryptography among themselves, for a signature that Hatchlock ignores | 128 bits; in practice the device and what unlocks it (often its password) are the barrier |
| Device slot of the native apps (Touch ID, Face ID) | A 32-byte device key that only one device can produce: derived on the device (HKDF-SHA-512) from a hybrid key agreement, P-256 ECDH and ML-KEM-768 (FIPS 203), whose private keys live in the Apple Secure Enclave and are used only after a biometric match ([docs/concepts/device-slot.md](docs/concepts/device-slot.md)). The vault file contains no public key; the desktop app lists and removes device slots and never opens one | 128 bits (the device key); its post-quantum strength rests on ML-KEM-768, its classical strength on either part. In practice the device and its biometry are the barrier |
| Recovery code | 256 random bits from the generator below, written as 55 characters of Crockford base32 with a 19-bit checksum (the first bits of SHA-256, a typing aid, no security role); it opens only the recover flow, which sets a new master and a new code. Like any checksum, the 19 bits let someone who already knows most of a code discard wrong guesses for the rest without an Argon2id run (a factor of 2^19); that matters only if fewer than about 60 of the 256 bits are unknown, and never for a code that is not exposed. The code can also be written as k-of-n recovery shares (format 7, 4.4.2: Shamir's scheme over GF(2^8), 2 ≤ k ≤ n ≤ 16), of which any k − 1 reveal nothing about it; a share carries a 20-bit checksum of its own and the shared value a hidden 24-bit digest, so someone who already holds k − 1 shares and most of a k-th can discard wrong guesses for the rest without an Argon2id run (a factor of 2^44); that matters only if fewer than about 85 bits (17 of the share's 65 characters) are unknown | 128 bits, without counting Argon2id; Argon2id (1 GiB) still guards a code that is partly exposed |
| Passwords of vault entries, record keys | HKDF and HMAC with SHA-512, keyed with the data key | 256 bits |
| Passwords of `hatch token` and imported tokens | HKDF and HMAC with SHA-512, keyed with an Argon2id result | Limited by the master passphrase |
| Encryption of vault records | A construction of Hatchlock's own from HKDF-SHA-512 and HMAC-SHA-512 (see below) | 256 bits |
| Detecting tampering and rollback | SHA-512 digests in an authenticated manifest over every record of the vault (slots, state, keyring, entries, stored passwords) | At least 128 bits |
| Optional key file | 256 random bits; the master slot stores a 64-bit SHA-512 identifier of it | 128 bits |
| Access from the browser tab | 256-bit session token, compared in constant time | 128 bits |
| Handing over to a running app | HMAC-SHA-256 with the session token | 128 bits |
| The app proving itself to an open tab before the tab sends its token or a secret (a program that took the app's address after it stopped cannot) | HMAC-SHA-256 with the session token over a label, a fresh 256-bit nonce from the tab and the app's origin; checked by the tab with WebCrypto, the token is never sent for it | 128 bits |
| Encrypted export: passphrase to key | age v1 scrypt recipient: scrypt with N = 2^20, r = 8, p = 1 (1 GiB memory, about 1.4 s); decryption accepts 2^10 to 2^20 | About half the export passphrase's bits in the worst case; each guess is still a full scrypt run on 1 GiB |
| Encrypted export: file key | 128 random bits, new for every file (age's design) | About 64 bits in theory: 2^64 sequential runs of HKDF, HMAC or ChaCha20, the margin of AES-128 (NIST's lowest post-quantum category) |
| Encrypted export: wrapping the file key and the content | ChaCha20-Poly1305 (RFC 8439) with 256-bit keys; content in 64 KiB chunks (STREAM), 128-bit tags | 128 bits for the 256-bit keys; limited by the file key and the passphrase |
| Encrypted export: key derivation and header MAC | HKDF-SHA-256 and HMAC-SHA-256, keyed with the file key | Limited by the 128-bit file key |
| Randomness for every key, salt, nonce and session token | Hash_DRBG with SHA-256 (NIST SP 800-90A), seeded by the operating system | Rated at 256-bit strength (at least 128 against Grover) |
| Suggested master passphrases (`hatch passphrase`) | Words drawn uniformly from the EFF Large Wordlist (7776 words) with that generator | log2 7776 ≈ 12.925 bits per word (an exact count, rounded); 77.5 bits for the default 6 words, half against Grover |
| Checksums in tokens and key files; detecting clipboard changes | SHA-256 (truncated for checksums) | No security role |
| Reading tokens of earlier versions only | PBKDF2-HMAC-SHA-256 (210 000 iterations), AES-256-GCM for decryption only | Limited by the password the token was created with; unlike Argon2id, PBKDF2 is cheap to attack with graphics cards |
| Undoing an obfuscation step of the old token format | SHA3-512 and Mersenne Twister (not a cryptographic generator) | No security role |

Generated passwords show their strength in classical bits and against Grover. The
default of 32 characters from all classes gives about 208 bits classically and about
104 bits against Grover; 40 characters or more give at least 128 bits against Grover.

### Encryption of vault records

Vault records are not encrypted with a standard scheme such as AES-GCM, but with a
construction of Hatchlock's own: a keystream from HKDF-SHA-512 and an HMAC-SHA-512 tag
(encrypt-then-MAC), with new keys and a new 256-bit nonce for every write of a record
and a 512-bit tag
([DESIGN.md](DESIGN.md), section 9.2). Its security argument rests on standard results
(HMAC as a pseudorandom function, Bellare and Namprempre on encrypt-then-MAC), but no
cryptographer has checked it.

### Merging a conflict copy

The merge of a sync conflict copy into a vault ([DESIGN.md](DESIGN.md), section 9.21) reads a
file the user picks with SQLite before anything in it is authenticated, as restoring a copy does:
the file is copied into a private local file first and read through a read-only connection with
`trusted_schema = OFF`, the schema and every bound of the format are checked, and only then are
its records opened with the vault's key, which authenticates each of them. Derived ids of
conflict copies are an HMAC-SHA-512 of their inputs under a random per-vault id
(docs/sync-1.md, section 2), and the merge rules are Hatchlock's own; they have not been
reviewed by anyone outside the project. The merge never takes unlock methods from the copy.

### Post-quantum cryptography

In December 2026 the U.S. government (the Office of the National Cyber Director, the NSA
and CISA) called for a quick upgrade of digital infrastructure against advanced
cryptographic attacks ([CISA](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities)).
Amazon, Anthropic, Apple, Cloudflare, Google, Meta, Microsoft, OpenAI and Oracle backed
this in a [joint statement](https://www.anthropic.com/news/joint-statement-post-quantum-cryptography)
and called for moving to NIST's post-quantum cryptography standards as soon as possible.

The migration replaces **public-key cryptography**: RSA, Diffie-Hellman and elliptic
curves (ECDH, ECDSA, Ed25519). A large quantum computer breaks these with Shor's
algorithm, and network traffic recorded today could be decrypted later ("harvest now,
decrypt later"). It does not concern the app itself (for downloads, see *Outside the
app*):

- **No public-key cryptography.** The vault, the passwords and the key file rely only on
  symmetric primitives and hash functions. The best known quantum attack on them is
  Grover's search, which at most halves their strength in bits. Every random key of the
  vault keeps at least 128 bits against it, literally: the data key (512 bits), the key file
  and the recovery code (256 bits each; the recovery code without counting the Argon2id run
  in front of it). Keys derived from the master passphrase keep
  about half of the passphrase's bits. The one exception is the encrypted export: the age
  format uses a 128-bit file key, about 64 bits against an idealised Grover search (the
  margin of AES-128), and its export passphrase is the weaker link anyway. The export uses
  age's passphrase mode, which has no public-key cryptography either.
- **The device slot of the native apps** uses a hybrid key agreement (P-256 and ML-KEM-768)
  inside the Secure Enclave, on the device only; its post-quantum strength rests on
  ML-KEM-768, its classical strength on either part. The vault file contains no public key:
  for the vault a device slot is a 32-byte device key like any other symmetric secret.
- **No secret leaves the computer.** The browser reaches the app only over
  the loopback addresses (`http://localhost`, `127.0.0.1` and `::1`). There is no account, no server and no key exchange whose traffic could be
  recorded and decrypted later. A vault copy that you sync through a cloud service and
  that someone records today is, decrypted later, just a stolen vault file (next point).
- **A vault file stolen today stays protected as before.** It is protected by the key
  file (256 bits, at least 128 against Grover) or by the master passphrase. The master
  passphrase remains the weakest link, with or without quantum computers: each guess
  still costs a full Argon2id run, by default with 1 GiB of memory. The web app's strength
  meter rates a new master passphrase for exactly this offline attack and refuses one
  estimated below about 10^8 guesses (DESIGN.md §6.2). It rates a new export passphrase
  the same way, at one scrypt run per guess (DESIGN.md §9.10). With a downloaded Pwned
  Passwords file, a new master or export passphrase found in it is refused, looked up on
  this computer only (DESIGN.md §6.2).

### Outside the app

Getting Hatchlock involves public-key cryptography in two places. Their migration lies
with the services involved:

- **Downloading a release** uses TLS between your browser and GitHub. A release is
  public, so recording the traffic reveals nothing. What matters is that the file is
  genuine, and that rests on GitHub's certificates. They are not post-quantum yet; an
  attacker would have to break them at the time of the download.
- **Build provenance attestations** of the release files are signed with Sigstore, whose
  signing keys, certificates (Fulcio) and transparency log (Rekor) use elliptic-curve
  signatures (ECDSA). A large quantum computer could forge attestations for new,
  malicious files. It cannot change files you have already downloaded and verified. The
  release workflow pins GitHub's attestation action, and Dependabot proposes its updates,
  so a post-quantum Sigstore would arrive that way.
- SHA-256 itself is not weakened in a meaningful way, but `SHA256SUMS.txt` comes from the
  same GitHub release and is only as trustworthy as that download.

### Undisclosed findings

On 5 December 2026, Anthropic and OpenAI reported [weaknesses they found](https://www.anthropic.com/news/joint-statement-cryptography)
in the mathematics of some of the cryptography that protects the internet. According to
them, NIST's post-quantum standards are not affected and there is no immediate threat to
the public. Their statement names no algorithm, says nothing either way about symmetric
ciphers and hash functions, and gives no date for details. That no attack has been
published therefore does not show that these findings leave Hatchlock's algorithms
untouched.

### Updates and replacing algorithms

- If details of these findings are published, this section will be updated. If they, or
  any other research, affect an algorithm used here, we will publish an advisory and a fix.
- Every vault and every token carries a format version, so algorithms can be replaced:
  vaults with a new vault format (`PRAGMA user_version`), tokens with a new token version.
  A version that meets a vault of a newer format opens it in the state `TOO_NEW` and leaves
  the file byte-identical (DESIGN.md, section 9.11).

### Basis of this assessment

This assessment is based on published research and on reviews of the source code by AI
models during development. No human cryptographer or security firm has reviewed the code
or this assessment. It does not cover a weak master passphrase, malware on the computer,
or the other limits listed in [docs/security.md](docs/security.md#limits) and in
[DESIGN.md](DESIGN.md).
