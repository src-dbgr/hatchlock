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
[DESIGN.md](DESIGN.md) (section 1) and in the README's *Security* section. Reports about
the release process are in scope too: the release files are built only by GitHub Actions
and carry build provenance attestations (see [docs/RELEASING.md](docs/RELEASING.md)).

## Post-quantum cryptography

**Status: Hatchlock uses no public-key cryptography, so the current move to post-quantum
algorithms requires no change to it. Vaults, passwords and key files stay valid.**

### Background

In December 2026 the U.S. government (the Office of the National Cyber Director, the NSA
and CISA) urged organizations to accelerate their move to the NIST post-quantum
cryptography standards ([CISA](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities)).
Amazon, Anthropic, Apple, Cloudflare, Google, Meta, Microsoft, OpenAI and Oracle backed
the call in a [joint statement](https://www.anthropic.com/news/joint-statement-post-quantum-cryptography).
Anthropic and OpenAI also reported [weaknesses they found](https://www.anthropic.com/news/joint-statement-cryptography)
in some of the cryptography that protects the internet. According to them, NIST's
post-quantum standards are not affected and there is no immediate threat to the public.
They have not disclosed which algorithms are affected.

### Why Hatchlock is not affected

The migration replaces **public-key cryptography**: RSA, Diffie-Hellman and elliptic
curves (ECDH, ECDSA, Ed25519). A large quantum computer breaks these with Shor's
algorithm, and network traffic recorded today could be decrypted later ("harvest now,
decrypt later").

- **No public-key cryptography.** The vault, the passwords and the key file rely only on
  symmetric primitives and hash functions with keys of 256 bits or more. The best known
  quantum attack on them is Grover's search, which at most halves their strength in bits.
  Every key keeps at least 128 bits against it.
- **No secret crosses a network.** The browser reaches the app only over `127.0.0.1`.
  There is no account, no server, no sync and no key exchange whose traffic could be
  recorded and decrypted later.
- **A vault file stolen today stays protected as before.** It is protected by the key
  file (256 bits, at least 128 against Grover) or by the master passphrase. The master
  passphrase remains the weakest link, with or without quantum computers: each guess
  still costs a full Argon2id run with 1 GiB of memory.

Cryptographic inventory (details in [DESIGN.md](DESIGN.md), sections 2, 4 and 9):

| Purpose | Algorithm | Against Grover |
|---|---|---|
| Master passphrase to key | Argon2id, 1 GiB memory, 2 passes | At most half the passphrase's strength; each guess is still a full Argon2id run |
| Data key of a vault | 512 random bits from a NIST SP 800-90A DRBG | 256 bits |
| Passwords and record keys | HKDF and HMAC with SHA-512, 512-bit keys | 256 bits |
| Encryption of vault records | Encrypt-then-MAC: HKDF-SHA-512 keystream, HMAC-SHA-512 tag (512 bits), 256-bit nonce, a fresh key per record | 256 bits |
| Detecting tampering and rollback | SHA-512 digests in an authenticated manifest | 256 bits |
| Optional key file | 256 random bits | 128 bits |
| Handing over to a running app | HMAC-SHA-256 with a 256-bit session token | 128 bits |
| Reading tokens of earlier versions only | PBKDF2-HMAC-SHA-256, AES-256-GCM, SHA3-512 | Limited by the secret used back then, not by the algorithms |

Generated passwords show their strength in classical bits and against Grover. The
default of 32 characters from all classes gives about 208 bits classically and about
104 bits against Grover; 40 characters or more give at least 128 bits against Grover.

### Outside the app

Two parts of getting Hatchlock use public-key cryptography. Their migration lies with
the services involved:

- **Downloading a release** uses TLS between your browser and GitHub. Its protection
  depends on the post-quantum key exchange that GitHub and your browser support.
- **Build provenance attestations** of the release files are signed with Sigstore using
  ECDSA. A future quantum computer could forge such signatures. It could not change
  downloads that were verified before. The release workflow uses GitHub's attestation
  action and receives its updates through Dependabot. The SHA-256 checksums are not
  affected.

### What we watch

- If the undisclosed weaknesses turn out to affect a primitive used here, we will
  publish an advisory and a fix.
- Every token and every vault carries a format version. Algorithms can therefore be
  replaced, with a one-time migration on unlock, as the move to vault format 5 did.
