![Logo](misc/logo.jpg "Seed Perm PW Mgr")

# Seed Perm PW Mgr

A password generator that stores **no secrets**. You remember one master
passphrase; for every website the program creates a strong random password and
a **token**. Keep the tokens anywhere – they are useless without the master
passphrase. Master passphrase + token give you the password again, offline,
on any machine.

- **Argon2id** (RFC 9106, 1 GiB memory) makes every guess of the master passphrase expensive
- **HKDF-SHA-512** derives an independent password per token
- Passwords are **exactly uniformly** distributed (rejection sampling); strength is computed exactly
- **No offline oracle:** a stolen token does not let anyone test master guesses
- **Post-quantum:** no public-key cryptography; 512-bit keys keep 256 bits against Grover's algorithm
- Tokens have a version, a checksum against typos and tamper-resistant parameters
- Everything runs locally; no network, no files written
- Secrets are never `String`s, are wiped after use and never copied by the garbage collector

How and why it works: see [DESIGN.md](DESIGN.md).

## Requirements

- Java 25 (LTS) and Maven – with [mise](https://mise.jdx.dev): `mise install` in the project folder

## Build and run

```sh
mvn clean verify
./run.sh            # Windows: run.bat or run.ps1
```

or directly: `java -jar target/seed-perm-pw-mgr.jar`

The program restarts itself in a JVM hardened for secrets: a garbage collector
that never moves (and so never copies) objects, no heap dumps via attach, no
core dumps. Argon2id needs 1 GiB of memory per key derivation (up to 2 GiB for
tokens with raised parameters). Details: [DESIGN.md, section 7](DESIGN.md#7-secrets-in-memory).

## Usage

```
1  Generate new passwords
2  Show the password of a token
3  Show the password of a legacy token (old format, for migration)
```

**Generate:** choose length (default 32), character classes (`l`ower,
`u`pper, `d`igits, `s`ymbols; default all) and how many passwords. The
program shows the strength in bits, asks for the master passphrase twice and
prints a token and a password for each.

```
Password strength: 208 bits (104 bits against a quantum computer using Grover search)
Token:    spm1:AQAQAAACBLRfEJ_6n_iJyCOqFa4xkKy3cRhQhI4m0Fj4BzgBvYortN28ggfHCNJ5RmSvXe5UxlnnbukJjTEwroQ1ly6-ro4gD57BcIg
Password: ********************************
```

Store the token (it is not secret). Line breaks inside a token do not matter.

**Retrieve:** paste the token, enter the master passphrase. A mistyped token
is detected by its checksum. A mistyped master passphrase gives a *different*
password instead of an error – this is intentional, see
[DESIGN.md, section 3](DESIGN.md#3-why-no-ciphertext-is-stored-no-offline-oracle).

**Rotate a password:** generate a new one; the master passphrase stays the same.

## Choosing the master passphrase

Use at least 6 randomly chosen words (e.g. with dice and the EFF diceware
list). Everything depends on this one secret.

## Migrating from the old version

Tokens of the old format (password + PIN) can still be read with option 3.
Log in with the shown password, change it to a newly generated one (option 1)
and keep the new token.

## Development

```sh
mvn verify          # tests incl. RFC test vectors, known answers and a chi-square uniformity test
```

| Package | Responsibility |
|---|---|
| `crypto` | Argon2id, HKDF, secret handling |
| `password` | character classes, policy and exact entropy, uniform encoding |
| `token` | token model and versioned text format |
| `cli` | dialogs and terminal I/O, no cryptography |
| `legacy` | read-only support for the old token format |
| `PasswordManager` | combines the above: generate and derive |
