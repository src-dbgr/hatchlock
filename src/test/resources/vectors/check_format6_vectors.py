#!/usr/bin/env python3
"""Recomputes the known-answer vectors of vault format 6 (format6-vectors.json) independently
of the Java code, from docs/vault-format-6.md, with Python's standard library only (hashlib,
hmac, unicodedata, base64). Everything is checked except the Argon2id outputs themselves
(Python has no Argon2id without a package; the Java test checks them, and Argon2id with the
program's associated data is pinned by the token known-answer tests as well): the NFC input
of Argon2id, slot parameter encodings, associated data, the slot keys of every kind, the key
file id and text, the recovery code (Crockford base32 with its 19-bit checksum, the forms a user
may type, typos and the group they are in, and SK_R from the Argon2id output), the record key,
the record encryption, the state record and the manifest.

Run from anywhere: python3 check_format6_vectors.py [path of format6-vectors.json]
Exit code 0 if every vector matches; it prints the number of checked vectors.
"""
import base64
import hashlib
import hmac
import json
import os
import struct
import sys
import unicodedata


def hkdf_extract(salt, ikm):
    return hmac.new(salt if salt else b"\0" * 64, ikm, hashlib.sha512).digest()


def hkdf_expand(prk, info, length):
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha512).digest()
        out += block
        counter += 1
    return out[:length]


RECORD_LABEL = b"seed-perm-pw-mgr/v1/vault/record\0"
KEYSTREAM_LABEL = b"seed-perm-pw-mgr/v1/vault/keystream"


def seal(key, aad, plaintext, nonce):
    k = hkdf_expand(key, RECORD_LABEL + nonce, 128)
    enc_key, mac_key = k[:64], k[64:]
    stream = hkdf_expand(enc_key, KEYSTREAM_LABEL, len(plaintext)) if plaintext else b""
    ciphertext = bytes(a ^ b for a, b in zip(plaintext, stream))
    tag = hmac.new(mac_key, bytes([1]) + struct.pack(">H", len(aad)) + aad + nonce + ciphertext, hashlib.sha512).digest()
    return bytes([1]) + nonce + ciphertext + tag


def kdf_bytes(fields):
    return struct.pack(">IBB", fields["m"], fields["t"], fields["p"])


def params(vector):
    f, kind = vector["fields"], vector["kind"]
    if kind == 1:
        key_file = f["keyFileId"]
        return (bytes([1]) + bytes.fromhex(f["kekSalt"]) + kdf_bytes(f)
                + (bytes([0]) if key_file is None else bytes([1]) + bytes.fromhex(key_file)))
    if kind == 2:
        credential = bytes.fromhex(f["credentialId"])
        return bytes([1]) + struct.pack(">H", len(credential)) + credential + bytes.fromhex(f["prfSalt"])
    if kind == 3:
        return bytes([1]) + bytes.fromhex(f["salt"]) + kdf_bytes(f) + struct.pack(">I", f["sequence"])
    if kind == 4:
        return bytes([1, f["platform"]])
    raise ValueError(kind)


KIND_NAMES = {1: "master", 2: "passkey", 3: "recovery", 4: "device"}


def aad(kind, slot_id, slot_params):
    return "vault-slot/{}/{}/{}".format(KIND_NAMES[kind], slot_id.hex(), hashlib.sha512(slot_params).hexdigest())


def master_key(kek, key_file):
    if key_file is None:
        return kek
    return hkdf_expand(hkdf_extract(key_file, kek), b"seed-perm-pw-mgr/v1/vault/kek-with-keyfile", 64)


def key_file_id(key):
    return hashlib.sha512(b"seed-perm-pw-mgr/v1/keyfile-id\0" + key).digest()[:8]


def key_file_text(key):
    body = key + hashlib.sha256(key).digest()[:4]
    return "spmk1:" + base64.urlsafe_b64encode(body).decode().rstrip("=")


CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
RECOVERY_PREFIX = "spmr1:"
# the only white space a typed code may contain (docs/vault-format-6.md, 4.4.1); a no-break space is invalid
SEPARATORS = " \t\n\r"


def recovery_check(secret):
    """The first 19 bits of SHA-256("spmr1" || secret)."""
    return int.from_bytes(hashlib.sha256(b"spmr1" + secret).digest()[:3], "big") >> 5


def recovery_text(secret):
    """spmr1: and Crockford base32 of secret || check (275 bits, most significant first), 11 groups of 5."""
    bits = (int.from_bytes(secret, "big") << 19) | recovery_check(secret)
    digits = "".join(CROCKFORD[(bits >> (5 * (54 - i))) & 31] for i in range(55))
    return RECOVERY_PREFIX + "-".join(digits[i:i + 5] for i in range(0, 55, 5))


class InvalidRecoveryCode(Exception):
    def __init__(self, problem, group):
        super().__init__(problem)
        self.problem, self.group = problem, group


def recovery_values(typed):
    """The values of a typed code: optional prefix (any case), spaces and hyphens ignored, O = 0, I = L = 1."""
    text = typed.lstrip(SEPARATORS)
    if text.lower().startswith(RECOVERY_PREFIX):
        text = text[len(RECOVERY_PREFIX):]
    values = []
    for c in text:
        if c in SEPARATORS or c == "-":
            continue
        upper = c.upper() if "a" <= c <= "z" else c
        upper = {"O": "0", "I": "1", "L": "1"}.get(upper, upper)
        if upper not in CROCKFORD:
            group = len(values) // 5 + 1
            raise InvalidRecoveryCode("CHARACTER", group if group <= 11 else None)
        values.append(CROCKFORD.index(upper))
    if len(values) != 55:
        raise InvalidRecoveryCode("LENGTH", None)
    return values


def recovery_split(values):
    bits = 0
    for v in values:
        bits = (bits << 5) | v
    return (bits >> 19).to_bytes(32, "big"), bits & ((1 << 19) - 1)


def recovery_parse(typed):
    values = recovery_values(typed)
    secret, check = recovery_split(values)
    if recovery_check(secret) == check:
        return secret
    groups = set()
    for position in range(55):
        for value in range(32):
            if value == values[position]:
                continue
            candidate = values[:position] + [value] + values[position + 1:]
            s, c = recovery_split(candidate)
            if recovery_check(s) == c:
                groups.add(position // 5 + 1)
    raise InvalidRecoveryCode("CHECKSUM", groups.pop() if len(groups) == 1 else None)


def manifest(v):
    sha = lambda b: hashlib.sha512(b).digest()
    token_header = sha(bytes.fromhex(v["tokenSalt"]) + kdf_bytes(v["tokenKdf"]))
    slots = sorted(v["slots"], key=lambda s: bytes.fromhex(s["id"]))
    digest = hashlib.sha512()
    digest.update(b"seed-perm-pw-mgr/v1/vault/manifest-slots")
    digest.update(token_header)
    digest.update(sha(bytes.fromhex(v["keyring"])))
    digest.update(sha(bytes.fromhex(v["state"])))
    for s in slots:
        digest.update(bytes.fromhex(s["id"]) + bytes([s["kind"]]) + sha(bytes.fromhex(s["params"]))
                      + sha(bytes.fromhex(s["wrapped"])) + sha(bytes.fromhex(s["meta"])))
    for group in ("entries", "secrets"):
        for record_id in sorted(v[group]):
            digest.update(record_id.encode("ascii") + sha(bytes.fromhex(v[group][record_id])))
    return struct.pack(">QIII", v["generation"], len(v["entries"]), len(v["secrets"]), len(v["slots"])) + digest.digest()


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                                              "format6-vectors.json")
    with open(path, encoding="utf-8") as file:
        vectors = json.load(file)
    checked = 0

    def check(actual, expected, what):
        nonlocal checked
        if actual != expected:
            raise SystemExit("MISMATCH in {}:\n  expected {}\n  actual   {}".format(what, expected, actual))
        checked += 1

    for v in vectors["argon2id"]:
        check(unicodedata.normalize("NFC", v["passphrase"]).encode("utf-8").hex(), v["passphraseUtf8"], "argon2id input")
        check(v["x"], "seed-perm-pw-mgr/v1/argon2id", "argon2id associated data")
    for v in vectors["slotParams"]:
        check(params(v).hex(), v["params"], "slot params {}".format(v["kind"]))
    for v in vectors["aad"]:
        slot_id = bytes.fromhex(v["id"])
        check(aad(v["kind"], slot_id, bytes.fromhex(v["params"])), v["aad"], "aad")
        check("vault-slot-meta/" + slot_id.hex(), v["metaAad"], "meta aad")
    for v in vectors["masterKey"]:
        key_file = None if v["keyFile"] is None else bytes.fromhex(v["keyFile"])
        check(master_key(bytes.fromhex(v["kek"]), key_file).hex(), v["sk"], "SK_M")
        if key_file is not None:
            check(key_file_id(key_file).hex(), v["keyFileId"], "key file id")
            check(key_file_text(key_file), v["keyFileText"], "key file text")
    for v in vectors["passkeyKey"]:
        prk = hkdf_extract(bytes.fromhex(v["slotId"]), bytes.fromhex(v["prf"]))
        check(hkdf_expand(prk, b"seed-perm-pw-mgr/v1/vault/slot/passkey", 64).hex(), v["sk"], "SK_P")
    for v in vectors["recoveryKey"]:
        check(hkdf_expand(bytes.fromhex(v["stretched"]), b"seed-perm-pw-mgr/v1/vault/slot/recovery", 64).hex(), v["sk"], "SK_R")
    for v in vectors["recoveryCode"]:
        secret = bytes.fromhex(v["secret"])
        check(recovery_check(secret), v["check"], "recovery code check")
        check(recovery_text(secret), v["text"], "recovery code text")
        for typed in v["typed"]:
            check(recovery_parse(typed).hex(), v["secret"], "typed recovery code " + typed)
    for v in vectors["recoveryCodeInvalid"]:
        try:
            recovery_parse(v["typed"])
            failure = None
        except InvalidRecoveryCode as e:
            failure = (e.problem, e.group)
        check(failure, (v["problem"], v["group"]), "invalid recovery code " + v["typed"])
    for v in vectors["recoverySlot"]:
        check(recovery_parse(v["text"]).hex(), v["secret"], "recovery slot code")
        check(params({"kind": 3, "fields": v}).hex(), v["params"], "recovery slot params")
        check(hkdf_expand(bytes.fromhex(v["stretched"]), b"seed-perm-pw-mgr/v1/vault/slot/recovery", 64).hex(), v["sk"],
              "SK_R of the recovery slot")
    for v in vectors["deviceKey"]:
        prk = hkdf_extract(bytes.fromhex(v["slotId"]), bytes.fromhex(v["deviceKey"]))
        check(hkdf_expand(prk, b"seed-perm-pw-mgr/v1/vault/slot/device", 64).hex(), v["sk"], "SK_D")
    for v in vectors["recordKey"]:
        check(hkdf_expand(bytes.fromhex(v["dk"]), b"seed-perm-pw-mgr/v1/vault/record-key", 64).hex(), v["rk"], "RK")
    for v in vectors["record"]:
        record = seal(bytes.fromhex(v["key"]), v["aad"].encode("ascii"), bytes.fromhex(v["plaintext"]), bytes.fromhex(v["nonce"]))
        check(record.hex(), v["record"], v["what"])
    for v in vectors["state"]:
        state = json.loads(v["json"])
        known = {"migratedFrom", "migratedAt", "recoveryCode", "preUpdateBackups", "rotation"}
        check(sorted(k for k in state if k not in known), sorted(v["unknownKeys"]), "state keys")
        rewritten = json.loads(v["rewritten"])
        for key in v["unknownKeys"]:
            # the value survives the rewrite, and its JSON text byte for byte
            check(rewritten[key], state[key], "unknown state value " + key)
            text = json.dumps(state[key], separators=(",", ":"), ensure_ascii=False)
            check('"{}":{}'.format(key, text) in v["rewritten"], True, "unknown state bytes " + key)
        check(rewritten["recoveryCode"], {"requiredSince": "2027-01-01T00:00:00Z"}, "rewritten known key")
    for v in vectors["negative"]:
        record = bytes.fromhex(v["record"])
        nonce, ciphertext, tag = record[1:33], record[33:-64], record[-64:]
        k = hkdf_expand(bytes.fromhex(v["key"]), RECORD_LABEL + nonce, 128)
        aad_bytes = v["aad"].encode("ascii")
        expected = hmac.new(k[64:], bytes([1]) + struct.pack(">H", len(aad_bytes)) + aad_bytes + nonce + ciphertext,
                            hashlib.sha512).digest()
        check(hmac.compare_digest(expected, tag), False, "negative: " + v["what"])
    for v in vectors["manifest"]:
        plaintext = manifest(v)
        check(plaintext.hex(), v["plaintext"], "manifest")
        check(seal(bytes.fromhex(v["rk"]), b"vault-manifest", plaintext, bytes.fromhex(v["nonce"])).hex(), v["record"],
              "sealed manifest")
    print("{} format 6 vectors match".format(checked))


if __name__ == "__main__":
    main()
