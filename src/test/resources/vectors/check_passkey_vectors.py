#!/usr/bin/env python3
"""Recomputes the known-answer vectors of the passkey slot (passkey-vectors.json) independently of the
Java code, from docs/vault-format-7.md (sections 2, 4, 7), the WebAuthn Level 3 PRF extension and
docs/API.md ("Passkey assertion"), with Python's standard library only: what the authenticator computes
from the PRF salt, the slot parameters and associated data, the slot key SK_P, the wrapped data key, the
record key, the meta record, and the verdict of the server's check on every listed assertion.

Run from anywhere: python3 check_passkey_vectors.py [path of passkey-vectors.json]
Exit code 0 if every vector matches; it prints the number of checked vectors.
"""
import base64
import hashlib
import hmac
import json
import os
import struct
import sys


def hkdf_extract(salt, ikm):
    return hmac.new(salt, ikm, hashlib.sha512).digest()


def hkdf_expand(prk, info, length):
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha512).digest()
        out += block
        counter += 1
    return out[:length]


def seal(key, aad, plaintext, nonce):
    k = hkdf_expand(key, b"seed-perm-pw-mgr/v1/vault/record\0" + nonce, 128)
    stream = hkdf_expand(k[:64], b"seed-perm-pw-mgr/v1/vault/keystream", len(plaintext))
    ciphertext = bytes(a ^ b for a, b in zip(plaintext, stream))
    tag = hmac.new(k[64:], b"\1" + struct.pack(">H", len(aad)) + aad + nonce + ciphertext, hashlib.sha512).digest()
    return b"\1" + nonce + ciphertext + tag


def prf(cred_random, prf_salt):
    """The PRF extension hashes the salt; hmac-secret is HMAC-SHA-256 under the credential's random key."""
    hashed = hashlib.sha256(b"WebAuthn PRF\0" + prf_salt).digest()
    return hashed, hmac.new(cred_random, hashed, hashlib.sha256).digest()


def slot(inputs):
    i = {key: value if key == "metaJson" else bytes.fromhex(value) for key, value in inputs.items()}
    hashed, output = prf(i["credRandomWithUserVerification"], i["prfSalt"])
    _, output_without = prf(i["credRandomWithoutUserVerification"], i["prfSalt"])
    params = b"\1" + struct.pack(">H", len(i["credentialId"])) + i["credentialId"] + i["prfSalt"]
    slot_id = i["slotId"].hex()
    aad = "vault-slot/passkey/" + slot_id + "/" + hashlib.sha512(params).hexdigest()
    meta_aad = "vault-slot-meta/" + slot_id
    slot_key = hkdf_expand(hkdf_extract(i["slotId"], output), b"seed-perm-pw-mgr/v1/vault/slot/passkey", 64)
    record_key = hkdf_expand(i["dataKey"], b"seed-perm-pw-mgr/v1/vault/record-key", 64)
    return {
        "hmacSecretSalt": hashed.hex(),
        "prfOutput": output.hex(),
        "prfOutputWithoutUserVerification": output_without.hex(),
        "params": params.hex(),
        "aad": aad,
        "slotKey": slot_key.hex(),
        "wrapped": seal(slot_key, aad.encode(), i["dataKey"], i["wrapNonce"]).hex(),
        "recordKey": record_key.hex(),
        "metaAad": meta_aad,
        "meta": seal(record_key, meta_aad.encode(), i["metaJson"].encode(), i["metaNonce"]).hex(),
    }


def verdict(authenticator_data, client_data_json, origin, challenge):
    """The first check of docs/API.md that fails, or None."""
    def unique(pairs):
        keys = [key for key, _ in pairs]
        if len(keys) != len(set(keys)):
            raise ValueError("a key twice")
        return dict(pairs)

    try:
        client = json.loads(client_data_json, object_pairs_hook=unique)
    except ValueError:
        return "malformed"
    if not isinstance(client, dict):
        return "malformed"
    if client.get("challenge") != base64.urlsafe_b64encode(challenge).rstrip(b"=").decode():
        return "challenge"
    if client.get("type") != "webauthn.get":
        return "type"
    if client.get("origin") != origin:
        return "origin"
    if client.get("crossOrigin", False) is not False or "topOrigin" in client:
        return "crossOrigin"
    if len(authenticator_data) < 37:
        return "malformed"
    if authenticator_data[:32] != hashlib.sha256(b"localhost").digest():
        return "rpId"
    if not authenticator_data[32] & 0x01:
        return "userPresence"
    if not authenticator_data[32] & 0x04:
        return "userVerification"
    return None


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), "passkey-vectors.json")
    with open(path, encoding="utf-8") as file:
        vectors = json.load(file)
    checked = 0
    failures = []

    def check(actual, expected, what):
        nonlocal checked
        checked += 1
        if actual != expected:
            failures.append("{}: expected {}, computed {}".format(what, expected, actual))

    for vector in vectors["slots"]:
        computed = slot(vector["inputs"])
        check(sorted(vector), sorted(list(computed) + ["name", "inputs"]), vector["name"] + ": keys")
        for key, value in computed.items():
            check(value, vector.get(key), vector["name"] + ": " + key)
    assertions = vectors["assertions"]
    for case in assertions["cases"]:
        check(verdict(bytes.fromhex(case["authenticatorData"]), case["clientDataJSON"], assertions["origin"],
                      bytes.fromhex(assertions["challenge"])), case["fails"], "assertion: " + case["name"])
    if checked < 30:
        failures.append("only {} vectors in the file".format(checked))
    if failures:
        print("\n".join(failures))
        sys.exit(1)
    print("{} passkey vectors match".format(checked))


if __name__ == "__main__":
    main()
