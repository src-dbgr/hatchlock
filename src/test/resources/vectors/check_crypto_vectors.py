#!/usr/bin/env python3
"""Recomputes the known-answer vectors of the primitives below the vault format independently of the Java
code, from the specifications only (docs/vault-format-7.md sections 2, 4, 17, 21; DESIGN.md 2.3; the age
format of C2SP; docs/API.md "Browser bridge"):

* crypto-vectors.json, all of it: Argon2id with the program's associated data (test parameters and the real
  defaults, 1 GiB) and its parameter bounds, HKDF with HMAC-SHA-512 and HMAC-SHA-256, scrypt, tokens (binary
  body, text form, the forms a reader accepts and the ones it refuses) and the passwords derived from them,
  from a master passphrase (Argon2id) and from a vault key, and passphrase-encrypted age files (the export):
  the same bytes from the same file key, salt and nonce, decryption, and the files that must be refused;
* format6-vectors.json, the part check_format6_vectors.py leaves out: the Argon2id outputs (the master KEKs
  and the stretched recovery secret), so that every slot key there is checked from the passphrase or code on;
* rekey-vectors.json, all of it: the record keys before and after a re-key, the keyring that keeps the imported
  keys still needed and adds the former data key, the state with `rotation`, every kind of record sealed anew
  under the new record key, the passwords of tokens from before and after, and an entry checked off the
  rotation list (its JSON validated by the reader rules of check_format7_vectors.py);
* bridge-vectors.json, the cryptographic part: session keys and hello MAC, nonces, AES-256-GCM sealed
  messages and the ones that must not open, secret frames and pairing keys;
* device-vectors.json, all of it: the device slot of the native apps (docs/concepts/device-slot.md 4.4, 5.1, 5.2):
  the P-256 points and both ECDH directions, the ML-KEM-768 public key from its seed and the decapsulation of the
  ciphertext, the hybrid derivation of the device key, SK_D, the wrap and the meta record, the record binding, the
  enrollment record and its reader rules, and the invalid points and records.

It needs the "cryptography" package (Argon2id, ChaCha20-Poly1305, AES-GCM, P-256, ML-KEM-768; see requirements.txt next to
this file); everything else is Python's standard library. Run from anywhere:

    python3 -m venv .venv
    .venv/bin/pip install --require-hashes --only-binary :all: -r src/test/resources/vectors/requirements.txt
    .venv/bin/python -I src/test/resources/vectors/check_crypto_vectors.py [folder of the vector files]

Exit code 0 if every vector matches; it prints the number of checked vectors per file.
"""
import base64
import datetime
import hashlib
import hmac
import importlib.util
import json
import os
import re
import struct
import sys
import unicodedata

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric import ec, mlkem
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.hashes import SHA512
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

FAILURES = []


def check(actual, expected, what):
    if actual != expected:
        FAILURES.append("{}: expected {!r}, got {!r}".format(what, expected, actual))


# ---------------------------------------------------------------------------- HKDF (RFC 5869)

HASHES = {"sha512": hashlib.sha512, "sha256": hashlib.sha256}


def hkdf_extract(hash_name, salt, ikm):
    h = HASHES[hash_name]
    return hmac.new(salt if salt else b"\0" * h().digest_size, ikm, h).digest()


def hkdf_expand(hash_name, prk, info, length):
    h = HASHES[hash_name]
    if length > 255 * h().digest_size:
        raise ValueError("HKDF output too long")
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]), h).digest()
        out += block
        counter += 1
    return out[:length]


class ExpandStream:
    """HKDF-Expand (HMAC-SHA-512) as a byte stream of at most 255 blocks, from the cryptography package's HKDFExpand
    (an implementation independent of hkdf_expand above, which the RFC 5869 vectors check)."""

    MAX_LENGTH = 255 * 64

    def __init__(self, prk, info):
        self.output = HKDFExpand(algorithm=SHA512(), length=self.MAX_LENGTH, info=info).derive(prk)
        self.position = 0

    def next_byte(self):
        if self.position == self.MAX_LENGTH:
            raise ValueError("HKDF output exhausted")
        self.position += 1
        return self.output[self.position - 1]


# ---------------------------------------------------------------------------- Argon2id (section 2)

ARGON2_X = b"seed-perm-pw-mgr/v1/argon2id"


def argon2_parameters_valid(m, t, p):
    return (65536 <= m <= 2097152 and 1 <= t <= 16 and 1 <= p <= 16
            and m * t >= 196608 and m * t <= 8388608)


def argon2id(password, salt, m, t, p, ad=ARGON2_X, secret=None, length=64):
    return Argon2id(salt=salt, length=length, iterations=t, lanes=p, memory_cost=m, ad=ad, secret=secret).derive(password)


def argon2id_self_test():
    """RFC 9106 section 5.3, so that a wrong library is noticed before any vector."""
    out = argon2id(b"\x01" * 32, b"\x02" * 16, 32, 3, 4, ad=b"\x04" * 12, secret=b"\x03" * 8, length=32)
    check(out.hex(), "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659", "Argon2id RFC 9106 5.3")


def nfc_utf8(text):
    return unicodedata.normalize("NFC", text).encode("utf-8")


# ---------------------------------------------------------------------------- tokens and passwords (section 17)

CLASSES = [(1, "abcdefghijklmnopqrstuvwxyz"), (2, "ABCDEFGHIJKLMNOPQRSTUVWXYZ"), (4, "0123456789"),
           (8, "!#$%&()*+,-./:;<=>?@[]^_{|}~")]
PASSWORD_LABEL = b"seed-perm-pw-mgr/v1/password\0"


class TokenError(Exception):
    def __init__(self, problem):
        super().__init__(problem)
        self.problem = problem


def alphabet(bits):
    return "".join(chars for bit, chars in CLASSES if bits & bit)


def entropy_ok(length, bits):
    """log2 of the number of valid passwords is at least 64 (inclusion-exclusion over missing classes)."""
    sizes = [len(chars) for bit, chars in CLASSES if bits & bit]
    n, count = sum(sizes), 0
    for subset in range(1 << len(sizes)):
        excluded = sum(sizes[i] for i in range(len(sizes)) if subset & (1 << i))
        term = (n - excluded) ** length
        count += -term if bin(subset).count("1") % 2 else term
    return count >= 2 ** 64


def token_body(m, t, p, salt, seed, length, classes):
    return struct.pack(">BIBB", 1, m, t, p) + salt + seed + bytes([length, classes])


def token_text(body):
    return "spm1:" + base64.urlsafe_b64encode(body + hashlib.sha256(body).digest()[:4]).decode("ascii").rstrip("=")


def token_decode(text):
    """Java's reader: white space (\\s: space, \\t, \\n, \\x0b, \\f, \\r) is ignored anywhere."""
    compact = re.sub(r"[ \t\n\x0b\f\r]+", "", text)
    if not compact.startswith("spm1:"):
        raise TokenError("prefix")
    encoded = compact[5:]
    if re.fullmatch(r"[A-Za-z0-9_-]*={0,2}", encoded) is None or len(encoded.rstrip("=")) % 4 == 1:
        raise TokenError("characters")
    raw = base64.urlsafe_b64decode(encoded.rstrip("=") + "=" * (-len(encoded.rstrip("=")) % 4))
    if len(raw) != 77:
        raise TokenError("length")
    body = raw[:73]
    if hashlib.sha256(body).digest()[:4] != raw[73:]:
        raise TokenError("checksum")
    version, m, t, p = struct.unpack(">BIBB", body[:7])
    if version != 1:
        raise TokenError("version")
    length, classes = body[71], body[72]
    if (not argon2_parameters_valid(m, t, p) or classes == 0 or classes & ~0b1111 or not 8 <= length <= 128
            or not entropy_ok(length, classes)):
        raise TokenError("parameters")
    return {"m": m, "t": t, "p": p, "salt": body[7:39], "seed": body[39:71], "length": length, "classes": classes}


def password(key, info, length, classes):
    """Encode (DESIGN.md 2.3): rejection of bytes >= 256 - (256 mod n), and of whole candidates missing a class."""
    chars = alphabet(classes)
    n = len(chars)
    limit = 256 - (256 % n)
    stream, consumed, candidates = ExpandStream(key, info), 0, 0
    while True:
        candidates += 1
        candidate = ""
        while len(candidate) < length:
            b = stream.next_byte()
            consumed += 1
            if b < limit:
                candidate += chars[b % n]
        if all(any(c in cls for c in candidate) for bit, cls in CLASSES if classes & bit):
            return candidate, consumed, candidates


# ---------------------------------------------------------------------------- age (C2SP age v1, scrypt recipient)

AGE_CHUNK = 64 * 1024
AGE_MAGIC = b"age-encryption.org/"  # the first bytes of every age file, whatever its version (Java: AgeHeader.MAGIC)
AGE_ARMOR_BEGIN = b"-----BEGIN AGE ENCRYPTED FILE-----"


class AgeError(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def b64_raw(data):
    return base64.b64encode(data).decode("ascii").rstrip("=")


def b64_raw_decode(text):
    """Canonical base64 without padding (RFC 4648 section 4), as the age specification requires."""
    if re.fullmatch(r"[A-Za-z0-9+/]*", text) is None or len(text) % 4 == 1:
        raise AgeError("AGE_DAMAGED")
    data = base64.b64decode(text + "=" * (-len(text) % 4))
    if b64_raw(data) != text:
        raise AgeError("AGE_DAMAGED")
    return data


def age_wrap_key(passphrase, salt, log_n):
    return hashlib.scrypt(passphrase, salt=b"age-encryption.org/v1/scrypt" + salt, n=1 << log_n, r=8, p=1,
                          maxmem=256 * 1024 * 1024, dklen=32)


def age_header_mac(file_key, mac_input):
    key = hkdf_expand("sha256", hkdf_extract("sha256", b"", file_key), b"header", 32)
    return hmac.new(key, mac_input, hashlib.sha256).digest()


def age_chunk_nonce(counter, last):
    return counter.to_bytes(11, "big") + (b"\x01" if last else b"\x00")


def age_encrypt(plaintext, passphrase, log_n, file_key, salt, nonce):
    body = ChaCha20Poly1305(age_wrap_key(passphrase, salt, log_n)).encrypt(b"\0" * 12, file_key, None)
    text = "age-encryption.org/v1\n-> scrypt {} {}\n".format(b64_raw(salt), log_n)
    encoded = b64_raw(body)
    for i in range(0, len(encoded) + 1, 64):  # always ends with a line shorter than 64 characters
        text += encoded[i:i + 64] + "\n"
    mac_input = (text + "---").encode("ascii")
    header = mac_input + b" " + b64_raw(age_header_mac(file_key, mac_input)).encode("ascii") + b"\n"
    key = ChaCha20Poly1305(hkdf_expand("sha256", hkdf_extract("sha256", nonce, file_key), b"payload", 32))
    out, counter, position = [header, nonce], 0, 0
    while True:
        chunk = plaintext[position:position + AGE_CHUNK]
        position += len(chunk)
        last = position == len(plaintext)
        out.append(key.encrypt(age_chunk_nonce(counter, last), chunk, None))
        counter += 1
        if last:
            return b"".join(out)


def age_decrypt(file, passphrase):
    """Decrypts a passphrase age file with the checks of the app, in its order, each failure as its reason."""
    if file[:len(AGE_MAGIC)] != AGE_MAGIC:
        if file.lstrip(b" \t\r\n")[:len(AGE_ARMOR_BEGIN)] == AGE_ARMOR_BEGIN:
            raise AgeError("AGE_UNSUPPORTED")  # ASCII armor: not read by the app
        raise AgeError("NOT_AN_AGE_FILE")
    end = file.find(b"\n--- ")
    if end < 0:
        raise AgeError("AGE_DAMAGED")
    mac_line_end = file.find(b"\n", end + 1)
    if mac_line_end < 0:
        raise AgeError("AGE_DAMAGED")
    lines = file[:end].decode("ascii").split("\n")
    if lines[0] != "age-encryption.org/v1":
        raise AgeError("AGE_UNSUPPORTED")
    stanzas = []
    for line in lines[1:]:
        if line.startswith("-> "):
            stanzas.append((line[3:].split(" "), []))
        elif stanzas:
            stanzas[-1][1].append(line)
        else:
            raise AgeError("AGE_DAMAGED")
    if len(stanzas) != 1 or stanzas[0][0][0] != "scrypt":
        raise AgeError("AGE_UNSUPPORTED")
    arguments, body_lines = stanzas[0]
    if len(arguments) != 3:
        raise AgeError("AGE_DAMAGED")
    salt = b64_raw_decode(arguments[1])
    if len(salt) != 16:
        raise AgeError("AGE_DAMAGED")
    if re.fullmatch(r"[1-9][0-9]*", arguments[2]) is None:
        raise AgeError("AGE_DAMAGED")
    log_n = int(arguments[2])
    if log_n > 20:
        raise AgeError("AGE_WORK_FACTOR_TOO_HIGH")
    if log_n < 10:
        raise AgeError("AGE_UNSUPPORTED")
    if any(len(l) != 64 for l in body_lines[:-1]) or not body_lines or len(body_lines[-1]) >= 64:
        raise AgeError("AGE_DAMAGED")
    body = b64_raw_decode("".join(body_lines))
    if len(body) != 32:
        raise AgeError("AGE_DAMAGED")
    try:
        file_key = ChaCha20Poly1305(age_wrap_key(passphrase, salt, log_n)).decrypt(b"\0" * 12, body, None)
    except InvalidTag:
        raise AgeError("WRONG_EXPORT_PASSPHRASE")
    mac = b64_raw_decode(file[end + 5:mac_line_end].decode("ascii"))
    if not hmac.compare_digest(mac, age_header_mac(file_key, file[:end + 4])):
        raise AgeError("AGE_DAMAGED")
    payload = file[mac_line_end + 1:]
    if len(payload) < 16:
        raise AgeError("AGE_DAMAGED")
    nonce, sealed = payload[:16], payload[16:]
    key = ChaCha20Poly1305(hkdf_expand("sha256", hkdf_extract("sha256", nonce, file_key), b"payload", 32))
    out, counter, position = [], 0, 0
    while True:
        chunk = sealed[position:position + AGE_CHUNK + 16]
        position += len(chunk)
        last = position == len(sealed)
        if len(chunk) < 16 or (last and counter > 0 and len(chunk) == 16):
            raise AgeError("AGE_DAMAGED")
        try:
            out.append(key.decrypt(age_chunk_nonce(counter, last), chunk, None))
        except InvalidTag:
            raise AgeError("AGE_DAMAGED")
        counter += 1
        if last:
            return b"".join(out)


def generated(seed, length):
    out, i = b"", 0
    while len(out) < length:
        out += hashlib.sha512(seed.encode("ascii") + struct.pack(">I", i)).digest()
        i += 1
    return out[:length]


# ---------------------------------------------------------------------------- crypto-vectors.json

def check_crypto(v):
    count = 0
    argon2id_self_test()
    for x in v["argon2id"]:
        name = "argon2id " + x["name"]
        check(x["x"], ARGON2_X.decode("ascii"), name + ": X")
        if "passphrase" in x:
            check(nfc_utf8(x["passphrase"]).hex(), x["input"], name + ": P = UTF-8(NFC(passphrase))")
        check(argon2_parameters_valid(x["m"], x["t"], x["p"]), True, name + ": parameters valid")
        check(argon2id(bytes.fromhex(x["input"]), bytes.fromhex(x["salt"]), x["m"], x["t"], x["p"]).hex(), x["output"], name)
        count += 1
    for x in v["argon2idParametersInvalid"]:
        check(argon2_parameters_valid(x["m"], x["t"], x["p"]), False, "argon2id parameters " + x["name"])
        count += 1
    for x in v["hkdf"]:
        prk = hkdf_extract(x["hash"], bytes.fromhex(x["salt"]), bytes.fromhex(x["ikm"]))
        check(prk.hex(), x["prk"], "hkdf " + x["name"] + ": PRK")
        okm = hkdf_expand(x["hash"], prk, bytes.fromhex(x["info"]), x["length"])
        if "okm" in x:
            check(okm.hex(), x["okm"], "hkdf " + x["name"])
        else:
            check(hashlib.sha512(okm).hexdigest(), x["okmSha512"], "hkdf " + x["name"])
        count += 1
    rfc5869 = {"RFC 5869 A.1 (SHA-256, basic)":
               "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
               "RFC 5869 A.3 (SHA-256, empty salt and info)":
               "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"}
    for name, okm in rfc5869.items():
        check(next(x["okm"] for x in v["hkdf"] if x["name"] == name), okm, "hkdf " + name + " (value of the RFC)")
    for x in v["hkdfInvalid"]:
        try:
            hkdf_expand(x["hash"], bytes.fromhex(x["prk"]), bytes.fromhex(x["info"]), x["length"])
            FAILURES.append("hkdf " + x["name"] + ": not refused")
        except ValueError:
            pass
        count += 1
    for x in v["scrypt"]:
        out = hashlib.scrypt(bytes.fromhex(x["passphrase"]), salt=bytes.fromhex(x["salt"]), n=1 << x["logN"], r=x["r"],
                             p=x["p"], maxmem=256 * 1024 * 1024, dklen=x["length"])
        check(out.hex(), x["output"], "scrypt " + x["name"])
        count += 1
    check(v["scrypt"][0]["output"], "7023bdcb3afd7348461c06cd81fd38ebfda8fbba904f8e3ea9b543f6545da1f2"
          "d5432955613f0fcf62d49705242a9af9e61e85dc0d651e40dfcf017b45575887", "scrypt RFC 7914 (value of the RFC)")

    argon_cache = {}
    for x in v["tokens"]:
        name = "token " + x["name"]
        salt, seed = bytes.fromhex(x["salt"]), bytes.fromhex(x["seed"])
        body = token_body(x["m"], x["t"], x["p"], salt, seed, x["length"], x["classes"])
        check(alphabet(x["classes"]), x["alphabet"], name + ": alphabet")
        check(body.hex(), x["body"], name + ": body")
        check(token_text(body), x["text"], name + ": text")
        decoded = token_decode(x["text"])
        check((decoded["salt"], decoded["seed"], decoded["length"]), (salt, seed, x["length"]), name + ": decoded")
        info = PASSWORD_LABEL + body
        check(info.hex(), x["info"], name + ": info")
        if x["keySource"] == "master":
            cache_key = (x["master"], x["salt"], x["m"], x["t"], x["p"])
            if cache_key not in argon_cache:
                argon_cache[cache_key] = argon2id(nfc_utf8(x["master"]), salt, x["m"], x["t"], x["p"])
            check(argon_cache[cache_key].hex(), x["key"], name + ": K = Argon2id(master, salt)")
        else:
            check(x["keySource"], "dataKey", name + ": key source")
        pw, consumed, candidates = password(bytes.fromhex(x["key"]), info, x["length"], x["classes"])
        check(pw, x["password"], name + ": password")
        check(consumed, x["bytesConsumed"], name + ": bytes consumed")
        check(candidates, x["candidates"], name + ": candidates")
        count += 1
    check(any(x["candidates"] > 1 for x in v["tokens"]), True, "a token vector discards a candidate")
    for x in v["tokenTexts"]:
        try:
            d = token_decode(x["text"])
            check(token_text(token_body(d["m"], d["t"], d["p"], d["salt"], d["seed"], d["length"], d["classes"])),
                  x["canonical"], "token text " + x["name"])
        except TokenError as e:
            FAILURES.append("token text {}: refused ({})".format(x["name"], e.problem))
        count += 1
    for x in v["tokensInvalid"]:
        try:
            token_decode(x["text"])
            FAILURES.append("invalid token {}: accepted".format(x["name"]))
        except TokenError as e:
            check(e.problem, x["problem"], "invalid token " + x["name"])
        count += 1

    for x in v["age"]:
        name = "age " + x["name"]
        passphrase = x["passphrase"].encode("utf-8")  # as typed: age does not normalise
        check(passphrase.hex(), x["passphraseUtf8"], name + ": passphrase bytes")
        plaintext = (bytes.fromhex(x["plaintext"]) if "plaintext" in x
                     else generated(x["plaintextGenerated"]["seed"], x["plaintextGenerated"]["length"]))
        salt = bytes.fromhex(x["salt"])
        check(age_wrap_key(passphrase, salt, x["logN"]).hex(), x["wrapKey"], name + ": wrap key")
        file = age_encrypt(plaintext, passphrase, x["logN"], bytes.fromhex(x["fileKey"]), salt, bytes.fromhex(x["nonce"]))
        check(len(file), x["fileLength"], name + ": length")
        check(hashlib.sha256(file).hexdigest(), x["fileSha256"], name + ": file")
        if "file" in x:
            check(file.hex(), x["file"], name + ": file bytes")
        header = x["header"].encode("ascii")
        check(file[:len(header)], header, name + ": header")
        try:
            check(age_decrypt(file, passphrase) == plaintext, True, name + ": decrypts")
        except AgeError as e:
            FAILURES.append("{}: refused ({})".format(name, e.reason))
        count += 1
    for x in v["ageInvalid"]:
        try:
            age_decrypt(bytes.fromhex(x["file"]), bytes.fromhex(x["passphraseUtf8"]))
            FAILURES.append("invalid age file {}: accepted".format(x["name"]))
        except AgeError as e:
            check(e.reason, x["reason"], "invalid age file " + x["name"])
        count += 1
    return count


# ---------------------------------------------------------------------------- format6-vectors.json: Argon2id

def check_format6_argon2id(v):
    count, outputs = 0, set()
    for x in v["argon2id"]:
        check(nfc_utf8(x["passphrase"]).hex(), x["passphraseUtf8"], "format 6 argon2id input")
        out = argon2id(bytes.fromhex(x["passphraseUtf8"]), bytes.fromhex(x["salt"]), x["m"], x["t"], x["p"],
                       ad=x["x"].encode("ascii"))
        check(out.hex(), x["output"], "format 6 argon2id " + x["passphrase"])
        outputs.add(out.hex())
        count += 1
    for x in v["masterKey"]:  # the KEKs of the master key vectors are those Argon2id outputs
        check(x["kek"] in outputs, True, "format 6 master KEK is an Argon2id output of the vectors")
        count += 1
    for x in v["recoverySlot"]:  # Argon2id of the 32 raw bytes of the secret, not of the text
        out = argon2id(bytes.fromhex(x["secret"]), bytes.fromhex(x["salt"]), x["m"], x["t"], x["p"])
        check(out.hex(), x["stretched"], "format 6 recovery slot: Argon2id of the secret")
        count += 1
    return count


# ---------------------------------------------------------------------------- bridge-vectors.json: cryptography

def bridge_nonce(direction, sequence):
    if direction not in (1, 2) or not 1 <= sequence < 1 << 40:
        raise ValueError("nonce out of range")
    return bytes([direction]) + sequence.to_bytes(11, "big")


def bridge_frame(frame):
    if len(frame) < 10 or frame[0] != 0:
        raise ValueError("frame")
    n = struct.unpack(">I", frame[1:5])[0]
    if not 1 <= n <= 16 or len(frame) < 9 + n:
        raise ValueError("what")
    what = frame[5:5 + n]
    if any(b < 0x21 or b > 0x7e for b in what):
        raise ValueError("what")
    m = struct.unpack(">I", frame[5 + n:9 + n])[0]
    if len(frame) != 9 + n + m:
        raise ValueError("value")
    return what.decode("ascii"), frame[9 + n:]


def check_bridge(v):
    count = 0
    for x in v["keys"]:
        k_p, n_e, n_a = (bytes.fromhex(x[k]) for k in ("pairingKey", "extensionNonce", "appNonce"))
        i, o = x["instance"].encode("ascii"), x["caller"].encode("ascii")
        salt = n_e + n_a
        hello_info = b"hatchlock/bridge/v1/hello\0" + i + b"\0" + o
        session_info = b"hatchlock/bridge/v1/session\0" + i + b"\0" + o
        transcript = b"hello\0" + i + b"\0" + o + b"\0" + x["pairingId"].encode("ascii") + n_e + n_a
        check(salt.hex(), x["salt"], "bridge keys salt")
        check(hello_info.hex(), x["helloInfo"], "bridge hello info")
        check(session_info.hex(), x["sessionInfo"], "bridge session info")
        check(transcript.hex(), x["transcript"], "bridge transcript")
        prk = hkdf_extract("sha256", salt, k_p)
        k_h = hkdf_expand("sha256", prk, hello_info, 32)
        check(k_h.hex(), x["helloKey"], "bridge K_h " + x["name"])
        check(hkdf_expand("sha256", prk, session_info, 32).hex(), x["sessionKey"], "bridge K_enc " + x["name"])
        check(hmac.new(k_h, transcript, hashlib.sha256).hexdigest(), x["mac"], "bridge hello MAC " + x["name"])
        count += 1
    for x in v["nonces"]:
        check(bridge_nonce(x["direction"], x["sequence"]).hex(), x["nonce"], "bridge nonce")
        count += 1
    for x in v["invalidNonces"]:
        try:
            bridge_nonce(x["direction"], x["sequence"])
            FAILURES.append("bridge invalid nonce {}: accepted".format(x["name"]))
        except ValueError:
            pass
        count += 1
    for x in v["sealed"]:
        key, nonce = bytes.fromhex(x["key"]), bridge_nonce(x["direction"], x["sequence"])
        check(nonce.hex(), x["nonce"], "bridge sealed nonce " + x["name"])
        sealed = AESGCM(key).encrypt(nonce, bytes.fromhex(x["plaintext"]), None)
        check(sealed.hex(), x["sealed"], "bridge sealed " + x["name"])
        check(json.loads(x["envelope"]), {"s": x["sequence"], "c": base64.b64encode(sealed).decode("ascii")},
              "bridge envelope " + x["name"])
        count += 1
    for x in v["rejected"]:
        try:
            AESGCM(bytes.fromhex(x["key"])).decrypt(bridge_nonce(x["direction"], x["sequence"]),
                                                    bytes.fromhex(x["sealed"]), None)
            FAILURES.append("bridge rejected {}: opened".format(x["name"]))
        except (InvalidTag, ValueError):
            pass
        count += 1
    for x in v["frames"]:
        what = x["what"].encode("ascii")
        value = bytes.fromhex(x["value"])
        frame = b"\0" + struct.pack(">I", len(what)) + what + struct.pack(">I", len(value)) + value
        check(frame.hex(), x["frame"], "bridge frame " + x["name"])
        check(bridge_frame(frame), (x["what"], value), "bridge frame parsed " + x["name"])
        count += 1
    for x in v["malformedFrames"]:
        try:
            bridge_frame(bytes.fromhex(x["frame"]))
            FAILURES.append("bridge malformed frame {}: accepted".format(x["name"]))
        except ValueError:
            pass
        count += 1
    for x in v["pairingKeys"]:
        key = x["key"]
        ok = re.fullmatch(r"[A-Za-z0-9+/]{43}=", key) is not None
        check(ok and base64.b64decode(key).hex(), x["bytes"], "bridge pairing key " + x["name"])
        count += 1
    for x in v["invalidPairingKeys"]:
        key = x["key"]
        ok = re.fullmatch(r"[A-Za-z0-9+/]{43}=", key) is not None and len(base64.b64decode(key)) == 32
        check(ok, False, "bridge invalid pairing key " + x["name"])
        count += 1
    return count


# ---------------------------------------------------------------------------- rekey-vectors.json (format 7, 6, 7, 15, 16, 19)

RECORD_LABEL = b"seed-perm-pw-mgr/v1/vault/record\0"
KEYSTREAM_LABEL = b"seed-perm-pw-mgr/v1/vault/keystream"


def record_seal(key, aad, plaintext, nonce):
    k = hkdf_expand("sha512", key, RECORD_LABEL + nonce, 128)
    stream = hkdf_expand("sha512", k[:64], KEYSTREAM_LABEL, len(plaintext)) if plaintext else b""
    ciphertext = bytes(a ^ b for a, b in zip(plaintext, stream))
    tag = hmac.new(k[64:], b"\x01" + struct.pack(">H", len(aad)) + aad + nonce + ciphertext, hashlib.sha512).digest()
    return b"\x01" + nonce + ciphertext + tag


def record_open(key, aad, record):
    """The plaintext, or None if the tag does not verify (format 7, section 7)."""
    if len(record) < 97 or record[0] != 1:
        return None
    nonce, ciphertext, tag = record[1:33], record[33:-64], record[-64:]
    k = hkdf_expand("sha512", key, RECORD_LABEL + nonce, 128)
    expected = hmac.new(k[64:], b"\x01" + struct.pack(">H", len(aad)) + aad + nonce + ciphertext, hashlib.sha512).digest()
    if not hmac.compare_digest(expected, tag):
        return None
    stream = hkdf_expand("sha512", k[:64], KEYSTREAM_LABEL, len(ciphertext)) if ciphertext else b""
    return bytes(a ^ b for a, b in zip(ciphertext, stream))


def record_key(data_key):
    return hkdf_expand("sha512", data_key, b"seed-perm-pw-mgr/v1/vault/record-key", 64)


def keyring_entries(plaintext):
    """salt (32) || m (4) || t (1) || p (1) || key (64), section 15."""
    if len(plaintext) % 102:
        raise ValueError("keyring length")
    return [(plaintext[i:i + 32], struct.unpack(">IBB", plaintext[i + 32:i + 38]), plaintext[i + 38:i + 102])
            for i in range(0, len(plaintext), 102)]


def check_rekey(v, f7, format7):
    count = 0
    former, new = v["former"], v["new"]
    former_dk, new_dk = bytes.fromhex(former["dataKey"]), bytes.fromhex(new["dataKey"])
    former_rk, new_rk = record_key(former_dk), record_key(new_dk)
    check(former_dk.hex(), f7["recordKey"]["dk"], "re-key: the former vault is the one of format7-vectors.json")
    check(former_rk.hex(), former["recordKey"], "re-key: former RK")
    check(new_rk.hex(), new["recordKey"], "re-key: new RK")
    kdf = struct.pack(">IBB", former["m"], former["t"], former["p"])
    check(hashlib.sha512(bytes.fromhex(new["tokenSalt"]) + kdf).hexdigest(), new["tokenHeaderDigest"],
          "re-key: manifest digest of the new token salt and parameters")
    count += 1

    k = v["keyring"]
    former_keys = record_open(former_rk, b"vault-keyring", bytes.fromhex(k["formerRecord"]))
    check(former_keys and former_keys.hex(), k["formerPlaintext"], "re-key: former keyring opens under RK")
    check(record_seal(former_rk, b"vault-keyring", former_keys or b"", bytes.fromhex(k["formerNonce"])).hex(),
          k["formerRecord"], "re-key: former keyring record")
    former_salt = bytes.fromhex(former["tokenSalt"])
    former_id = (former_salt, (former["m"], former["t"], former["p"]))
    # needed after the re-key (section 15): the key of every token that does not use DK' (here the tokens whose key
    # comes from the keyring) and the former DK, under the former token salt and the vault's parameters
    needed = {former_id}
    for t in v["tokens"]:
        if t["keyFrom"] == "keyring":
            d = token_decode(t["text"])
            needed.add((d["salt"], (d["m"], d["t"], d["p"])))
    old_entries = keyring_entries(former_keys or b"")
    kept = [e for e in old_entries if (e[0], e[1]) in needed]  # retained in their order
    check(len(kept) < len(old_entries), True, "re-key: a key no token needs is dropped")
    new_keys = b"".join(s + struct.pack(">IBB", *p) + key for s, p, key in kept)
    if not any((e[0], e[1]) == former_id for e in kept):
        new_keys += former_salt + kdf + former_dk  # then appended
    check(new_keys.hex(), k["newPlaintext"], "re-key: new keyring plaintext")
    check(record_seal(new_rk, b"vault-keyring", new_keys, bytes.fromhex(k["newNonce"])).hex(), k["newRecord"],
          "re-key: new keyring record")
    check(record_open(former_rk, b"vault-keyring", bytes.fromhex(k["newRecord"])), None,
          "re-key: the new keyring does not open under the former RK")
    count += 1

    st = v["state"]
    state = json.loads(st["json"])
    check(state, {"rotation": {"since": st["since"], "entries": []}}, "re-key: state with rotation")
    format7.read_state(st["json"].encode("utf-8"))
    check(record_seal(new_rk, st["aad"].encode("ascii"), st["json"].encode("utf-8"), bytes.fromhex(st["nonce"])).hex(),
          st["record"], "re-key: state record")
    count += 1

    for r in v["resealed"]:
        what = "re-key: " + r["what"]
        aad, plaintext = r["aad"].encode("ascii"), bytes.fromhex(r["plaintext"])
        check(record_open(former_rk, aad, bytes.fromhex(r["formerRecord"])), plaintext, what + ": opens under RK")
        check(record_seal(former_rk, aad, plaintext, bytes.fromhex(r["formerNonce"])).hex(), r["formerRecord"],
              what + ": former record")
        new_record = record_seal(new_rk, aad, plaintext, bytes.fromhex(r["newNonce"]))
        check(new_record.hex(), r["newRecord"], what + ": sealed anew under RK'")
        check(record_open(former_rk, aad, new_record), None, what + ": not under the former RK")
        check(record_open(new_rk, aad, bytes.fromhex(r["formerRecord"])), None, what + ": former record not under RK'")
        count += 1

    ring = {(s, p): key for s, p, key in keyring_entries(new_keys)}
    for t in v["tokens"]:
        d = token_decode(t["text"])
        found = ring.get((d["salt"], (d["m"], d["t"], d["p"])))
        if t["keyFrom"] == "keyring":
            check(found is not None, True, "re-key token " + t["name"] + ": key in the keyring")
            key = found or b""
        else:
            check((t["keyFrom"], found), ("newDataKey", None), "re-key token " + t["name"] + ": no keyring key")
            key = new_dk
        body = token_body(d["m"], d["t"], d["p"], d["salt"], d["seed"], d["length"], d["classes"])
        check(password(key, PASSWORD_LABEL + body, d["length"], d["classes"])[0], t["password"],
              "re-key token " + t["name"])
        count += 1

    done = v["rotationDone"]
    entry = format7.read_entry(done["json"])
    checked = json.loads(done["json"])
    resealed_entry = next(r for r in v["resealed"] if r["table"] == "entries")
    before = json.loads(bytes.fromhex(resealed_entry["plaintext"]))
    check(done["entryId"], resealed_entry["aad"], "re-key: checked-off entry id")
    at = checked["ext"]["rotationDone"]["at"]

    def when(text):  # (second, nanosecond): fromisoformat of Python 3.10 does not take 9 fraction digits
        canonical = format7.instant(text, "an instant")
        return (datetime.datetime.strptime(canonical[:19], "%Y-%m-%dT%H:%M:%S"),
                int(canonical[20:-1].ljust(9, "0")) if canonical[19] == "." else 0)

    check(when(at) >= when(st["since"]), True, "re-key: rotationDone at or after since")
    check(checked["rev"], before["rev"] + 1, "re-key: checking off adds 1 to rev")
    check(checked["updated"], at, "re-key: updated is the time of the check mark")
    rest = {k: x for k, x in checked.items() if k not in ("rev", "updated")}
    rest["ext"] = {k: x for k, x in checked["ext"].items() if k != "rotationDone"}
    check(rest, {k: x for k, x in before.items() if k not in ("rev", "updated")},
          "re-key: the checked-off entry is the re-sealed one apart from rotationDone, rev and updated")
    check(record_seal(new_rk, done["entryId"].encode("ascii"), done["json"].encode("utf-8"),
                      bytes.fromhex(done["nonce"])).hex(), done["record"], "re-key: checked-off entry record")
    count += 1
    return count


# ---------------------------------------------------------------------------- device slot (concept device-slot)

DEVICE_IKM_LABEL = b"seed-perm-pw-mgr/v1/device/se-hybrid\0"
DEVICE_KEY_LABEL = b"seed-perm-pw-mgr/v1/device/key"
DEVICE_SLOT_LABEL = b"seed-perm-pw-mgr/v1/vault/slot/device"
DEVICE_BINDING_LABEL = b"seed-perm-pw-mgr/v1/device/record-binding\0"
P256_P = 2 ** 256 - 2 ** 224 + 2 ** 192 + 2 ** 96 - 1
P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B


def device_point(encoded):
    """The validating decoder of concept 4.4: 65 bytes, 04, coordinates below p, on the curve; else ValueError."""
    if len(encoded) != 65 or encoded[0] != 4:
        raise ValueError("not an uncompressed point")
    x, y = int.from_bytes(encoded[1:33], "big"), int.from_bytes(encoded[33:], "big")
    if x >= P256_P or y >= P256_P or (y * y - (x ** 3 - 3 * x + P256_B)) % P256_P:
        raise ValueError("not on P-256")
    return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), encoded)


def device_public(scalar):
    key = ec.derive_private_key(int.from_bytes(scalar, "big"), ec.SECP256R1())
    return key, key.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)


def device_ecdh(private_key, point):
    secret = private_key.exchange(ec.ECDH(), device_point(point))
    if len(secret) != 32 or secret == bytes(32):
        raise ValueError("an all-zero shared secret is refused")
    return secret


def device_key(slot_id, ss_ec, ss_kem, q_e, q_se, ct, ek_se):
    ikm = DEVICE_IKM_LABEL + ss_kem + ss_ec + ct + q_e + q_se + ek_se
    return hkdf_expand("sha512", hkdf_extract("sha512", slot_id, ikm), DEVICE_KEY_LABEL, 32)


def device_record_problem(file_name, record, own_platform):
    """The reader rules of concept 5.2, in the order checked; None if the record is accepted."""
    fixed = 4 + 3 + 16 + 32 + 65 + 1184 + 65 + 1088
    if len(record) < 7 or record[:4] != b"HLDV":
        return "magic"
    if record[4] != 1:
        return "version"
    if record[5] != own_platform:
        return "platform"
    if record[6] not in (1, 2):
        return "accessPolicy"
    if len(record) < fixed + 2:
        return "length"
    length_e = struct.unpack(">H", record[fixed:fixed + 2])[0]
    if not 1 <= length_e <= 4096:
        return "blobLength"
    at_k = fixed + 2 + length_e
    if len(record) < at_k + 2:
        return "length"
    length_k = struct.unpack(">H", record[at_k:at_k + 2])[0]
    if not 1 <= length_k <= 4096:
        return "blobLength"
    if len(record) != at_k + 2 + length_k + 32:
        return "length"
    if hashlib.sha256(record[:-32]).digest() != record[-32:]:
        return "checksum"
    if file_name != record[7:23].hex() + ".hdev":
        return "fileName"
    return None


def check_device(v):
    count = 0
    h = bytes.fromhex
    inputs = v["inputs"]
    slot_id, data_key, platform = h(inputs["slotId"]), h(inputs["dataKey"]), inputs["platform"]
    d_e, q_se = device_public(h(inputs["dE"]))
    check(q_se.hex(), v["secureEnclave"]["qSe"], "device: Q_se")
    kem_key = mlkem.MLKEM768PrivateKey.from_seed_bytes(h(inputs["mlkemSeed"]))
    ek_se = kem_key.public_key().public_bytes_raw()
    check(ek_se.hex(), v["secureEnclave"]["ekSe"], "device: ek_se from the seed d || z")
    enrollment = v["enrollment"]
    e, q_e = device_public(h(inputs["e"]))
    check(q_e.hex(), enrollment["qE"], "device: Q_e")
    ss_ec = device_ecdh(e, q_se)
    check(ss_ec.hex(), enrollment["ssEc"], "device: ss_ec = x(e * Q_se)")
    check(device_ecdh(d_e, q_e).hex(), enrollment["ssEc"], "device: ss_ec = x(d_E * Q_e)")
    ct = h(enrollment["ct"])
    ss_kem = kem_key.decapsulate(ct)
    check(ss_kem.hex(), enrollment["ssKem"], "device: ss_kem = Decaps(ct)")
    rejection = v["mlkemRejection"]
    changed = bytearray(ct)
    changed[rejection["byte"]] ^= 1 << rejection["bit"]
    check(bytes(changed).hex(), rejection["ct"], "device: the changed ciphertext")
    z = h(inputs["mlkemSeed"])[32:]
    check(hashlib.shake_256(z + bytes(changed)).hexdigest(32), rejection["ssKem"], "device: implicit rejection SHAKE256(z || ct')")
    check(kem_key.decapsulate(bytes(changed)).hex(), rejection["ssKem"], "device: Decaps(ct') rejects implicitly")
    count += 6
    ikm = DEVICE_IKM_LABEL + ss_kem + ss_ec + ct + q_e + q_se + ek_se
    check(ikm.hex(), v["ikm"], "device: ikm")
    check(hashlib.sha512(ikm).hexdigest(), v["ikmSha512"], "device: SHA-512(ikm)")
    dkey = device_key(slot_id, ss_ec, ss_kem, q_e, q_se, ct, ek_se)
    check(dkey.hex(), v["deviceKey"], "device: device key")
    count += 2

    slot = v["slot"]
    params = bytes([1, platform])
    check(params.hex(), slot["params"], "device: params")
    aad = b"vault-slot/device/" + slot_id.hex().encode() + b"/" + hashlib.sha512(params).hexdigest().encode()
    check(aad.decode(), slot["aad"], "device: aad")
    sk = hkdf_expand("sha512", hkdf_extract("sha512", slot_id, dkey), DEVICE_SLOT_LABEL, 64)
    check(sk.hex(), slot["slotKey"], "device: SK_D")
    wrapped = record_seal(sk, aad, data_key, h(inputs["wrapNonce"]))
    check(wrapped.hex(), slot["wrapped"], "device: wrapped")
    check(record_open(sk, aad, wrapped), data_key, "device: the wrap opens to DK")
    rk = record_key(data_key)
    check(rk.hex(), slot["recordKey"], "device: RK")
    meta_aad = b"vault-slot-meta/" + slot_id.hex().encode()
    check(meta_aad.decode(), slot["metaAad"], "device: meta aad")
    check(record_seal(rk, meta_aad, slot["metaJson"].encode(), h(inputs["metaNonce"])).hex(), slot["meta"], "device: meta")
    meta = json.loads(slot["metaJson"])
    check((meta["protection"], meta["model"], meta["construction"]), ("biometry", "iPhone", "se-hybrid-1"), "device: meta keys")
    count += 4

    binding = v["binding"]
    bound = hmac.new(rk, DEVICE_BINDING_LABEL + slot_id, hashlib.sha512).digest()[:32]
    check(bound.hex(), binding["binding"], "device: record binding")
    other = hmac.new(h(binding["otherRecordKey"]), DEVICE_BINDING_LABEL + slot_id, hashlib.sha512).digest()[:32]
    check(other.hex(), binding["otherBinding"], "device: binding under another RK")
    check(other != bound, True, "device: another RK gives another binding")
    record = v["record"]
    blob_e, blob_k = h(record["blobE"]), h(record["blobK"])
    body = (b"HLDV" + bytes([1, platform, record["accessPolicy"]]) + slot_id + bound + q_se + ek_se + q_e + ct
            + struct.pack(">H", len(blob_e)) + blob_e + struct.pack(">H", len(blob_k)) + blob_k)
    whole = body + hashlib.sha256(body).digest()
    check(whole.hex(), record["record"], "device: enrollment record")
    check(hashlib.sha256(body).hexdigest(), record["checksum"], "device: record checksum")
    check(record["fileName"], slot_id.hex() + ".hdev", "device: record file name")
    check(device_record_problem(record["fileName"], whole, platform), None, "device: the record is accepted")
    count += 3

    for point in v["pointsInvalid"]:
        try:
            device_point(h(point["point"]))
            FAILURES.append("device: accepted the invalid point " + point["name"])
        except ValueError:
            pass
        count += 1
    fields = {"slotId": slot_id, "qE": q_e, "qSe": q_se, "ct": ct, "ekSe": ek_se}
    for flip in v["bitFlips"]:
        changed = dict(fields)
        value = bytearray(changed[flip["field"]])
        value[flip["byte"]] ^= 1 << flip["bit"]
        changed[flip["field"]] = bytes(value)
        key = device_key(changed["slotId"], ss_ec, ss_kem, changed["qE"], changed["qSe"], changed["ct"], changed["ekSe"])
        check(key.hex(), flip["deviceKey"], "device: one bit of " + flip["field"])
        check(key != dkey, True, "device: one bit of " + flip["field"] + " changes the device key")
        count += 1
    for bad in v["recordsInvalid"]:
        check(device_record_problem(bad["fileName"], h(bad["record"]), platform), bad["problem"], "device: " + bad["name"])
        count += 1
    return count


def main():
    folder = sys.argv[1] if len(sys.argv) > 1 else os.path.dirname(os.path.abspath(__file__))

    def load(name):
        with open(os.path.join(folder, name), encoding="utf-8") as f:
            return json.load(f)

    sys.dont_write_bytecode = True  # no __pycache__ next to the vectors
    spec = importlib.util.spec_from_file_location("check_format7_vectors", os.path.join(folder, "check_format7_vectors.py"))
    format7 = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(format7)
    counts = [("crypto-vectors.json", check_crypto(load("crypto-vectors.json"))),
              ("rekey-vectors.json", check_rekey(load("rekey-vectors.json"), load("format7-vectors.json"), format7)),
              ("format6-vectors.json (Argon2id)", check_format6_argon2id(load("format6-vectors.json"))),
              ("bridge-vectors.json (cryptography)", check_bridge(load("bridge-vectors.json"))),
              ("device-vectors.json", check_device(load("device-vectors.json")))]
    if FAILURES:
        for failure in FAILURES:
            print("MISMATCH " + failure)
        sys.exit(1)
    for name, count in counts:
        print("{}: {} vectors match".format(name, count))


if __name__ == "__main__":
    main()
