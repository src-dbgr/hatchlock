#!/usr/bin/env python3
"""Recomputes the known-answer vectors of vault format 7 (format7-vectors.json) independently
of the Java code, from docs/vault-format-7.md, with Python's standard library only (hashlib,
hmac, json, base64, struct). Format 7 uses no Argon2id of its own, so everything is recomputed:
the record key and the record encryption (F6 section 7) of entries, secrets, tombstones,
attachment headers, chunks and the manifest with their associated data; the JSON reader rules of
section 8.1 (duplicate keys after unescaping, depth and number literals of undefined values,
unpaired surrogates, trailing data) and the reader rules of entries (section 9), tombstones (13.3),
attachment headers (14.2) and state records (16), each also on the invalid inputs, which must be
refused; the canonical form (8.4) with the escaping of F6 section 8 and number literals kept as
written; the byte count and the byte limit (9.9); attachment content, chunking and digest (14);
the manifest (18.1); TOTP (RFC 6238 with HMAC-SHA-1, -256 and -512), base32 keys (11.2), the
normalisation of input URIs and the reader rules of a stored one (11.1); and the update of
format 6 entries and state records (section 20, steps 2, 3 and 5).

Tokens (section 17) are checked for their prefix, length, checksum and version only; the bounds of
their Argon2id parameters and password policy are pinned by the Java tests.

Run from anywhere: python3 check_format7_vectors.py [path of format7-vectors.json]
Exit code 0 if every vector matches; it prints the number of checked vectors.
"""
import base64
import hashlib
import hmac
import json
import os
import re
import struct
import sys


# ---------------------------------------------------------------------------- record encryption (F6 section 7)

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


def sha512(data):
    return hashlib.sha512(data).digest()


RECORD_LIMIT = 16320


# ---------------------------------------------------------------------------- JSON (section 8)

class Invalid(Exception):
    pass


def require(condition, message):
    if not condition:
        raise Invalid(message)


class Num:
    """A JSON number kept as its literal text (8.1)."""

    def __init__(self, literal):
        self.literal = literal

    def __eq__(self, other):
        return isinstance(other, Num) and other.literal == self.literal

    def __repr__(self):
        return "Num(%s)" % self.literal


class Obj:
    """A JSON object with the order of its members; duplicate keys are refused when it is read."""

    def __init__(self, pairs):
        self.pairs = list(pairs)

    def keys(self):
        return [k for k, _ in self.pairs]

    def get(self, key, default=None):
        for k, v in self.pairs:
            if k == key:
                return v
        return default

    def __contains__(self, key):
        return any(k == key for k, _ in self.pairs)

    def set(self, key, value):
        """In place if present, else appended."""
        for i, (k, _) in enumerate(self.pairs):
            if k == key:
                self.pairs[i] = (key, value)
                return
        self.pairs.append((key, value))

    def __eq__(self, other):
        return isinstance(other, Obj) and other.pairs == self.pairs


def object_pairs(pairs):
    seen = set()
    for key, _ in pairs:
        require(key not in seen, "duplicate key " + repr(key))  # compared after unescaping
        seen.add(key)
    return Obj(pairs)


def reject_constant(name):
    raise Invalid("not JSON: " + name)


def no_surrogates(value):
    """Python decodes valid surrogate pairs to one code point; whatever surrogate is left is unpaired."""
    if isinstance(value, str):
        require(not any(0xD800 <= ord(c) <= 0xDFFF for c in value), "an unpaired surrogate")
    elif isinstance(value, Obj):
        for k, v in value.pairs:
            no_surrogates(k)
            no_surrogates(v)
    elif isinstance(value, list):
        for v in value:
            no_surrogates(v)
    elif isinstance(value, Num):
        require(len(value.literal) <= 100, "a number literal longer than 100 characters")


def parse(data):
    """One JSON text (8.1): UTF-8 without BOM, an object, nothing after it but JSON white space."""
    if isinstance(data, str):
        data = data.encode("utf-8", "surrogatepass")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise Invalid("not UTF-8")
    require(not text.startswith("﻿"), "a byte order mark")
    try:
        value = json.loads(text, object_pairs_hook=object_pairs, parse_int=Num, parse_float=Num,
                           parse_constant=reject_constant)
    except ValueError as e:
        raise Invalid("not JSON: %s" % e)
    require(isinstance(value, Obj), "not an object")
    no_surrogates(value)
    return value


def depth(value):
    if isinstance(value, Obj):
        return 1 + max([depth(v) for _, v in value.pairs], default=0)
    if isinstance(value, list):
        return 1 + max([depth(v) for v in value], default=0)
    return 0


def undefined(value):
    """An undefined value (8.1): no array or object deeper than 32, counting the value itself as 1."""
    require(depth(value) <= 32, "nested deeper than 32")


def cstring(text):
    """A string in the canonical form (8.4): the escaping of F6 section 8, upper-case hex digits."""
    out = bytearray(b'"')
    short = {'"': b'\\"', "\\": b"\\\\", "\b": b"\\b", "\f": b"\\f", "\n": b"\\n", "\r": b"\\r", "\t": b"\\t"}
    for c in text:
        cp = ord(c)
        if c in short:
            out += short[c]
        elif cp < 0x20:
            out += b"\\u%04X" % cp
        elif cp > 0xFFFF:
            cp -= 0x10000
            out += b"\\u%04X\\u%04X" % (0xD800 + (cp >> 10), 0xDC00 + (cp & 0x3FF))
        else:
            out += c.encode("utf-8")
    return bytes(out + b'"')


def canonical(value):
    if isinstance(value, Obj):
        return b"{" + b",".join(cstring(k) + b":" + canonical(v) for k, v in value.pairs) + b"}"
    if isinstance(value, list):
        return b"[" + b",".join(canonical(v) for v in value) + b"]"
    if isinstance(value, str):
        return cstring(value)
    if isinstance(value, Num):
        return value.literal.encode("ascii")
    if value is True:
        return b"true"
    if value is False:
        return b"false"
    if value is None:
        return b"null"
    if isinstance(value, int):
        return str(value).encode("ascii")
    raise TypeError(value)


def units(text):
    """Length in UTF-16 code units (section 1)."""
    return len(text.encode("utf-16-le")) // 2


def control(c):
    return ord(c) <= 0x1F or 0x7F <= ord(c) <= 0x9F


UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")
INSTANT = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]{1,9}))?Z\Z")
DATE = re.compile(r"([0-9]{4})-([0-9]{2})(?:-([0-9]{2}))?\Z")
INTEGER = re.compile(r"(0|[1-9][0-9]*)\Z")


def leap(year):
    return year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)


def valid_day(year, month, day):
    days = [31, 29 if leap(year) else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    return 1 <= year <= 9999 and 1 <= month <= 12 and 1 <= day <= days[month - 1]


def instant(value, what):
    """An instant (8.2); returns its canonical text (0, 3, 6 or 9 fraction digits, as Java's Instant.toString)."""
    require(isinstance(value, str), what + " is not a string")
    m = INSTANT.match(value)
    require(m is not None, what + " is not an instant")
    y, mo, d, h, mi, s = (int(m.group(i)) for i in range(1, 7))
    require(valid_day(y, mo, d) and h <= 23 and mi <= 59 and s <= 59, what + " is out of range")
    nanos = int((m.group(7) or "").ljust(9, "0"))
    text = value[:19]
    if nanos == 0:
        return text + "Z"
    if nanos % 1000000 == 0:
        return text + ".%03d" % (nanos // 1000000) + "Z"
    if nanos % 1000 == 0:
        return text + ".%06d" % (nanos // 1000) + "Z"
    return text + ".%09d" % nanos + "Z"


def valid_date(value):
    if not isinstance(value, str):
        return False
    m = DATE.match(value)
    if m is None:
        return False
    year, month = int(m.group(1)), int(m.group(2))
    if m.group(3) is None:
        return 1 <= year <= 9999 and 1 <= month <= 12
    return valid_day(year, month, int(m.group(3)))


def integer(value, low, high, what):
    require(isinstance(value, Num) and INTEGER.match(value.literal), what + " is not an integer")
    number = int(value.literal)
    require(low <= number <= high, what + " is out of range")
    return number


def string(value, what):
    require(isinstance(value, str), what + " is not a string")
    return value


def boolean(value, what):
    require(value is True or value is False, what + " is not a boolean")
    return value


def an_id(value, what):
    require(isinstance(value, str) and UUID.match(value), what + " is not a canonical UUID")
    return value


def exact_keys(obj, required, optional=(), what="an object"):
    require(isinstance(obj, Obj), what + " is not an object")
    for key in required:
        require(key in obj, what + " lacks " + key)
    for key in obj.keys():
        require(key in required or key in optional, what + " has the unknown key " + key)


EXT_KEY = re.compile(r"[a-z][a-zA-Z0-9]{0,39}\Z")


def ext_and_crit(ext, crit):
    """8.3: ext an object of keys [a-z][a-zA-Z0-9]{0,39}, at most 32 deep; crit distinct keys of that ext."""
    require(isinstance(ext, Obj), "ext is not an object")
    for key in ext.keys():
        require(EXT_KEY.match(key), "a key of ext is invalid")
    undefined(ext)
    require(isinstance(crit, list), "crit is not an array")
    for name in crit:
        require(isinstance(name, str), "an item of crit is not a string")
        require(name in ext, "crit names a key that is not in ext")
    require(len(set(crit)) == len(crit), "crit names a key twice")


# ---------------------------------------------------------------------------- tokens (section 17)

def check_token(text):
    """The text form of section 17 exactly: "spm1:" and base64url without padding (no white space, unused bits zero)."""
    require(isinstance(text, str) and text.startswith("spm1:"), "a token has no prefix")
    body = text[5:]
    require(re.match(r"[A-Za-z0-9_-]{103}\Z", body) is not None, "a token is not 103 characters of base64url")
    raw = base64.urlsafe_b64decode(body + "=")
    require(base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=") == body, "a token is not in its text form")
    require(len(raw) == 77, "a token has the wrong length")
    require(hashlib.sha256(raw[:73]).digest()[:4] == raw[73:], "a token checksum does not match")
    require(raw[0] == 1, "a token of another version")


# ---------------------------------------------------------------------------- entries (section 9)

ENTRY_KEYS = ["kind", "title", "username", "urls", "token", "secret", "history", "notes", "fields", "attachments", "tags",
              "favorite", "expires", "reprompt", "trashed", "rev", "created", "updated", "ext", "crit"]
KINDS = {"login", "note", "card", "identity", "other"}
FIELD_REQUIRED = ["id", "kind", "label", "role", "ext", "crit"]
FIELD_KEYS = {"text": ["id", "kind", "label", "role", "value", "ext", "crit"],
              "hidden": ["id", "kind", "label", "role", "secret", "hint", "ext", "crit"],
              "totp": ["id", "kind", "label", "role", "secret", "ext", "crit"],
              "date": ["id", "kind", "label", "role", "value", "ext", "crit"]}
KIND = re.compile(r"[a-z][a-z0-9]{0,19}\Z")
ROLE = re.compile(r"[a-z]{1,15}\.[a-z]{1,24}\Z")
MAX_REV = 2 ** 53 - 1


def length(text, low, high, what):
    require(isinstance(text, str) and low <= units(text) <= high, what + " has the wrong length")


def nullable(value, check, what):
    return None if value is None else check(value, what)


def read_field(field):
    require(isinstance(field, Obj), "a field is not an object")
    kind = string(field.get("kind"), "the kind of a field")
    if kind in FIELD_KEYS:
        exact_keys(field, FIELD_KEYS[kind], what="a " + kind + " field")
    else:
        exact_keys(field, FIELD_REQUIRED, ["value", "secret", "secrets"], "a field of an unknown kind")
    require(KIND.match(kind), "the kind of a field is invalid")
    an_id(field.get("id"), "a field id")
    length(field.get("label"), 0, 100, "a label")
    role = string(field.get("role"), "a role")
    require(role == "" or ROLE.match(role), "a role is invalid")
    if kind == "text":
        length(field.get("value"), 0, 1000, "a text value")
    elif kind == "date":
        require(valid_date(field.get("value")), "a date value is invalid")
    elif kind == "hidden":
        an_id(field.get("secret"), "secret")
        length(field.get("hint"), 0, 4, "a hint")
    elif kind == "totp":
        an_id(field.get("secret"), "secret")
    else:
        if "value" in field:
            length(field.get("value"), 0, 4000, "the value of a field")
        if "secret" in field:
            an_id(field.get("secret"), "secret")
        if "secrets" in field:
            secrets = field.get("secrets")
            require(isinstance(secrets, list) and len(secrets) <= 8, "secrets is not an array of at most 8 ids")
            for s in secrets:
                an_id(s, "secrets")
    ext_and_crit(field.get("ext"), field.get("crit"))
    return field


def read_entry(data):
    """Every reader rule of sections 8 and 9 that the entry alone decides (not the byte limit)."""
    if isinstance(data, str):
        data = data.encode("utf-8", "surrogatepass")
    require(len(data) <= RECORD_LIMIT, "larger than the record limit")
    e = parse(data)
    exact_keys(e, ENTRY_KEYS, what="the entry")
    kind = string(e.get("kind"), "kind")
    require(KIND.match(kind), "the kind is invalid")
    length(e.get("title"), 1, 200, "the title")
    length(e.get("username"), 0, 200, "the username")
    if kind in KINDS and kind != "login":
        require(e.get("username") == "", "a username on a " + kind)
    urls = e.get("urls")
    require(isinstance(urls, list) and len(urls) <= 20, "urls")
    for url in urls:
        exact_keys(url, ["url"], ["ext", "crit"], "a URL object")
        length(url.get("url"), 1, 2000, "a URL")
        ext_and_crit(url.get("ext", Obj([])), url.get("crit", []))
    token = e.get("token")
    secret = e.get("secret")
    if token is not None:
        string(token, "token")
        check_token(token)
    nullable(secret, an_id, "secret")
    history = e.get("history")
    require(isinstance(history, list) and len(history) <= 5, "history")
    refs = [] if secret is None else [secret]
    for item in history:
        exact_keys(item, ["token", "secret"], what="a history item")
        t, s = item.get("token"), item.get("secret")
        require((t is None) != (s is None), "a history item needs exactly one of token and secret")
        if t is not None:
            check_token(string(t, "token"))
        if s is not None:
            refs.append(an_id(s, "secret"))
    if kind == "login":
        require((token is None) != (secret is None), "a login needs exactly one of token and secret")
    elif kind in KINDS:
        require(token is None and secret is None and history == [], "a " + kind + " has a password")
    length(e.get("notes"), 0, 4000, "the notes")
    fields = e.get("fields")
    require(isinstance(fields, list) and len(fields) <= 50, "fields")
    for field in fields:
        read_field(field)
        if "secret" in field:
            refs.append(field.get("secret"))
        refs.extend(field.get("secrets", []))
    require(len({f.get("id") for f in fields}) == len(fields), "two fields have the same id")
    attachments = e.get("attachments")
    require(isinstance(attachments, list) and len(attachments) <= 10, "attachments")
    for a in attachments:
        exact_keys(a, ["id"], what="an attachment reference")
        an_id(a.get("id"), "an attachment id")
    require(len({a.get("id") for a in attachments}) == len(attachments), "an attachment is referenced twice")
    tags = e.get("tags")
    require(isinstance(tags, list) and len(tags) <= 20, "tags")
    for tag in tags:
        length(tag, 1, 50, "a tag")
        require("," not in tag and not any(control(c) for c in tag), "a tag with a comma or control character")
    boolean(e.get("favorite"), "favorite")
    boolean(e.get("reprompt"), "reprompt")
    require(e.get("expires") is None or valid_date(e.get("expires")), "expires")
    nullable(e.get("trashed"), instant, "trashed")
    integer(e.get("rev"), 1, MAX_REV, "rev")
    instant(e.get("created"), "created")
    instant(e.get("updated"), "updated")
    ext_and_crit(e.get("ext"), e.get("crit"))
    require(len(set(refs)) == len(refs), "a secret is referenced twice")
    require(len(encode_entry(e)) <= RECORD_LIMIT, "the entry is larger than the record limit")
    return e


def canonical_field(field):
    kind = field.get("kind")
    keys = FIELD_KEYS.get(kind)
    if keys is None:  # unknown kind: the optional keys it has, in the order value, secret, secrets (12)
        keys = ["id", "kind", "label", "role"] + [k for k in ("value", "secret", "secrets") if k in field] + ["ext", "crit"]
    return Obj([(k, field.get(k)) for k in keys])


def entry_object(e, for_byte_count=False):
    """The entry in the order of 9.1, URL objects without empty ext and crit (9.4), instants as writers write them."""
    pairs = []
    for key in ENTRY_KEYS:
        value = e.get(key)
        if key == "urls":
            value = [Obj([(k, u.get(k)) for k in ("url", "ext", "crit")
                          if k == "url" or (k in u and u.get(k) not in (Obj([]), []))]) for u in value]
        elif key == "history":
            value = [] if for_byte_count else [Obj([("token", h.get("token")), ("secret", h.get("secret"))]) for h in value]
        elif key in ("token", "secret") and for_byte_count:
            value = None
        elif key == "fields":
            value = [canonical_field(f) for f in value]
        elif key == "attachments":
            value = [Obj([("id", a.get("id"))]) for a in value]
        elif key in ("created", "updated") or (key == "trashed" and value is not None):
            value = instant(value, key)
        pairs.append((key, value))
    return Obj(pairs)


def encode_entry(e):
    return canonical(entry_object(e))


def byte_count(e):
    """9.9: the canonical form with the top-level token and secret null and history []."""
    return len(canonical(entry_object(e, True)))


def read_only(e):
    """Section 12, rule 3: an unknown kind, or a non-empty crit anywhere (format 7 understands no key of ext)."""
    return (e.get("kind") not in KINDS or e.get("crit") != [] or any(u.get("crit", []) != [] for u in e.get("urls"))
            or any(f.get("crit") != [] for f in e.get("fields")))


def refused(function, *arguments):
    try:
        function(*arguments)
        return False
    except Invalid:
        return True


# ---------------------------------------------------------------------------- tombstones and attachments (13, 14)

def read_tombstone(text):
    t = parse(text)
    exact_keys(t, ["deleted", "rev", "ext"], what="a tombstone")
    deleted = instant(t.get("deleted"), "deleted")
    integer(t.get("rev"), 1, MAX_REV, "rev")
    ext_and_crit(t.get("ext"), [])
    return Obj([("deleted", deleted), ("rev", t.get("rev")), ("ext", t.get("ext"))])


CHUNK = 16000


def read_header(text):
    h = parse(text)
    exact_keys(h, ["name", "size", "chunks", "digest", "created", "ext"], what="an attachment header")
    name = string(h.get("name"), "name")
    require(1 <= units(name) <= 255 and name not in (".", ".."), "an invalid name")
    require(not any(control(c) or c in '/\\:"*?<>|' for c in name), "an invalid character in the name")
    size = integer(h.get("size"), 0, 1048576, "size")
    chunks = integer(h.get("chunks"), 0, 66, "chunks")
    require(chunks == (size + CHUNK - 1) // CHUNK, "chunks does not fit the size")
    require(isinstance(h.get("digest"), str) and re.match(r"[0-9a-f]{128}\Z", h.get("digest")), "digest")
    created = instant(h.get("created"), "created")
    ext_and_crit(h.get("ext"), [])
    return Obj([("name", name), ("size", h.get("size")), ("chunks", h.get("chunks")), ("digest", h.get("digest")),
                ("created", created), ("ext", h.get("ext"))])


def attachment_content(seed, size):
    """Section 21: SHA-512 in counter mode, block i = SHA-512(seed || uint32 i), truncated to the size."""
    out = bytearray()
    i = 0
    while len(out) < size:
        out += sha512(seed + struct.pack(">I", i))
        i += 1
    return bytes(out[:size])


# ---------------------------------------------------------------------------- manifest (18.1)

def manifest(v):
    m = v["tokenKdf"]
    digest = hashlib.sha512()
    digest.update(b"seed-perm-pw-mgr/v1/vault/manifest-7")
    digest.update(sha512(bytes.fromhex(v["tokenSalt"]) + struct.pack(">IBB", m["m"], m["t"], m["p"])))
    digest.update(sha512(bytes.fromhex(v["keyring"])))
    digest.update(sha512(bytes.fromhex(v["state"])))
    for s in sorted(v["slots"], key=lambda s: bytes.fromhex(s["id"])):
        digest.update(bytes.fromhex(s["id"]) + bytes([s["kind"]]) + sha512(bytes.fromhex(s["params"]))
                      + sha512(bytes.fromhex(s["wrapped"])) + sha512(bytes.fromhex(s["meta"])))
    for group in ("entries", "secrets", "tombstones", "attachments"):
        for record_id in sorted(v[group], key=lambda i: i.encode("ascii")):
            digest.update(record_id.encode("ascii") + sha512(bytes.fromhex(v[group][record_id])))
    for chunk_id in sorted(v["chunks"], key=lambda i: i.encode("ascii")):
        digest.update(chunk_id.encode("ascii"))
    return (struct.pack(">qIIIIII", v["generation"], len(v["entries"]), len(v["secrets"]), len(v["slots"]),
                        len(v["tombstones"]), len(v["attachments"]), len(v["chunks"])) + digest.digest())


# ---------------------------------------------------------------------------- one-time codes (section 11)

ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
HASHES = {"SHA1": hashlib.sha1, "SHA256": hashlib.sha256, "SHA512": hashlib.sha512}


class Refused(Exception):
    pass


def refuse(condition, message):
    if condition:
        raise Refused(message)


def key32(text):
    """11.2: 16 to 128 characters of the alphabet; the key is the first floor(5n/8) bytes; the rest must be zero."""
    refuse(not 16 <= len(text) <= 128, "length")
    bits = 0
    for c in text:
        refuse(c not in ALPHABET, "character")
        bits = (bits << 5) | ALPHABET.index(c)
    rest = 5 * len(text) % 8
    refuse(bits & ((1 << rest) - 1) != 0, "trailing bits")
    return (bits >> rest).to_bytes(5 * len(text) // 8, "big")


def code(key, algorithm, digits, s, period):
    """11.3 (RFC 6238 over RFC 4226)."""
    h = hmac.new(key, struct.pack(">Q", s // period), HASHES[algorithm]).digest()
    o = h[-1] & 0x0F
    binary = ((h[o] & 0x7F) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3]
    return str(binary % 10 ** digits).zfill(digits), period - s % period


HEXDIGITS = b"0123456789abcdefABCDEF"


def percent_decode(raw):
    """+ stays +; a % not followed by two hex digits refuses the URI."""
    out = bytearray()
    i = 0
    while i < len(raw):
        if raw[i:i + 1] == b"%":
            refuse(i + 2 >= len(raw) or raw[i + 1] not in HEXDIGITS or raw[i + 2] not in HEXDIGITS, "%")
            out.append(int(raw[i + 1:i + 3], 16))
            i += 3
        else:
            out.append(raw[i])
            i += 1
    return bytes(out)


def text_value(raw):
    """Label or issuer: percent-decoded, valid UTF-8 without control characters."""
    decoded = percent_decode(raw)
    try:
        text = decoded.decode("utf-8")
    except UnicodeDecodeError:
        raise Refused("utf-8")
    refuse(any(control(c) for c in text), "control character")
    return decoded


def pct(data):
    return "".join(chr(b) if chr(b) in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
                   else "%%%02X" % b for b in data)


def clean_key(raw):
    """Step 4: U+0020 and trailing = removed, a-z upper-cased; then 11.2."""
    text = raw.decode("latin-1").rstrip("= ").replace(" ", "")
    text = "".join(c.upper() if "a" <= c <= "z" else c for c in text)
    key32(text)
    return text


def build(label, key, issuer, algorithm, digits, period):
    uri = "otpauth://totp/" + pct(label) + "?secret=" + key
    if issuer:
        uri += "&issuer=" + pct(issuer)
    uri += "&algorithm=%s&digits=%d&period=%d" % (algorithm, digits, period)
    refuse(len(uri) > 2048, "too long")
    return uri


def normalise(text):
    """The writer rules of 11.1 on what a user typed, pasted or imported (a bare key gets an empty label)."""
    raw = text.encode("utf-8").strip(b" \t\n\x0b\x0c\r")
    refuse(raw == b"", "empty")
    if b":" not in raw:  # a bare key: every URI has a ':'
        return build(b"", clean_key(raw), None, "SHA1", 6, 30)
    refuse(b"#" in raw, "#")
    scheme, _, rest = raw.partition(b":")
    refuse(scheme.lower() != b"otpauth" or not rest.startswith(b"//"), "scheme")
    rest = rest[2:]
    end = min([i for i in (rest.find(b"/"), rest.find(b"?")) if i >= 0], default=len(rest))
    kind = rest[:end].lower()
    refuse(kind != b"totp", "type " + kind.decode("latin-1"))
    refuse(rest[end:end + 1] != b"/", "no /")
    rest = rest[end + 1:]
    label_raw, question, query = rest.partition(b"?")
    label = text_value(label_raw)
    values = {}
    if question:
        for pair in query.split(b"&"):
            refuse(b"=" not in pair, "not name=value")
            name, _, value = pair.partition(b"=")
            refuse(name == b"encoder", "encoder")
            if name in (b"secret", b"issuer", b"algorithm", b"digits", b"period"):
                refuse(name in values, "twice")
                values[name] = value
    refuse(b"secret" not in values, "no secret")
    key = clean_key(percent_decode(values[b"secret"]))
    issuer = text_value(values[b"issuer"]) if b"issuer" in values else None
    algorithm = percent_decode(values.get(b"algorithm", b"SHA1")).upper()
    refuse(algorithm not in (b"SHA1", b"SHA256", b"SHA512"), "algorithm")
    digits = percent_decode(values.get(b"digits", b"6"))
    refuse(digits not in (b"6", b"7", b"8"), "digits")
    period = percent_decode(values.get(b"period", b"30"))
    refuse(re.match(rb"[1-9][0-9]*\Z", period) is None or not 15 <= int(period) <= 300, "period")
    return build(label, key, issuer, algorithm.decode(), int(digits), int(period))


def read_uri(stored):
    """The reader rules of 11.1, only when a code is computed: an error for the field, never for the vault."""
    refuse(not stored.startswith("otpauth://totp/") or "?" not in stored[15:], "prefix or ?")
    query = stored[15:].split("?", 1)[1]
    values = {}
    for pair in query.split("&"):
        refuse("=" not in pair, "not name=value")
        name, _, value = pair.partition("=")
        if name in ("secret", "issuer", "algorithm", "digits", "period"):
            refuse(name in values, "twice")
            values[name] = value
    refuse("secret" not in values, "no secret")
    key = key32(values["secret"])
    algorithm = values.get("algorithm", "SHA1")
    refuse(algorithm not in HASHES, "algorithm")
    digits = values.get("digits", "6")
    refuse(digits not in ("6", "7", "8"), "digits")
    period = values.get("period", "30")
    refuse(re.match(r"[1-9][0-9]{0,2}\Z", period) is None or not 15 <= int(period) <= 300, "period")
    return key, algorithm, int(digits), int(period)


# ---------------------------------------------------------------------------- state records (section 16)

STATE_KNOWN = ["migratedFrom", "migratedAt", "recoveryCode", "preUpdateBackups", "rotation", "formatUpdates",
               "cardNumberHint"]


def read_state(text):
    s = parse(text)
    require(len(canonical(s)) <= RECORD_LIMIT, "larger than one record")
    for key, value in s.pairs:
        if key == "migratedFrom":
            integer(value, 2, 5, key)
        elif key == "migratedAt":
            instant(value, key)
        elif key == "recoveryCode":
            require(isinstance(value, Obj), key)
            if "requiredSince" in value:
                instant(value.get("requiredSince"), "requiredSince")
        elif key == "preUpdateBackups":
            require(isinstance(value, list), key)
            for item in value:
                require(isinstance(item, Obj), "an item")
                string(item.get("file"), "file")
                integer(item.get("fromFormat"), 0, 2 ** 31 - 1, "fromFormat")
                instant(item.get("created"), "created")
                for k, v in item.pairs:
                    if k not in ("file", "fromFormat", "created"):
                        undefined(v)
        elif key == "rotation":
            require(isinstance(value, Obj), key)
            if "since" in value:
                instant(value.get("since"), "since")
            require(isinstance(value.get("entries"), list), "entries")
            for i in value.get("entries"):
                an_id(i, "an entry id")
        elif key == "formatUpdates":
            require(isinstance(value, list), key)
            for item in value:
                require(isinstance(item, Obj), "an item")
                low = integer(item.get("from"), 2, 2 ** 31 - 1, "from")
                high = integer(item.get("to"), 2, 2 ** 31 - 1, "to")
                require(low < high, "from is not less than to")
                instant(item.get("at"), "at")
                for k, v in item.pairs:
                    if k not in ("from", "to", "at"):
                        undefined(v)
        elif key == "cardNumberHint":
            boolean(value, key)
        else:
            undefined(value)
    return s


def appended(state, key, item):
    items = list(state.get(key, []))
    items.append(item)
    state.set(key, items)


def format_updated(state, low, high, at, backup):
    if backup is not None:
        appended(state, "preUpdateBackups", Obj([("file", backup), ("fromFormat", Num(str(low))), ("created", at)]))
    appended(state, "formatUpdates", Obj([("from", Num(str(low))), ("to", Num(str(high))), ("at", at)]))


# ---------------------------------------------------------------------------- the update from format 6 (section 20)

# Java's String.strip(): the white space of section 1
WHITE = set(chr(c) for c in list(range(0x09, 0x0E)) + list(range(0x1C, 0x21)) + [0x1680] + list(range(0x2000, 0x2007))
            + list(range(0x2008, 0x200B)) + [0x2028, 0x2029, 0x205F, 0x3000])
WORST_TOKEN = "spm1:" + "A" * 103  # every token has 108 characters (77 bytes in base64url)


def strip(text):
    start, end = 0, len(text)
    while start < end and text[start] in WHITE:
        start += 1
    while end > start and text[end - 1] in WHITE:
        end -= 1
    return text[start:end]


def migrate(format6):
    """Step 2: the format 7 entry of a format 6 one (F6 section 8), before the notes rule of step 3."""
    six = json.loads(format6)
    url = strip(six["url"])
    return Obj([("kind", "login"), ("title", strip(six["site"])), ("username", strip(six["username"])),
                ("urls", [] if url == "" else [Obj([("url", url)])]), ("token", six["token"]), ("secret", six["secret"]),
                ("history", [Obj([("token", h["token"]), ("secret", h["secret"])]) for h in six["history"]]),
                ("notes", six["notes"]), ("fields", []), ("attachments", []), ("tags", []), ("favorite", False),
                ("expires", None), ("reprompt", False), ("trashed", None), ("rev", Num("1")), ("created", six["created"]),
                ("updated", six["updated"]), ("ext", Obj([])), ("crit", [])])


def worst_case_length(e):
    """Step 3: counted with a token as the current password and a full history of five tokens."""
    worst = Obj(list(e.pairs))
    worst.set("token", WORST_TOKEN)
    worst.set("secret", None)
    worst.set("history", [Obj([("token", WORST_TOKEN), ("secret", None)])] * 5)
    return len(encode_entry(worst))


# ---------------------------------------------------------------------------- main

def main():
    path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                                              "format7-vectors.json")
    with open(path, encoding="utf-8") as file:
        vectors = json.load(file)
    checked = 0

    def check(actual, expected, what):
        nonlocal checked
        if actual != expected:
            raise SystemExit("MISMATCH in {}:\n  expected {!r}\n  actual   {!r}".format(what, expected, actual))
        checked += 1

    rk = bytes.fromhex(vectors["recordKey"]["rk"])
    check(hkdf_expand(bytes.fromhex(vectors["recordKey"]["dk"]), b"seed-perm-pw-mgr/v1/vault/record-key", 64), rk, "RK")

    for v in vectors["entries"]:
        what = v["what"]
        e = read_entry(v["json"])
        canonical_text = encode_entry(e)
        check(canonical_text.decode("utf-8"), v["canonical"], "canonical form: " + what)
        check(encode_entry(read_entry(v["canonical"])), canonical_text, "canonical form is stable: " + what)
        check(len(canonical_text), v["length"], "length: " + what)
        check(byte_count(e), v["byteCount"], "byte count: " + what)
        check(e.get("kind") in KINDS, v["knownKind"], "known kind: " + what)
        check(read_only(e), v["readOnly"], "read-only: " + what)
        if "record" in v:
            check(seal(rk, v["id"].encode("ascii"), canonical_text, bytes.fromhex(v["nonce"])).hex(), v["record"],
                  "sealed entry: " + what)
    for v in vectors["entryRewrites"]:
        e = read_entry(v["json"])
        change = v["change"]
        if "title" in change:
            e.set("title", change["title"])
        if "trashed" in change:
            e.set("trashed", change["trashed"])
        e.set("rev", Num(str(int(e.get("rev").literal) + 1)))
        e.set("updated", change["updated"])
        rewritten = encode_entry(read_entry(encode_entry(e))).decode("utf-8")
        check(rewritten, v["rewritten"], "rewrite: " + v["what"])
        for kept in v["keptBytes"]:
            check(kept in rewritten and kept in v["json"], True, "kept byte for byte: " + kept)
    for v in vectors["entriesInvalid"]:
        check(refused(read_entry, v["json"]), True, "refused: " + v["what"])
    for v in vectors["byteLimit"]:
        e = read_entry(v["canonical"])
        check(encode_entry(e).decode("utf-8"), v["canonical"], "canonical at the byte limit")
        check(len(encode_entry(e)), v["length"], "length at the byte limit")
        check(byte_count(e), v["byteCount"], "byte count at the byte limit")
        check(byte_count(e) <= 14000, v["writable"], "byte limit of a new entry (9.9)")
        check(cstring("A\"\n\u0001é€\U0001F600"), b'"A\\"\\n\\u0001\xc3\xa9\xe2\x82\xac\\uD83D\\uDE00"',
              "every escaping cost of 8.4")
    check([v["byteCount"] for v in vectors["byteLimit"]], [14000, 14001], "both sides of the byte limit")

    for v in vectors["secrets"]:
        aad = v["entryId"] + "/secret/" + v["secretId"]
        check(aad, v["aad"], "secret aad")
        check(len(aad), 80, "secret aad length")
        plaintext = bytes.fromhex(v["plaintext"])
        check(seal(rk, aad.encode("ascii"), plaintext, bytes.fromhex(v["nonce"])).hex(), v["record"], "secret: " + v["what"])
        kind = v["referencedBy"]
        if kind in ("password", "hidden"):
            check(1 <= units(plaintext.decode("utf-8")) <= 4096, True, "length of " + kind)
        elif kind == "note.body":
            check(1 <= len(plaintext) <= 16000 and plaintext.decode("utf-8") is not None, True, "length of a note body")
        elif kind == "totp":
            check(1 <= len(plaintext) <= 2048, True, "length of a TOTP URI")
            check(normalise(plaintext.decode("utf-8")), plaintext.decode("utf-8"), "a stored TOTP URI is normalised")
            read_uri(plaintext.decode("utf-8"))
        else:
            check(len(plaintext) <= RECORD_LIMIT, True, "length of an unknown secret")
    for v in vectors["tombstones"]:
        t = read_tombstone(v["json"])
        check(canonical(t).decode("utf-8"), v["json"], "tombstone canonical")
        aad = "tombstone/" + v["entryId"]
        check(aad, v["aad"], "tombstone aad")
        check(len(aad), 46, "tombstone aad length")
        check(seal(rk, aad.encode("ascii"), canonical(t), bytes.fromhex(v["nonce"])).hex(), v["record"], "sealed tombstone")
    for v in vectors["tombstonesInvalid"]:
        check(refused(read_tombstone, v["json"]), True, "refused tombstone: " + v["what"])

    seed = vectors["attachmentContent"]["seed"].encode("ascii")
    check(seed, b"seed-perm-pw-mgr/v1/test/attachment-1mib", "attachment seed")
    for v in vectors["attachments"]:
        size = v["size"]
        content = attachment_content(seed, size)
        if "content" in v:
            check(content.hex(), v["content"], "content")
        check(sha512(content).hex(), v["digest"], "digest of %d bytes" % size)
        header = read_header(v["header"])
        check(canonical(header).decode("utf-8"), v["header"], "header canonical")
        check(int(header.get("size").literal), size, "header size")
        check(header.get("digest"), v["digest"], "header digest")
        chunks = (size + CHUNK - 1) // CHUNK
        check(int(header.get("chunks").literal), chunks, "chunks = ceil(size / 16 000)")
        aad = "attachment/" + v["entryId"] + "/" + v["attachmentId"]
        check(aad, v["headerAad"], "header aad")
        check(len(aad), 84, "header aad length")
        check(seal(rk, aad.encode("ascii"), canonical(header), bytes.fromhex(v["headerNonce"])).hex(), v["headerRecord"],
              "sealed header")
        check(len(v["chunks"]), chunks, "number of chunks")
        joined = b""
        for n, c in enumerate(v["chunks"]):
            piece = content[n * CHUNK:min((n + 1) * CHUNK, size)]
            joined += piece
            check(c["id"], "%s:%04x" % (v["attachmentId"], n), "chunk id")
            check(len(c["id"]), 41, "chunk id length")
            chunk_aad = "chunk/%s/%d/%d" % (v["attachmentId"], n, chunks)
            check(c["aad"], chunk_aad, "chunk aad")
            check(c["length"], len(piece), "chunk length")
            check(1 <= len(piece) <= CHUNK and (n == chunks - 1 or len(piece) == CHUNK), True, "chunk sizes")
            check(sha512(piece).hex(), c["sha512"], "chunk plaintext")
            record = seal(rk, chunk_aad.encode("ascii"), piece, bytes.fromhex(c["nonce"]))
            check(sha512(record).hex(), c["recordSha512"], "sealed chunk")
            if "record" in c:
                check(record.hex(), c["record"], "sealed chunk record")
        check(joined, content, "chunks add up to the content")
    check([v["size"] for v in vectors["attachments"]], [0, 1, 16000, 16001, 1048576], "attachment sizes")
    for v in vectors["attachmentHeadersInvalid"]:
        check(refused(read_header, v["json"]), True, "refused header: " + v["what"])

    for v in vectors["manifest"]:
        plaintext = manifest(v)
        check(len(plaintext), 96, "manifest length")
        check(plaintext.hex(), v["plaintext"], "manifest")
        check(seal(rk, b"vault-manifest", plaintext, bytes.fromhex(v["nonce"])).hex(), v["record"], "sealed manifest")
        check(sorted({s["kind"] for s in v["slots"]}), [1, 4, 9], "slot kinds known, device and unknown")
        check(all(len(v[g]) > 0 for g in ("entries", "secrets", "tombstones", "attachments", "chunks")), True,
              "every record type")

    totp = vectors["totp"]
    rfc = {"SHA1": ["94287082", "07081804", "14050471", "89005924", "69279037", "65353130"],
           "SHA256": ["46119246", "68084774", "67062674", "91819424", "90698825", "77737706"],
           "SHA512": ["90693936", "25091201", "99943326", "93441116", "38618901", "47863826"]}
    times = [59, 1111111109, 1111111111, 1234567890, 2000000000, 20000000000]
    for i, v in enumerate(totp["rfc6238"]):
        check(normalise(v["input"]), v["uri"], "RFC 6238 URI")
        key, algorithm, digits, period = read_uri(v["uri"])
        check(key.hex(), v["key"], "RFC 6238 key")
        check(key, {"SHA1": b"12345678901234567890", "SHA256": b"12345678901234567890123456789012",
                    "SHA512": b"1234567890123456789012345678901234567890123456789012345678901234"}[algorithm], "RFC seed")
        check(v["time"], times[i % 6], "RFC 6238 time")
        check(v["counter"], v["time"] // period, "counter")
        check(code(key, algorithm, digits, v["time"], period), (v["code"], v["remaining"]), "RFC 6238 code")
        check(v["code"], rfc[algorithm][i % 6], "RFC 6238 appendix B")
    remainders = set()
    for v in totp["base32"]:
        try:
            key = key32(v["key32"])
            check(v["valid"], True, "valid key " + v["key32"])
            check(key.hex(), v["key"], "key of " + v["key32"])
            key, algorithm, digits, period = read_uri(v["uri"])
            check(code(key, algorithm, digits, v["time"], period)[0], v["code"], "code of " + v["key32"])
            remainders.add((len(v["key32"]) % 8, True))
        except Refused:
            check(v["valid"], False, "refused key " + v["key32"])
            if v.get("why") == "a trailing bit is set":
                remainders.add((len(v["key32"]) % 8, False))
        check(v["trailingBits"], 5 * len(v["key32"]) % 8, "trailing bits")
    check(remainders, {(r, True) for r in range(8)} | {(r, False) for r in range(1, 8)},
          "every remainder n mod 8, valid and with a trailing bit set")
    for v in totp["uriNormalisation"]:
        try:
            stored = normalise(v["input"])
        except Refused:
            stored = None
        check(stored, v["stored"], "normalised: " + v["what"])
    for v in totp["uriReading"]:
        try:
            key, algorithm, digits, period = read_uri(v["stored"])
            check(v["valid"], True, "readable: " + v["what"])
            check((key.hex(), algorithm, digits, period), (v["key"], v["algorithm"], v["digits"], v["period"]),
                  "parameters: " + v["what"])
            check(code(key, algorithm, digits, v["time"], period), (v["code"], v["remaining"]), "code: " + v["what"])
        except Refused:
            check(v["valid"], False, "an error for the field: " + v["what"])

    for v in vectors["states"]:
        state = read_state(v["json"])
        check([k for k in state.keys() if k not in STATE_KNOWN], v["unknownKeys"], "unknown state keys")
        op = v["rewrite"]
        if op["op"] == "recoveryCodeDue":
            state.set("recoveryCode", Obj([("requiredSince", op["at"])]))
        elif op["op"] == "cardNumberHint":
            state.set("cardNumberHint", op["value"])
        else:
            format_updated(state, op["from"], op["to"], op["at"], op["backup"])
        rewritten = canonical(state).decode("utf-8")
        check(rewritten, v["rewritten"], "state rewrite: " + v["what"])
        read_state(rewritten)
        for kept in v["keptBytes"]:
            check(kept in rewritten and kept in v["json"], True, "kept byte for byte: " + kept)
    for v in vectors["statesInvalid"]:
        check(refused(read_state, v["json"]), True, "refused state: " + v["what"])
    for v in vectors["stateUpdate"]:
        state = read_state(v["format6"])
        format_updated(state, 6, 7, v["at"], v["backup"])
        check(canonical(state).decode("utf-8"), v["format7"], "state update: " + v["what"])

    check(RECORD_LIMIT - 125, 16195, "the threshold of section 20, step 3")
    for v in vectors["migration"]:
        what = v["what"]
        e = migrate(v["format6"])
        worst = worst_case_length(e)
        check(worst, v["worstCaseLength"], "worst-case length: " + what)
        check(worst > 16195, v["moved"], "notes moved: " + what)
        if v["moved"]:
            m = v["movedNotes"]
            notes = e.get("notes").encode("utf-8")
            check(len(notes), m["utf8Length"], "moved notes length")
            check(sha512(notes).hex(), m["utf8Sha512"], "moved notes")
            check(m["aad"], v["id"] + "/secret/" + m["secretId"], "moved notes aad")
            e.set("notes", "")
            e.set("fields", [Obj([("id", m["fieldId"]), ("kind", "hidden"), ("label", "Notes"), ("role", ""),
                                  ("secret", m["secretId"]), ("hint", ""), ("ext", Obj([])), ("crit", [])])])
        format7 = encode_entry(e)
        read_entry(format7)
        check(format7.decode("utf-8"), v["format7"], "format 7 entry: " + what)
        check(len(format7), v["length"], "length: " + what)
        if "worstCaseTrashedLength" in v:
            check(len(format7), 15672, "the worst moved case")
            e.set("trashed", "2027-01-08T09:00:00.123456789Z")
            check(worst_case_length(e), v["worstCaseTrashedLength"], "the worst moved case, trashed")
            check(v["worstCaseTrashedLength"], 15700, "the worst moved case, trashed (section 20)")
    check([v["worstCaseLength"] for v in vectors["migration"] if "threshold" in v["what"] or "16 19" in v["what"]],
          [16195, 16196], "both sides of the threshold")
    print("{} format 7 vectors match".format(checked))


if __name__ == "__main__":
    main()
