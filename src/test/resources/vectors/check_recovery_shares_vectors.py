#!/usr/bin/env python3
"""Recomputes the known-answer vectors of the recovery shares (recovery-shares-vectors.json)
independently of the Java code, from docs/vault-format-7.md (section 4.4.2), with Python's standard
library only (hashlib, struct). It checks: GF(2^8) with the AES polynomial (every one of the 65 536
products of the bitwise multiplication against a log/exponent-table reference, and the listed
products and inverses), the digest, the split for given coefficients, the encoding and checksum
of every share, the draw order from a scripted random source, the reader (prefix, case, white
space, aliases, length, characters, checksum with the group of a typo, header rules), the combine
procedure (duplicates, set, conflicts, enough, the subset search with its ranking, at most three
candidates tried against a slot that opens for one secret only, set-aside shares, TWO_SETS),
telling a code from a share, and that every secret that is also in the recoveryCode vectors of
format6-vectors.json has the same code text there.

Run from anywhere: python3 check_recovery_shares_vectors.py [path of recovery-shares-vectors.json]
Exit code 0 if every vector matches; it prints the number of checked vectors.
"""
import hashlib
import json
import os
import struct
import sys

ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
SEPARATORS = " \t\r\n"
SHARE_PREFIX = "spms1:"
CODE_PREFIX = "spmr1:"
SHARE_LENGTH, CODE_LENGTH, GROUPS = 65, 55, 13
VALUE_LENGTH = 35


# ---------------------------------------------------------------- field

def gf_mul(a, b):
    """Shift-and-add with reduction by 0x1B (FIPS 197, 4.2)."""
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        a = ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else a << 1
        b >>= 1
    return p


def table_reference():
    """Log and exponent tables over the generator 3: an independent reference for the field."""
    exp, log = [0] * 510, [0] * 256
    x = 1
    for i in range(255):
        exp[i] = exp[i + 255] = x
        log[x] = i
        x ^= ((x << 1) ^ (0x1B if x & 0x80 else 0)) & 0xFF  # x * 3
    return lambda a, b: 0 if a == 0 or b == 0 else exp[log[a] + log[b]], \
        lambda a: 0 if a == 0 else exp[255 - log[a]]


def gf_inverse(a):
    result = 1
    for _ in range(254):
        result = gf_mul(result, a)
    return result


# ---------------------------------------------------------------- construction

def digest(secret):
    return hashlib.sha256(b"spms1-digest" + secret).digest()[:3]


def share_check(set_id, k, x, y):
    h = hashlib.sha256(b"spms1-share" + struct.pack(">HBB", set_id, k, x) + y).digest()
    return int.from_bytes(h[:3], "big") >> 4


def share_text(set_id, k, x, y):
    bits = (set_id << 310) | (k << 305) | (x << 300) | (int.from_bytes(y, "big") << 20) | share_check(set_id, k, x, y)
    chars = "".join(ALPHABET[(bits >> (5 * (64 - i))) & 31] for i in range(65))
    return SHARE_PREFIX + "-".join(chars[i:i + 5] for i in range(0, 65, 5))


def evaluate(value, coefficients, x):
    out = bytearray()
    for b in range(VALUE_LENGTH):
        acc = 0
        for c in reversed(coefficients):
            acc = gf_mul(acc, x) ^ c[b]
        out.append(gf_mul(acc, x) ^ value[b])
    return bytes(out)


def code_text(secret):
    check = int.from_bytes(hashlib.sha256(b"spmr1" + secret).digest()[:3], "big") >> 5
    bits = (int.from_bytes(secret, "big") << 19) | check
    chars = "".join(ALPHABET[(bits >> (5 * (54 - i))) & 31] for i in range(55))
    return CODE_PREFIX + "-".join(chars[i:i + 5] for i in range(0, 55, 5))


def stream(seed, length):
    out, i = b"", 0
    while len(out) < length:
        out += hashlib.sha512(seed.encode("ascii") + struct.pack(">I", i)).digest()
        i += 1
    return out[:length]


# ---------------------------------------------------------------- reading

class Invalid(Exception):
    def __init__(self, problem, group=None, recovery_code=False):
        super().__init__(problem)
        self.problem, self.group, self.recovery_code = problem, group, recovery_code


def strip_prefix(typed, prefix):
    text = typed.lstrip(SEPARATORS)
    if text[:len(prefix)].lower() == prefix:
        return text[len(prefix):], True
    return typed, False


def values_of(text, groups):
    values = []
    for c in text:
        if c in SEPARATORS or c == "-":
            continue
        upper = c.upper() if "a" <= c <= "z" else c
        upper = {"O": "0", "I": "1", "L": "1"}.get(upper, upper)
        if upper not in ALPHABET:
            group = len(values) // 5 + 1
            raise Invalid("CHARACTER", group if group <= groups else None)
        values.append(ALPHABET.index(upper))
    return values


def fields(values):
    bits = 0
    for v in values:
        bits = (bits << 5) | v
    return (bits >> 310, (bits >> 305) & 31, (bits >> 300) & 31,
            ((bits >> 20) & ((1 << 280) - 1)).to_bytes(35, "big"), bits & 0xFFFFF)


def checksum_ok(values):
    set_id, k, x, y, check = fields(values)
    return share_check(set_id, k, x, y) == check


def header_ok(values):
    _, k, x, _, _ = fields(values)
    return 2 <= k <= 16 and 1 <= x <= 16


def parse_share(typed):
    """Returns (setId, k, x, y) or raises Invalid."""
    if strip_prefix(typed, CODE_PREFIX)[1]:
        raise Invalid("LENGTH", None, True)
    text, _ = strip_prefix(typed, SHARE_PREFIX)
    values = values_of(text, GROUPS)
    if len(values) != SHARE_LENGTH:
        raise Invalid("LENGTH", None, len(values) == CODE_LENGTH)
    if not checksum_ok(values):
        groups = set()
        for position in range(SHARE_LENGTH):
            for value in range(32):
                if value != values[position]:
                    candidate = values[:position] + [value] + values[position + 1:]
                    if checksum_ok(candidate) and header_ok(candidate):
                        groups.add(position // 5 + 1)
        raise Invalid("CHECKSUM", groups.pop() if len(groups) == 1 else None)
    set_id, k, x, y, _ = fields(values)
    if not 2 <= k <= 16:
        raise Invalid("THRESHOLD", 1)
    if not 1 <= x <= 16:
        raise Invalid("INDEX", 1)
    return set_id, k, x, y


def form_of(typed, headers):
    if strip_prefix(typed, CODE_PREFIX)[1]:
        return "CODE"
    if strip_prefix(typed, SHARE_PREFIX)[1]:
        return "SHARE"
    chars = [c for c in typed if c not in SEPARATORS and c != "-"]
    start = ""
    for c in chars[:4]:
        upper = c.upper() if "a" <= c <= "z" else c
        upper = {"O": "0", "I": "1", "L": "1"}.get(upper, upper)
        if upper not in ALPHABET:
            start = None
            break
        start += upper
    if start is not None and len(start) == 4 and start in headers:
        return "SHARE"
    if len(chars) == CODE_LENGTH:
        return "CODE"
    if len(chars) > CODE_LENGTH:
        return "SHARE"
    return "LENGTH"


# ---------------------------------------------------------------- combining

class Refused(Exception):
    def __init__(self, problem, shares=(), needed=None, groups=None):
        super().__init__(problem)
        self.problem, self.shares, self.needed, self.groups = problem, list(shares), needed, groups


def interpolate(points, at):
    """points: list of (x, y); the value at `at` of the polynomial through them (Lagrange)."""
    out = bytearray(VALUE_LENGTH)
    for i, (xi, yi) in enumerate(points):
        num = den = 1
        for j, (xj, _) in enumerate(points):
            if j != i:
                num = gf_mul(num, at ^ xj)
                den = gf_mul(den, xi ^ xj)
        lam = gf_mul(num, gf_inverse(den))
        for b in range(VALUE_LENGTH):
            out[b] ^= gf_mul(lam, yi[b])
    return bytes(out)


def digest_ok(value):
    return digest(value[:32]) == value[32:]


def combinations(m, k):
    """k-subsets of range(m) in lexicographic order."""
    subset = list(range(k))
    while True:
        yield list(subset)
        i = k - 1
        while i >= 0 and subset[i] == m - k + i:
            i -= 1
        if i < 0:
            return
        subset[i] += 1
        for j in range(i + 1, k):
            subset[j] = subset[j - 1] + 1


def combine(shares):
    """Steps 1 to 6: (candidates [(secret, onPolynomial positions, setAside positions)], duplicates)."""
    if len(shares) > 16:
        raise Refused("TOO_MANY")
    kept, duplicates = [], []
    for position, share in enumerate(shares, 1):
        earlier = next((p for p, s in kept if s == share), None)
        if earlier is None:
            kept.append((position, share))
        else:
            duplicates.append([position, earlier])
    first_pos, first = kept[0]
    for position, share in kept[1:]:
        if share[0] != first[0]:
            raise Refused("OTHER_SET", [first_pos, position])
        if share[1] != first[1]:
            raise Refused("THRESHOLD_MISMATCH", [first_pos, position])
    k = first[1]
    conflicts = [(p, q) for a, (p, s) in enumerate(kept) for (q, t) in kept[a + 1:] if s[2] == t[2]]
    distinct = len({s[2] for _, s in kept})
    if distinct < k:
        raise Refused("NOT_ENOUGH", needed=k - distinct)
    points = [(s[2], s[3]) for _, s in kept]
    positions = [p for p, _ in kept]

    def candidate(value, on):
        return (value[:32], [p for p, o in zip(positions, on) if o], [p for p, o in zip(positions, on) if not o])

    if not conflicts:  # fast path
        basis = points[:k]
        value = interpolate(basis, 0)
        if digest_ok(value) and all(interpolate(basis, x) == y for x, y in points[k:]):
            return [candidate(value, [True] * len(points))], duplicates
    found = []  # [value, on], in the order of the first subset
    for subset in combinations(len(points), k):
        chosen = [points[i] for i in subset]
        if len({x for x, _ in chosen}) < k:
            continue
        value = interpolate(chosen, 0)
        if not digest_ok(value):
            continue
        on = [interpolate(chosen, x) == y for x, y in points]
        same = next((f for f in found if f[0] == value), None)
        if same is None:
            found.append([value, on])
        elif sum(on) > sum(same[1]):
            same[1] = on
    if not found:
        if conflicts:
            raise Refused("CONFLICT", sorted({p for pair in conflicts for p in pair}))
        raise Refused("DO_NOT_COMBINE")
    ranked = sorted(found, key=lambda f: -sum(f[1]))  # stable: ties keep the order of the first subset
    return [candidate(v, on) for v, on in ranked[:3]], duplicates


def recover(shares, opens):
    """Step 7: (secret, setAside, trials) for a slot that opens only for `opens`."""
    candidates, _ = combine(shares)
    for trials, (secret, _, aside) in enumerate(candidates, 1):
        if opens is not None and secret == opens:
            return secret, aside, trials
    if len(candidates) > 1:
        raise Refused("TWO_SETS", groups=[on for _, on, _ in candidates])
    raise Refused("WRONG_RECOVERY_CODE")


# ---------------------------------------------------------------- main

def main():
    folder = os.path.dirname(os.path.abspath(__file__))
    path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(folder, "recovery-shares-vectors.json")
    with open(path, encoding="utf-8") as file:
        vectors = json.load(file)
    with open(os.path.join(os.path.dirname(path), "format6-vectors.json"), encoding="utf-8") as file:
        format6 = {v["secret"]: v["text"] for v in json.load(file)["recoveryCode"]}
    checked = 0
    linked = 0

    def check(actual, expected, what):
        nonlocal checked
        if actual != expected:
            raise SystemExit("MISMATCH in {}:\n  expected {}\n  actual   {}".format(what, expected, actual))
        checked += 1

    # the field: all 65 536 products against the table reference, then the listed ones
    table_mul, table_inverse = table_reference()
    for a in range(256):
        for b in range(256):
            if gf_mul(a, b) != table_mul(a, b):
                raise SystemExit("MISMATCH in GF(2^8): {} * {}".format(a, b))
    check(gf_mul(0x57, 0x83), 0xC1, "FIPS 197 {57}.{83}")
    check(gf_mul(0x53, 0xCA), 0x01, "FIPS 197 {53}.{CA}")
    for v in vectors["gf256"]["mul"]:
        check(gf_mul(v["a"], v["b"]), v["product"], "product {} {}".format(v["a"], v["b"]))
    inverses = bytes.fromhex(vectors["gf256"]["inverse"])
    for a in range(256):
        check(gf_inverse(a), inverses[a], "inverse of {}".format(a))
        check(table_inverse(a), inverses[a], "table inverse of {}".format(a))
        if a:
            check(gf_mul(a, inverses[a]), 1, "a * a^254")

    for v in vectors["splits"]:
        secret = bytes.fromhex(v["secret"])
        check(digest(secret).hex(), v["digest"], "digest " + v["name"])
        value = secret + digest(secret)
        check(value.hex(), v["value"], "value " + v["name"])
        coefficients = [bytes.fromhex(c) for c in v["coefficients"]]
        check(len(coefficients), v["threshold"] - 1, "coefficients " + v["name"])
        check(len(v["shares"]), v["count"], "count " + v["name"])
        check(ALPHABET[v["setId"] >> 10] + ALPHABET[(v["setId"] >> 5) & 31] + ALPHABET[v["setId"] & 31],
              v["setIdText"], "set id text")
        for x, share in enumerate(v["shares"], 1):
            y = evaluate(value, coefficients, x)
            check(share["index"], x, "index")
            check(y.hex(), share["y"], "y {} {}".format(v["name"], x))
            check(share_check(v["setId"], v["threshold"], x, y), share["check"], "check")
            check(share_text(v["setId"], v["threshold"], x, y), share["text"], "text {} {}".format(v["name"], x))
            check(parse_share(share["text"]), (v["setId"], v["threshold"], x, y), "read " + share["text"])
        check(code_text(secret), v["codeText"], "code text " + v["name"])
        if v["secret"] in format6:
            check(v["codeText"], format6[v["secret"]], "linked to format6: " + v["name"])
            linked += 1

    for v in vectors["draws"]:
        k = v["threshold"]
        drawn = stream(v["seed"], 2 + 35 * (k - 1))
        set_id = struct.unpack(">H", drawn[:2])[0] & 0x7FFF
        check(set_id, v["setId"], "drawn set id " + v["name"])
        coefficients = [drawn[2 + 35 * i: 2 + 35 * (i + 1)] for i in range(k - 1)]
        check([c.hex() for c in coefficients], v["coefficients"], "drawn coefficients " + v["name"])
        secret = bytes.fromhex(v["secret"])
        value = secret + digest(secret)
        check([share_text(set_id, k, x, evaluate(value, coefficients, x)) for x in range(1, v["count"] + 1)],
              v["shares"], "drawn shares " + v["name"])

    for v in vectors["combines"]:
        shares = [parse_share(t) for t in v["typed"]]
        candidates, duplicates = combine(shares)
        check([{"secret": s.hex(), "onPolynomial": on} for s, on, _ in candidates], v["candidates"], "candidates " + v["name"])
        check(duplicates, v["duplicates"], "duplicates " + v["name"])
        secret, aside, trials = recover(shares, bytes.fromhex(v["opens"]))
        check(secret.hex(), v["secret"], "secret " + v["name"])
        check(code_text(secret), v["codeText"], "code text " + v["name"])
        check(aside, v["setAside"], "set aside " + v["name"])
        check(trials, v["trials"], "trials " + v["name"])
        if v["secret"] in format6:
            check(v["codeText"], format6[v["secret"]], "linked to format6: " + v["name"])
            linked += 1

    for v in vectors["combinesInvalid"]:
        shares = [parse_share(t) for t in v["typed"]]
        try:
            recover(shares, None if v["opens"] is None else bytes.fromhex(v["opens"]))
            raise SystemExit("MISMATCH in {}: combined".format(v["name"]))
        except Refused as e:
            check(e.problem, v["problem"], "problem " + v["name"])
            check(e.shares, v["shares"], "shares " + v["name"])
            check(e.needed, v.get("needed"), "needed " + v["name"])
            check(e.groups, v.get("groups"), "groups " + v["name"])

    for v in vectors["sharesInvalid"]:
        try:
            parse_share(v["typed"])
            raise SystemExit("MISMATCH in {}: read".format(v["name"]))
        except Invalid as e:
            check((e.problem, e.group, e.recovery_code), (v["problem"], v["group"], v["recoveryCode"]), v["name"])

    for v in vectors["forms"]:
        check(form_of(v["typed"], v["headers"]), v["form"], "form " + v["name"])

    if linked < 4:
        raise SystemExit("only {} vectors are linked to format6-vectors.json".format(linked))
    print("{} recovery share vectors match ({} linked to the recovery code vectors; all 65536 field products checked)"
          .format(checked, linked))


if __name__ == "__main__":
    main()
