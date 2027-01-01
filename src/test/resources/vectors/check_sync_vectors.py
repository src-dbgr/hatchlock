#!/usr/bin/env python3
"""Recomputes the known-answer vectors of the sync merge (sync-merge-vectors.json) independently of the
Java code, from docs/sync-1.md, with Python's standard library only (hashlib, hmac, json, struct).
Everything is recomputed from the inputs of each vector: content and value hashes, derived ids, the
merge (materialisation, which snapshots take part, entries, conflict copies, tombstones, the state
record, settings, keyring, slots, refusals), the catch-up, the classification of epoch chains, sequence
numbers, local slot changes, the envelope with its unlock block and every refusal, the candidates a
typed passphrase is tried on, and the largest values.

The JSON reader rules and the canonical form of format 7 come from check_format7_vectors.py in the same
folder (also standard library only).

Run from anywhere: python3 -I check_sync_vectors.py [folder of the vector files]
Exit code 0 if every vector matches; it prints the number of checked vectors.
"""
import hashlib
import hmac
import importlib.util
import json
import os
import re
import struct
import sys

FAILURES = []
MAX = 2 ** 53 - 1
F7 = None  # check_format7_vectors, loaded in main()


# ---------------------------------------------------------------------------- JSON helpers

def Obj(pairs):
    return F7.Obj(pairs)


def parse(text):
    return F7.parse(text.encode("utf-8"))


def canonical(value):
    return F7.canonical(value)


def text(value):
    return canonical(value).decode("utf-8")


def with_(obj, key, value):
    out = Obj(list(obj.pairs))
    out.set(key, value)
    return out


def without(obj, key):
    return Obj([(k, v) for k, v in obj.pairs if k != key])


def integer(value):
    if isinstance(value, F7.Num) and re.fullmatch(r"0|[1-9][0-9]{0,15}", value.literal):
        n = int(value.literal)
        return n if n <= MAX else -1
    return -1


def num(n):
    return F7.Num(str(n))


INSTANT = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]{1,9}))?Z\Z")


def instant(s):
    m = INSTANT.match(s)
    frac = (m.group(7) or "").ljust(9, "0")
    return tuple(int(x) for x in m.groups()[:6]) + (int(frac),)


def is_instant(s):
    if not isinstance(s, str) or not INSTANT.match(s):
        return False
    y, mo, d, h, mi, se, _ = instant(s)
    return 1 <= y and 1 <= mo <= 12 and F7.valid_day(y, mo, d) and h < 24 and mi < 60 and se < 60


def later(a, b):
    if a is None:
        return b
    if b is None:
        return a
    return a if instant(a) >= instant(b) else b


def ub(s):
    return s.encode("utf-8")


# ---------------------------------------------------------------------------- section 2

def sha512(b):
    return hashlib.sha512(b).digest()


def sha256(b):
    return hashlib.sha256(b).digest()


def without_sync(obj):
    ext = obj.get("ext")
    if isinstance(ext, F7.Obj) and "sync" in ext:
        return with_(obj, "ext", without(ext, "sync"))
    return obj


def H(obj):
    return sha512(canonical(without_sync(obj)))[:8].hex()


def V(value):
    return sha256(b"" if value is None else canonical(value))[:8].hex()


def epoch_of(salt):
    return sha256(salt)[:8].hex()


def derived(k_sync, purpose, *inputs):
    mac = hmac.new(k_sync, b"seed-perm-pw-mgr/v1/sync/derived-id\0" + purpose.encode() + b"\0"
                   + b"".join(i.encode("ascii") for i in inputs), hashlib.sha512).digest()
    b = bytearray(mac[:16])
    b[6] = (b[6] & 0x0F) | 0x40
    b[8] = (b[8] & 0x3F) | 0x80
    h = b.hex()
    return "%s-%s-%s-%s-%s" % (h[:8], h[8:12], h[12:16], h[16:20], h[20:])


def hkdf_expand(prk, info, length):
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha512).digest()
        out += block
        counter += 1
    return out[:length]


def k_snap(rk):
    return hkdf_expand(rk, b"seed-perm-pw-mgr/v1/sync/snapshot", 64)


# ---------------------------------------------------------------------------- section 3: ext.sync

DEVICE = re.compile(r"[0-9a-f]{8}\Z")
HASH = re.compile(r"[0-9a-f]{16}\Z")
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")


def read_meta(value):
    """ext.sync by the form of 3.1 as a dict, or None if invalid."""
    if not isinstance(value, F7.Obj) or any(k not in ("vv", "base", "rev", "copy", "rekey") for k in value.keys()):
        return None
    vv_obj = value.get("vv")
    if not isinstance(vv_obj, F7.Obj) or len(vv_obj.pairs) > 32:
        return None
    vv = {}
    for k, v in vv_obj.pairs:
        n = integer(v)
        if not DEVICE.match(k) or n < 1:
            return None
        vv[k] = n
    base = value.get("base")
    if not isinstance(base, list) or not 1 <= len(base) <= 8:
        return None
    if any(not isinstance(b, str) or not HASH.match(b) for b in base) or len(set(base)) != len(base):
        return None
    rev = integer(value.get("rev"))
    if rev < 1:
        return None
    of = why = None
    if "copy" in value:
        c = value.get("copy")
        if not isinstance(c, F7.Obj) or c.keys() != ["of", "why"]:
            return None
        of, why = c.get("of"), c.get("why")
        if not isinstance(of, str) or not UUID.match(of) or why not in ("edit", "purge", "rekey"):
            return None
    rekey = None
    if "rekey" in value:
        rekey = value.get("rekey")
        if not is_instant(rekey):
            return None
    return {"vv": vv, "base": sorted(base), "rev": rev, "of": of, "why": why, "rekey": rekey}


def meta(vv, base, rev, of=None, why=None, rekey=None):
    return {"vv": dict(vv), "base": sorted(set(base)), "rev": rev, "of": of, "why": why, "rekey": rekey}


def meta_json(m):
    pairs = [("vv", Obj([(k, num(m["vv"][k])) for k in sorted(m["vv"])])), ("base", list(sorted(m["base"]))),
             ("rev", num(m["rev"]))]
    if m["of"] is not None:
        pairs.append(("copy", Obj([("of", m["of"]), ("why", m["why"])])))
    if m["rekey"] is not None:
        pairs.append(("rekey", m["rekey"]))
    return Obj(pairs)


def ext(obj):
    e = obj.get("ext")
    return e if isinstance(e, F7.Obj) else Obj([])


def with_meta(obj, m):
    return with_(obj, "ext", with_(ext(obj), "sync", meta_json(m)))


def join_vv(a, b):
    out = dict(a)
    for k, v in b.items():
        out[k] = max(out.get(k, 0), v)
    return out


def join_base(a, b):
    return sorted(set(a) | set(b))[:8]


def rev_of(obj):
    return integer(obj.get("rev"))


def effective(x, publisher):
    rev = rev_of(x)
    m = read_meta(ext(x).get("sync"))
    if m is None or m["rev"] > rev:
        return meta({}, [H(x)], rev)
    if m["rev"] < rev:
        vv = dict(m["vv"])
        vv[publisher] = min(MAX, vv.get(publisher, 0) + rev - m["rev"])
        return dict(m, vv=vv, rev=rev)
    return m


def tomb_meta(t):
    m = read_meta(ext(t).get("sync"))
    return m if m is not None and m["rev"] == rev_of(t) else None


def dominates(a, ha, b, hb):
    if not set(b["base"]) <= set(a["base"]):
        return False
    if any(a["vv"].get(d, 0) < n for d, n in b["vv"].items()):
        return False
    return a["vv"] != b["vv"] or ha == hb


def order_key(v):
    return (instant(v["json"].get("updated")), rev_of(v["json"]), v["hash"])


def fallback(t, entry):
    return rev_of(entry) < rev_of(t) and instant(entry.get("updated")) <= instant(t.get("deleted"))


# ---------------------------------------------------------------------------- entries: references

def map_secrets(entry, f):
    out = entry
    if isinstance(entry.get("secret"), str):
        out = with_(out, "secret", f(entry.get("secret")))
    if "history" in entry:
        items = []
        for h in entry.get("history"):
            items.append(with_(h, "secret", f(h.get("secret"))) if isinstance(h.get("secret"), str) else h)
        out = with_(out, "history", items)
    if "fields" in entry:
        fields = []
        for field in entry.get("fields"):
            if isinstance(field.get("secret"), str):
                field = with_(field, "secret", f(field.get("secret")))
            if isinstance(field.get("secrets"), list):
                field = with_(field, "secrets", [f(s) for s in field.get("secrets")])
            fields.append(field)
        out = with_(out, "fields", fields)
    return out


def secret_refs(entry):
    out = []
    map_secrets(entry, lambda s: out.append(s) or s)
    return out


def attachment_refs(entry):
    return [a.get("id") for a in (entry.get("attachments") or [])]


def read_only(entry):
    if entry.get("kind") not in ("login", "note", "card", "identity", "other"):
        return True
    objs = [entry] + list(entry.get("fields") or []) + list(entry.get("urls") or [])
    return any(len(o.get("crit") or []) > 0 for o in objs)


def tokens(entry):
    out = []
    if isinstance(entry.get("token"), str):
        out.append(entry.get("token"))
    for h in entry.get("history") or []:
        if isinstance(h.get("token"), str):
            out.append(h.get("token"))
    return out


def token_params(t):
    import base64
    if not t.startswith("spm1:"):
        return None
    body = t[5:]
    try:
        raw = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
    except ValueError:
        return None
    if len(raw) != 77 or raw[0] != 1:
        return None
    m, tt, p = struct.unpack(">IBB", raw[1:7])
    return "%s/%d/%d/%d" % (raw[7:39].hex(), m, tt, p)


# ---------------------------------------------------------------------------- the model

def read_snapshot(n):
    return {"device": n["device"], "epoch": n["epoch"], "seq": n["seq"], "ident": n.get("ident"),
            "generation": n["generation"],
            "entries": {k: parse(v) for k, v in n["entries"].items()},
            "tombstones": {k: parse(v) for k, v in n["tombstones"].items()},
            "secrets": {k: bytes.fromhex(v) for k, v in n["secrets"].items()},
            "attachments": {k: parse(v) for k, v in n["attachments"].items()},
            "slots": [dict(s) for s in n["slots"]], "keyring": [dict(k) for k in n["keyring"]],
            "state": parse(n["state"])}


def kparams(k):
    return "%s/%d/%d/%d" % (k["salt"], k["m"], k["t"], k["p"])


class Sync:
    """The state key sync (section 8)."""

    def __init__(self, state):
        s = state.get("sync")
        e = s.get("epoch") or Obj([])
        self.vault = s.get("vault")
        self.chain = list(e.get("chain") or [])
        self.since = e.get("since")
        self.devices = {k: v for k, v in (s.get("devices") or Obj([])).pairs}
        self.slots = list(s.get("slots")) if "slots" in s else None
        self.removed = set(s.get("removedSlots") or [])
        self.lww = {k: v for k, v in (s.get("lww") or Obj([])).pairs}
        self.merge = {k: v for k, v in (s.get("merge") or Obj([])).pairs}
        self.forgot = s.get("forgot")
        p = s.get("pub")
        self.pub = {"dev": p.get("dev"), "epoch": p.get("epoch"), "seq": integer(p.get("seq")), "at": p.get("at"),
                    "seen": {k: (integer(v.get("seq")), v.get("ident")) for k, v in p.get("seen").pairs}}

    def json(self):
        epoch = [("chain", list(self.chain))]
        if self.since is not None:
            epoch.append(("since", self.since))
        pairs = [("vault", self.vault), ("epoch", Obj(epoch)),
                 ("devices", Obj([(k, self.devices[k]) for k in sorted(self.devices)]))]
        if self.slots is not None:
            pairs.append(("slots", sorted(set(self.slots))))
        pairs += [("removedSlots", sorted(self.removed)), ("lww", Obj([(k, self.lww[k]) for k in sorted(self.lww)])),
                  ("merge", Obj([(k, self.merge[k]) for k in sorted(self.merge)])), ("forgot", self.forgot)]
        p = self.pub
        pub = [("dev", p["dev"]), ("epoch", p["epoch"]), ("seq", num(p["seq"]))]
        if p["at"] is not None:
            pub.append(("at", p["at"]))
        pub.append(("seen", Obj([(k, Obj([("seq", num(p["seen"][k][0])), ("ident", p["seen"][k][1])]))
                                 for k in sorted(p["seen"])])))
        pairs.append(("pub", Obj(pub)))
        return Obj(pairs)


def valid_sync(state):
    """The form of section 8.1 of the state key sync."""
    try:
        return check_sync(state)
    except (AttributeError, TypeError, KeyError):
        return False


def hexstr(v, n):
    return isinstance(v, str) and re.fullmatch("[0-9a-f]{%d}" % n, v) is not None


def only(obj, allowed, required):
    return isinstance(obj, F7.Obj) and set(obj.keys()) <= set(allowed) and set(required) <= set(obj.keys())


def check_sync(state):
    s = state.get("sync")
    if not only(s, set(s.keys()) if isinstance(s, F7.Obj) else (), ["vault", "epoch", "devices", "removedSlots", "lww",
                                                                       "merge", "forgot", "pub"]):
        return False
    if not hexstr(s.get("vault"), 64):
        return False
    e = s.get("epoch")
    if not only(e, ["chain", "since"], ["chain"]) or not isinstance(e.get("chain"), list):
        return False
    chain = e.get("chain")
    if not 1 <= len(chain) <= 16 or not all(hexstr(x, 16) for x in chain):
        return False
    if "since" in e and not is_instant(e.get("since")):
        return False
    for k, d in s.get("devices").pairs:
        if not hexstr(k, 8):
            return False
        if isinstance(d, F7.Obj) and "removed" in d:
            if not only(d, ["removed"], ["removed"]) or not is_instant(d.get("removed")):
                return False
        elif (not only(d, ["label", "labelAt", "added"], ["label", "labelAt", "added"]) or not isinstance(d.get("label"), str)
              or len(canonical(d.get("label"))) - 2 > 48 or not is_instant(d.get("labelAt")) or not is_instant(d.get("added"))):
            return False
    for key in ("slots", "removedSlots"):
        if key in s and (not isinstance(s.get(key), list) or not all(hexstr(x, 32) for x in s.get(key))):
            return False
    for k, item in s.get("lww").pairs:
        if (not only(item, ["n", "dev", "v", "at"], ["n", "dev", "v", "at"]) or integer(item.get("n")) < 0
                or not hexstr(item.get("dev"), 8) or not hexstr(item.get("v"), 16) or not is_instant(item.get("at"))):
            return False
    if any(v not in ("lww", "union", "local") for _, v in s.get("merge").pairs):
        return False
    if s.get("forgot") is not None and not is_instant(s.get("forgot")):
        return False
    p = s.get("pub")
    if (not only(p, ["dev", "epoch", "seq", "at", "seen"], ["dev", "epoch", "seq", "seen"]) or not hexstr(p.get("dev"), 8)
            or not hexstr(p.get("epoch"), 16) or integer(p.get("seq")) < 0 or ("at" in p and not is_instant(p.get("at")))):
        return False
    for k, item in p.get("seen").pairs:
        if (not hexstr(k, 8) or not only(item, ["seq", "ident"], ["seq", "ident"]) or integer(item.get("seq")) < 1
                or not hexstr(item.get("ident"), 16)):
            return False
    return True


def lww_item(n, dev, v, at):
    return Obj([("n", num(n)), ("dev", dev), ("v", v), ("at", at)])


LWW_KEYS = ["cardNumberHint", "browserAccess"]
LOCAL_KEYS = ["migratedFrom", "migratedAt", "recoveryCode", "preUpdateBackups"]
KNOWN = LOCAL_KEYS + ["rotation", "formatUpdates", "cardNumberHint", "browserAccess", "sync"]


def lww_keys(merge):
    return LWW_KEYS + [k for k, c in sorted(merge.items()) if c == "lww" and k not in KNOWN]


def append_epoch(chain, e):
    out = list(chain) + [e]
    return out[-16:]


class Refused(Exception):
    pass


# ---------------------------------------------------------------------------- materialisation (6.1 ...)

def materialise(inp):
    live = dict(inp["live"])
    local, now = inp["localDevice"], inp["now"]
    state = live["state"]
    s = Sync(state)
    live_ids = sorted(x["id"] for x in live["slots"])
    rekeyed = not s.chain or s.chain[-1] != live["epoch"]
    if rekeyed:
        s.chain = append_epoch(s.chain, live["epoch"])
        s.pub = {"dev": local, "epoch": live["epoch"], "seq": 0, "at": None, "seen": {}}
        s.removed = set()
        s.lww = {k: with_(v, "n", num(0)) for k, v in s.lww.items()}
    elif s.slots is not None:
        s.removed |= {i for i in s.slots if i not in live_ids}
    for key in lww_keys(s.merge):
        item = s.lww.get(key)
        v = V(state.get(key))
        if item is not None and v != item.get("v"):
            s.lww[key] = lww_item(min(MAX, integer(item.get("n")) + 1), local, v, now)
    rotation = state.get("rotation")
    if rotation is not None:
        s.since = rotation.get("since")
        if rekeyed:
            s.forgot = forgot_after_rekey(s.forgot, s.since)
    elif s.since is not None and (s.forgot is None or instant(s.forgot) < instant(s.since)):
        s.forgot = s.since
    s.slots = live_ids
    live["state"] = with_(state, "sync", s.json())
    live["entries"] = {k: with_meta(e, effective(e, local)) for k, e in live["entries"].items()}
    idx = inp.get("index")
    applies = idx is not None and idx["seq"] == s.pub["seq"] and live["generation"] >= idx["generation"] and not rekeyed
    tombs = {}
    for k, t in live["tombstones"].items():
        if tomb_meta(t) is None and applies and k in idx["entries"]:
            ie = idx["entries"][k]
            vv = dict(ie["vv"])
            vv[local] = min(MAX, vv.get(local, 0) + 1)
            t = with_meta(t, meta(vv, ie["base"], rev_of(t)))
        tombs[k] = t
    live["tombstones"] = tombs
    return live


# ---------------------------------------------------------------------------- 5.2

def peer_verdict(seen_seq, seen_ident, seq, ident):
    step = 2 ** 20
    if seen_seq == 0:
        return "IMPLAUSIBLE" if seq > step else "MERGE"
    if seq < seen_seq:
        return "OLDER"
    if seq == seen_seq:
        return "KNOWN" if ident[:16] == seen_ident else "REUSED"
    return "IMPLAUSIBLE" if seq - seen_seq > step else "MERGE"


def own_verdict(last, publishes, seq, ident):
    if any(p["seq"] == seq and p["ident"] != ident for p in publishes):
        return "SPLIT"
    if seq < last:
        return "ROLLBACK"
    if seq == last:
        return "OWN_COPY" if any(p["seq"] == seq and p["ident"] == ident for p in publishes) else "SPLIT"
    return "IMPLAUSIBLE" if seq - last > 2 ** 20 else "SPLIT"


def select(inp, live, ls, excluded, notices):
    peers = sorted(inp["peers"], key=lambda p: (p["device"], p["seq"]))
    candidates = []
    reasons = {"OLDER": "older", "REUSED": "reused-seq", "KNOWN": "already-merged"}
    for p in peers:
        if not valid_sync(p["state"]):
            excluded.append((p["device"], p["seq"], "damaged-state"))
            continue
        ps = Sync(p["state"])
        reason = None
        if ps.vault != ls.vault:
            reason = "other-vault"
        elif p["epoch"] != live["epoch"]:
            reason = "other-epoch"
        elif p["device"] == inp["localDevice"]:
            reason = "own-id"
        elif p["device"] in ls.devices and "removed" in ls.devices[p["device"]]:
            reason = "removed-device"
        else:
            seen = ls.pub["seen"].get(p["device"])
            v = peer_verdict(seen[0] if seen else 0, seen[1] if seen else None, p["seq"], p["ident"])
            reason = reasons.get(v)
            if v == "IMPLAUSIBLE":
                notices.append("implausible-seq " + p["device"])
        if reason:
            excluded.append((p["device"], p["seq"], reason))
        else:
            candidates.append(p)
    views = [lambda s: {k: v.hex() for k, v in s["secrets"].items()},
             lambda s: {k: text(v) for k, v in s["attachments"].items()},
             lambda s: {x["id"]: (x["kind"], x["params"], x["created"]) for x in s["slots"]}]
    damaged = set()
    for view in views:
        lv = view(live)
        values = {}
        for i, p in enumerate(candidates):
            for k, v in view(p).items():
                if k not in lv:
                    values.setdefault(k, set()).add(v if not isinstance(v, tuple) else repr(v))
        for i, p in enumerate(candidates):
            for k, v in view(p).items():
                if (lv[k] != v) if k in lv else len(values[k]) > 1:
                    damaged.add(i)
    consistent = []
    for i, p in enumerate(candidates):
        if i in damaged:
            excluded.append((p["device"], p["seq"], "damaged"))
        else:
            consistent.append(p)
    removed = set(ls.removed)
    kinds = {x["id"]: x["kind"] for x in live["slots"]}
    devices = set(ls.devices)
    accepted = []
    for p in consistent:
        ps = Sync(p["state"])
        r = removed | ps.removed
        k = dict(kinds)
        for x in p["slots"]:
            k[x["id"]] = x["kind"]
        d = devices | set(ps.devices)
        count = lambda kind: sum(1 for i, kk in k.items() if i not in r and kk == kind)
        reason = ("removed-slots-full" if len(r) > 64 else "too-many-passkeys" if count(2) > 16
                  else "too-many-device-slots" if count(4) > 16 else "too-many-devices" if len(d) > 32 else None)
        if reason:
            excluded.append((p["device"], p["seq"], reason))
        else:
            removed, kinds, devices = r, k, d
            accepted.append(p)
    return accepted


# ---------------------------------------------------------------------------- 6 and 7

class Copies:
    def __init__(self, k_sync, taken, secrets, headers, entries, copies):
        self.k, self.taken, self.secrets, self.headers = k_sync, taken, secrets, headers
        self.entries, self.copies = entries, copies

    def make(self, entry_id, loser, why, shared, rekey):
        cid = derived(self.k, "copy", entry_id, H(loser))
        if cid in self.taken or cid in self.entries:
            return
        self.taken.add(cid)

        def new_secret(s):
            n = derived(self.k, "copy-secret", cid, s)
            self.secrets[n] = self.secrets[s]
            return n

        c = map_secrets(loser, new_secret)
        ro = read_only(loser)
        refs = []
        for a in attachment_refs(loser):
            if not ro and shared is not None and a in shared:
                continue
            n = derived(self.k, "copy-attachment", cid, a)
            self.headers[n] = self.headers[a]
            refs.append(Obj([("id", n)]))
        c = with_(c, "attachments", refs)
        self.entries[cid] = with_meta(c, meta({}, [H(c)], rev_of(loser), entry_id, why, rekey))
        self.copies.append((cid, entry_id, why))


def combine(versions):
    groups = {}
    for v in versions:
        groups.setdefault(v["hash"], []).append(v)
    out = []
    for h in sorted(groups):
        g = groups[h]
        rep = min(g, key=lambda v: canonical(v["json"]))
        vv, base, rekey = {}, [], None
        with_copy = [v for v in g if v["meta"]["of"] is not None]
        of = why = None
        if with_copy:
            c = min(with_copy, key=lambda v: canonical(v["json"]))
            of, why = c["meta"]["of"], c["meta"]["why"]
        for v in g:
            vv = join_vv(vv, v["meta"]["vv"])
            base = join_base(base, v["meta"]["base"])
            rekey = later(rekey, v["meta"]["rekey"])
        out.append({"json": rep["json"], "hash": h, "meta": meta(vv, base, rep["meta"]["rev"], of, why, rekey)})
    return out


def maximal(versions):
    return [v for v in versions if not any(w is not v and dominates(w["meta"], w["hash"], v["meta"], v["hash"])
                                           for w in versions)]


def tomb_key(t):
    return (instant(t.get("deleted")), rev_of(t), sha512(canonical(without_sync(t))))


def join_tombs(tombs):
    chosen = max(tombs, key=tomb_key)
    metas = [tomb_meta(t) for t in tombs if tomb_meta(t) is not None]
    if not metas:
        return chosen, None
    vv, base, rekey = {}, [], None
    for m in metas:
        vv, base, rekey = join_vv(vv, m["vv"]), join_base(base, m["base"]), later(rekey, m["rekey"])
    if len(vv) > 32:
        raise Refused("vector-full")
    own = tomb_meta(chosen)
    m = meta(vv, base, rev_of(chosen), own["of"] if own else None, own["why"] if own else None, rekey)
    return with_meta(chosen, m), m


def merge_id(i, inputs, entries, tombstones, copies):
    versions, tombs = [], []
    for s in inputs:
        if i in s["entries"]:
            e = s["entries"][i]
            versions.append({"json": e, "meta": effective(e, s["device"]), "hash": H(e)})
        if i in s["tombstones"]:
            tombs.append(s["tombstones"][i])
    if tombs:
        tj, tm = join_tombs(tombs)
        tombstones[i] = tj
        th = H(tj)
        fallbacks = [t for t in tombs if tomb_meta(t) is None]
        versions = [v for v in versions if not ((tm is not None and dominates(tm, th, v["meta"], v["hash"]))
                                                or any(fallback(f, v["json"]) for f in fallbacks))]
    mx = maximal(combine(versions))
    if not mx:
        return
    if tombs:
        for v in mx:
            copies.make(i, v["json"], "purge", None, None)
        return
    winner = max(mx, key=order_key)
    vv, base, rekey = {}, [], None
    for v in mx:
        vv, base, rekey = join_vv(vv, v["meta"]["vv"]), join_base(base, v["meta"]["base"]), later(rekey, v["meta"]["rekey"])
    if len(vv) > 32:
        raise Refused("vector-full")
    entries[i] = with_meta(winner["json"], meta(vv, base, rev_of(winner["json"]), winner["meta"]["of"],
                                                winner["meta"]["why"], rekey))
    shared = set(attachment_refs(winner["json"]))
    for v in mx:
        if v is not winner:
            copies.make(i, v["json"], "edit", shared, None)


# ---------------------------------------------------------------------------- 8 and 9

def join_device(a, b):
    if "removed" in a or "removed" in b:
        rs = [x.get("removed") for x in (a, b) if "removed" in x]
        return Obj([("removed", min(rs, key=instant))])
    newer = a
    ka, kb = instant(a.get("labelAt")), instant(b.get("labelAt"))
    if kb > ka or (kb == ka and ub(b.get("label")) > ub(a.get("label"))):
        newer = b
    added = a.get("added") if instant(a.get("added")) <= instant(b.get("added")) else b.get("added")
    return Obj([("label", newer.get("label")), ("labelAt", newer.get("labelAt")), ("added", added)])


def local_value(states, key):
    if states[0].get(key) is not None or key in LOCAL_KEYS:
        return states[0].get(key)
    values = [s.get(key) for s in states if s.get(key) is not None]
    return min(values, key=canonical) if values else None


def union_value(states, key, format_updates):
    present = [s.get(key) for s in states if key in s]
    if not present:
        return None
    items = {}
    for v in present:
        for item in v:
            items.setdefault(canonical(item), item)
    ordered = [items[k] for k in sorted(items)]
    if format_updates:
        ordered.sort(key=lambda it: (instant(it.get("at")), integer(it.get("from")), canonical(it)))
    return ordered


def merge_state(inp, live, ls, accepted, notices):
    states = [live["state"]] + [p["state"] for p in accepted]
    syncs = [ls] + [Sync(p["state"]) for p in accepted]
    devices = {}
    for s in syncs:
        for k, v in s.devices.items():
            devices[k] = join_device(devices[k], v) if k in devices else v
    for k in sorted(devices):
        if k not in ls.devices and "removed" not in devices[k]:
            notices.append("new-device " + k)
    if inp["localDevice"] in devices and "removed" in devices[inp["localDevice"]]:
        notices.append("this-device-removed")
    removed, merge, conflicting, forgot = set(), {}, set(), None
    for s in syncs:
        removed |= s.removed
        for k, c in s.merge.items():
            if k in merge and merge[k] != c:
                conflicting.add(k)
            merge.setdefault(k, c)
        forgot = later(forgot, s.forgot)
    for k in conflicting:
        merge[k] = "local"
    lww, lww_values = {}, {}
    for key in lww_keys(merge):
        best = None
        for i, st in enumerate(states):
            item = syncs[i].lww.get(key)
            t = (0, b"", ub(V(st.get(key)))) if item is None else (integer(item.get("n")), ub(item.get("dev")), ub(item.get("v")))
            if best is None or t > best[0]:
                best = (t, i)
        i = best[1]
        if key in syncs[i].lww:
            lww[key] = syncs[i].lww[key]
        lww_values[key] = states[i].get(key)
    for k, v in ls.lww.items():
        lww.setdefault(k, v)
    seen = dict(ls.pub["seen"])
    for p in accepted:
        if "implausible-seq " + p["device"] in notices:
            continue
        had = seen.get(p["device"])
        if had is None or had[0] < p["seq"]:
            seen[p["device"]] = (p["seq"], p["ident"][:16])
    s = Sync(live["state"])
    s.devices, s.removed, s.lww, s.merge, s.forgot = devices, removed, lww, merge, forgot
    s.pub = dict(s.pub, seen=seen)
    result = [(k, v) for k, v in live["state"].pairs]
    keys = sorted({k for st in states for k in st.keys()})
    added = []
    for key in keys:
        cls = None if key in KNOWN else merge.get(key, "local")
        if key == "sync":
            value = s.json()
        elif key == "rotation":
            value = merge_rotation(states, forgot)
        elif key in LWW_KEYS or cls == "lww":
            value = lww_values.get(key)
        elif key == "formatUpdates":
            value = union_value(states, key, True)
        elif cls == "union":
            present = [st.get(key) for st in states if key in st]
            value = union_value(states, key, False) if all(isinstance(x, list) for x in present) else local_value(states, key)
        else:
            value = local_value(states, key)
        idx = [j for j, (k, _) in enumerate(result) if k == key]
        if value is None:
            result = [(k, v) for k, v in result if k != key]
        elif idx:
            result[idx[0]] = (key, value)
        else:
            added.append((key, value))
    return Obj(result + added)


def merge_rotation(states, forgot):
    since = None
    for st in states:
        r = st.get("rotation")
        if r is not None and (forgot is None or instant(forgot) < instant(r.get("since"))):
            since = later(since, r.get("since"))
    if since is None:
        return None
    ids = set()
    for st in states:
        r = st.get("rotation")
        if r is not None and r.get("since") == since:
            ids |= set(r.get("entries") or [])
    return Obj([("since", since), ("entries", sorted(ids))])


def card_hint(value):
    if value is None:
        return ""
    digits = [c for c in value.decode("utf-8") if "0" <= c <= "9"]
    return "".join(digits[-4:]) if len(digits) >= 4 else ""


def apply_settings(inp, state, entries, secrets):
    on = state.get("cardNumberHint") is not False
    item = state.get("sync").get("lww").get("cardNumberHint")
    at = item.get("at") if item is not None else None
    for k in list(entries):
        e = entries[k]
        if read_only(e) or rev_of(e) >= MAX:
            continue
        fields, changed = [], False
        for f in e.get("fields") or []:
            h = f.get("hint")
            if isinstance(h, str):
                want = (card_hint(secrets.get(f.get("secret"))) if on and f.get("role") == "card.number"
                        else h if on else "")
                if want != h:
                    f = with_(f, "hint", want)
                    changed = True
            fields.append(f)
        if changed:
            rev = rev_of(e) + 1
            n = with_(with_(with_(e, "fields", fields), "rev", num(rev)), "updated", later(e.get("updated"), at))
            m = read_meta(ext(e).get("sync"))
            vv = dict(m["vv"])
            vv[inp["localDevice"]] = min(MAX, vv.get(inp["localDevice"], 0) + 1)
            if len(vv) > 32:
                if on:
                    continue
                raise Refused("vector-full")
            entries[k] = with_meta(n, dict(m, vv=vv, rev=rev))


def merge_keyring(inp, inputs, entries):
    union = {}
    for s in inputs:
        for k in s["keyring"]:
            p = kparams(k)
            if p in union and union[p]["key"] != k["key"]:
                raise Refused("keyring-conflict")
            union.setdefault(p, k)
    v = inp["vault"]
    own = "%s/%d/%d/%d" % (v["tokenSalt"], v["m"], v["t"], v["p"])
    needed = {token_params(t) for e in entries.values() for t in tokens(e)} - {own, None}
    order = [kparams(k) for k in inputs[0]["keyring"]]
    order += [p for p in sorted(union) if p not in order]
    out = [union[p] for p in order if p in needed]
    if len(out) > 160:
        raise Refused("keyring-full")
    return out


# ---------------------------------------------------------------------------- 10

def merge_slots(live, ls, accepted):
    removed, slots, holders, removers = set(ls.removed), {}, {}, {}
    for s in [live] + accepted:
        ss = ls if s is live else Sync(s["state"])
        removed |= ss.removed
        for i in ss.removed:
            removers.setdefault(i, set()).add(s["device"])
        for x in s["slots"]:
            slots.setdefault(x["id"], x)
            holders.setdefault(x["id"], set()).add(s["device"])
    live_ids = sorted(x["id"] for x in live["slots"])
    candidate = sorted(set(slots) - removed)
    pending = [{"change": "add", "id": i, "kind": slots[i]["kind"], "from": sorted(holders[i])}
               for i in candidate if i not in live_ids]
    pending += [{"change": "remove", "id": i, "kind": slots[i]["kind"], "from": sorted(removers.get(i, ()))}
                for i in live_ids if i not in candidate]
    pending.sort(key=lambda p: p["id"])
    decision = None
    if pending:
        count = lambda kind: sum(1 for i in candidate if slots[i]["kind"] == kind)
        if count(1) > 1:
            decision = "two-masters"
        elif count(3) > 1:
            decision = "two-recovery"
        elif count(3) != 1 or count(1) + count(2) == 0:
            decision = "slot-set"
    return {"live": live_ids, "candidate": candidate, "removedSlots": sorted(removed), "pending": pending,
            "decision": decision}


# ---------------------------------------------------------------------------- the merge (5.1)

def records_json(entries, tombstones, secrets, headers, copies, refs_from):
    out_secrets, out_atts = {}, {}
    for eid in sorted(entries):
        for s in secret_refs(entries[eid]):
            out_secrets[s] = {"entry": eid, "aad": eid + "/secret/" + s, "value": secrets[s].hex()}
        for a in attachment_refs(entries[eid]):
            h = headers[a]
            n = integer(h.get("chunks"))
            out_atts[a] = {"entry": eid, "aad": "attachment/%s/%s" % (eid, a), "header": text(h),
                           "chunkAads": ["chunk/%s/%d/%d" % (a, i, n) for i in range(n)]}
    return {"entries": {k: text(entries[k]) for k in sorted(entries)},
            "tombstones": {k: text(tombstones[k]) for k in sorted(tombstones)},
            "secrets": {k: out_secrets[k] for k in sorted(out_secrets)},
            "attachments": {k: out_atts[k] for k in sorted(out_atts)},
            "copies": [{"id": c[0], "of": c[1], "why": c[2]} for c in sorted(copies)]}


def merge(inp):
    if not valid_sync(inp["live"]["state"]):
        return {"refused": "damaged-state", "excluded": []}
    live = materialise(inp)
    ls = Sync(live["state"])
    notices, excluded = [], []
    accepted = select(inp, live, ls, excluded, notices)
    ex = [{"device": d, "seq": s, "reason": r} for d, s, r in sorted(excluded, key=lambda x: (x[0], x[1]))]
    inputs = [live] + accepted
    try:
        if len(ls.removed) > 64:
            raise Refused("removed-slots-full")
        secrets, headers = {}, {}
        for s in inputs:
            for k, v in s["secrets"].items():
                secrets.setdefault(k, v)
            for k, v in s["attachments"].items():
                headers.setdefault(k, v)
        ids, taken = set(), set()
        for s in inputs:
            ids |= set(s["entries"]) | set(s["tombstones"])
        taken = set(ids)
        entries, tombstones, copies = {}, {}, []
        maker = Copies(inp["kSync"], taken, secrets, headers, entries, copies)
        for i in sorted(ids):
            merge_id(i, inputs, entries, tombstones, maker)
        state = merge_state(inp, live, ls, accepted, notices)
        apply_settings(inp, state, entries, secrets)
        size = sum(integer(headers[a].get("size")) for e in entries.values() for a in attachment_refs(e))
        keyring = merge_keyring(inp, inputs, entries)
        slots = merge_slots(live, ls, accepted)
        if size > 33554432:
            raise Refused("attachment-limit")
        if any(len(canonical(e)) > 16320 for e in entries.values()):
            raise Refused("record-limit")
        if len(canonical(state.get("sync"))) > 12000 or len(canonical(state)) > 16320:
            raise Refused("state-too-large")
    except Refused as r:
        return {"refused": str(r), "excluded": ex}
    out = {"refused": None, "excluded": ex}
    out.update(records_json(entries, tombstones, secrets, headers, copies, None))
    out["keyring"] = keyring
    out["state"] = text(state)
    out["slots"] = slots
    out["notices"] = sorted(notices)
    return out


# ---------------------------------------------------------------------------- 13.4

def without_check_mark(entry):
    e = ext(entry)
    if e.get("rotationDone") is None or "rotationDone" in (entry.get("crit") or []):
        return entry
    return with_(entry, "ext", Obj([(k, v) for k, v in e.pairs if k != "rotationDone"]))


def catch_up(inp):
    k = hkdf_expand(bytes.fromhex(inp["recordKey"]), b"seed-perm-pw-mgr/v1/sync/rekey-copies", 64)
    local, now = inp["localDevice"], inp["now"]
    former, auth, fv = read_snapshot(inp["former"]), read_snapshot(inp["authority"]), inp["formerVault"]
    secrets, headers = dict(former["secrets"]), dict(former["attachments"])
    entries = dict(auth["entries"])
    copies, carried, not_added = [], [], []

    def another(x):
        return any(s in auth["secrets"] and auth["secrets"][s] != former["secrets"][s] for s in secret_refs(x)) or any(
            a in auth["attachments"] and canonical(auth["attachments"][a]) != canonical(former["attachments"][a])
            for a in attachment_refs(x))

    def copy(i, x, shared):
        before = len(copies)
        maker.make(i, x, "rekey", shared, now)
        if len(copies) == before:
            not_added.append(i)

    maker = Copies(k, set(auth["entries"]) | set(auth["tombstones"]), secrets, headers, entries, copies)
    for i in sorted(former["entries"]):
        mine = former["entries"][i]
        mm, mh = effective(mine, local), H(mine)
        mine = without_check_mark(mine)
        if i in auth["entries"]:
            theirs = auth["entries"][i]
            tm, th = effective(theirs, auth["device"]), H(theirs)
            if th != mh and not dominates(tm, th, mm, mh) or another(mine):
                copy(i, mine, {a for a in attachment_refs(theirs) if a in former["attachments"]
                               and canonical(former["attachments"][a]) == canonical(auth["attachments"][a])})
        elif i in auth["tombstones"]:
            t = auth["tombstones"][i]
            tm = tomb_meta(t)
            dom = dominates(tm, H(t), mm, mh) if tm is not None else fallback(t, mine)
            if not dom or another(mine):
                copy(i, mine, None)
        elif any(s in auth["secrets"] for s in secret_refs(mine)) or any(a in auth["attachments"] for a in attachment_refs(mine)):
            copy(i, mine, None)
        else:
            entries[i] = with_meta(mine, meta({}, [H(mine)], rev_of(mine), rekey=now))
            carried.append(i)
    listed = [i for i in sorted(former["tombstones"]) if i in auth["entries"]]
    secrets.update(auth["secrets"])  # the added entries name none of these ids
    headers.update(auth["attachments"])
    out = records_json(entries, auth["tombstones"], secrets, headers, copies, None)
    keys = [dict(x) for x in auth["keyring"]]
    have = {kparams(x) for x in keys}
    needed = {token_params(t) for i in set(carried) | {c[0] for c in copies} for t in tokens(entries[i])} - {None}
    own = "%s/%d/%d/%d" % (fv["tokenSalt"], fv["m"], fv["t"], fv["p"])
    former_key_needed = own in needed and own not in have
    for x in former["keyring"]:
        if kparams(x) in needed and kparams(x) not in have:
            keys.append(dict(x))
            have.add(kparams(x))
    new_slots = sorted(x["id"] for x in auth["slots"])
    discarded = sorted(x["id"] for x in former["slots"] if x["id"] not in new_slots)
    s = Sync(auth["state"])
    s.slots = new_slots
    s.pub = {"dev": local, "epoch": auth["epoch"], "seq": 0, "at": None, "seen": {}}
    state = [(key, s.json() if key == "sync" else v) for key, v in auth["state"].pairs if key not in LOCAL_KEYS]
    state += [(key, v) for key, v in former["state"].pairs if key in LOCAL_KEYS]
    out.update({"carried": carried, "listedTombstones": listed, "notAdded": not_added, "discardedSlots": discarded, "keyring": keys,
                "formerKeyNeeded": former_key_needed, "slots": new_slots, "removedSlots": sorted(s.removed),
                "state": text(Obj(state))})
    return out


# ---------------------------------------------------------------------------- 13.3, 13.1, 10.3 to 10.5

def classify_epoch(own_vault, own, peer_vault, peer, opens_own):
    if own_vault != peer_vault:
        return "OTHER_VAULT"
    if peer[-1] == own[-1]:
        return "SAME"
    if peer[-1] in own:
        return "FORMER"
    if opens_own:
        return "OLD_MASTER"
    if own[-1] in peer:
        return "CATCH_UP"
    if any(e in peer for e in own):
        return "CONCURRENT"
    return "TOO_FAR_BEHIND" if len(peer) >= 16 else "NOT_EXTENDING"


def format_instant(t):
    y, mo, d, h, mi, s, nanos = t
    base = "%04d-%02d-%02dT%02d:%02d:%02d" % (y, mo, d, h, mi, s)
    if nanos == 0:
        return base + "Z"
    for digits in (3, 6, 9):
        if nanos % 10 ** (9 - digits) == 0:
            return base + "." + str(nanos // 10 ** (9 - digits)).rjust(digits, "0") + "Z"


def plus_ms(t):
    """The instant 1 ms later."""
    import datetime
    y, mo, d, h, mi, s, nanos = t
    total = nanos + 1_000_000
    if (y, mo, d, h, mi, s) == (9999, 12, 31, 23, 59, 59) and total >= 1_000_000_000:
        return (10000, 1, 1, 0, 0, 0, total - 1_000_000_000)
    dt = datetime.datetime(y, mo, d, h, mi, s) + datetime.timedelta(seconds=total // 1_000_000_000)
    return (dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second, total % 1_000_000_000)


LAST = (9999, 12, 31, 23, 59, 59, 999999999)


def new_created(now, replaced):
    c = instant(now)
    for r in replaced:
        c = max(c, plus_ms(instant(r)))
    return format_instant(min(c, LAST))


def record_removal(removed, i):
    out = sorted(set(removed) | {i})
    if len(out) > 64:
        raise Refused("removed-slots-full")
    return out


def confirm(live, removed, change, slot):
    nxt, rem = [], list(removed)
    for s in live:
        replaced = change == "add" and slot["kind"] in (1, 3) and s["kind"] == slot["kind"]
        dropped = change == "remove" and s["id"] == slot["id"]
        if replaced or dropped:
            rem = record_removal(rem, s["id"])
        else:
            nxt.append(s)
    if change == "add":
        nxt.append(slot)
    count = lambda kind: sum(1 for s in nxt if s["kind"] == kind)
    if count(1) > 1 or count(3) != 1 or count(1) + count(2) == 0:
        raise Refused("slot-set")
    return sorted(s["id"] for s in nxt), sorted(set(rem))


def forgot_after_rekey(forgot, since):
    return None if forgot is not None and since is not None and instant(forgot) >= instant(since) else forgot


def rekey_state(state, local, epoch, slots, since):
    s = Sync(state)
    s.chain = append_epoch(s.chain, epoch)
    s.since = since
    s.forgot = forgot_after_rekey(s.forgot, since)
    s.slots = list(slots)
    s.removed = set()
    s.lww = {k: with_(v, "n", num(0)) for k, v in s.lww.items()}
    s.pub = {"dev": local, "epoch": epoch, "seq": 0, "at": None, "seen": {}}
    out = with_(state, "rotation", Obj([("since", since), ("entries", [])]))
    return with_(out, "sync", s.json())


# ---------------------------------------------------------------------------- 14

def argon2_valid(m, t, p):
    return 65536 <= m <= 2097152 and 1 <= t <= 16 and 1 <= p <= 16 and 196608 <= m * t <= 8388608


def master_params_valid(b):
    if len(b) not in (40, 48) or b[0] != 1:
        return False
    m, t, p, flag = struct.unpack(">IBBB", b[33:40])
    return argon2_valid(m, t, p) and ((flag == 0 and len(b) == 40) or (flag == 1 and len(b) == 48))


def passkey_params_valid(b):
    if len(b) < 35 or b[0] != 1:
        return False
    n = struct.unpack(">H", b[1:3])[0]
    return 1 <= n <= 1023 and len(b) == 35 + n


class Bad(Exception):
    pass


def parse_unlock(b):
    if len(b) < 39:
        raise Bad("unlock-grammar")
    salt = b[:32]
    m, t, p, count = struct.unpack(">IBBB", b[32:39])
    if not argon2_valid(m, t, p):
        raise Bad("unlock-params")
    if count > 17:
        raise Bad("slot-count")
    pos, prev, masters, passkeys, slots = 39, None, 0, 0, []
    for _ in range(count):
        if len(b) - pos < 19:
            raise Bad("unlock-grammar")
        sid, kind = b[pos:pos + 16], b[pos + 16]
        if kind not in (1, 2):
            raise Bad("slot-kind")
        if prev is not None and prev >= sid:
            raise Bad("slot-order")
        prev = sid
        if kind == 1:
            masters += 1
            if masters > 1:
                raise Bad("two-masters")
        else:
            passkeys += 1
            if passkeys > 16:
                raise Bad("too-many-passkeys")
        plen = struct.unpack(">H", b[pos + 17:pos + 19])[0]
        pos += 19
        if plen > (48 if kind == 1 else 1058):
            raise Bad("slot-params")
        if len(b) - pos < plen + 2:
            raise Bad("unlock-grammar")
        params = b[pos:pos + plen]
        pos += plen
        if not (master_params_valid(params) if kind == 1 else passkey_params_valid(params)):
            raise Bad("slot-params")
        wlen = struct.unpack(">H", b[pos:pos + 2])[0]
        pos += 2
        if wlen != 161:
            raise Bad("wrapped-length")
        if len(b) - pos < 161:
            raise Bad("unlock-grammar")
        slots.append((sid, kind, params, b[pos:pos + 161]))
        pos += 161
    if pos != len(b):
        raise Bad("unlock-grammar")
    return {"salt": salt, "m": m, "t": t, "p": p, "slots": slots}


def read_envelope(f, key):
    if len(f) < 64:
        raise Bad("truncated")
    if f[:8] != b"hlsync2\0":
        raise Bad("magic")
    seq = struct.unpack(">Q", f[20:28])[0]
    if seq < 1 or seq > MAX:
        raise Bad("seq")
    ulen = struct.unpack(">I", f[60:64])[0]
    if ulen > 32768 or 64 + ulen + 8 + 64 > len(f):
        raise Bad("unlock-length")
    unlock = parse_unlock(f[64:64 + ulen])
    hlen = 64 + ulen + 8
    plen = struct.unpack(">Q", f[64 + ulen:hlen])[0]
    if plen != len(f) - hlen - 64 or plen > 134217728:
        raise Bad("payload-length")
    if f[8:16] != sha256(unlock["salt"])[:8]:
        raise Bad("epoch")
    tag = hmac.new(key, f[:hlen] + f[hlen + 64:], hashlib.sha512).digest()
    if not hmac.compare_digest(tag, f[hlen:hlen + 64]):
        raise Bad("tag")
    return hlen


def encode_unlock(salt, m, t, p, slots):
    out = salt + struct.pack(">IBBB", m, t, p, len(slots))
    for sid, kind, params, wrapped in slots:
        out += sid + bytes([kind]) + struct.pack(">H", len(params)) + params + struct.pack(">H", len(wrapped)) + wrapped
    return out


def candidates(files, registered):
    first, rest = [], []
    for f in files:
        m = re.fullmatch(r"([0-9a-f]{8})\.hlsync", f["name"])
        (first if m and (registered is None or m.group(1) in registered) else rest).append(f)
    out, seen = [], set()
    for f in sorted(first, key=lambda f: ub(f["name"])) + sorted(rest, key=lambda f: ub(f["name"])):
        if len(out) == 3:
            break
        k = (f["epoch"], f["slotId"], f["params"])
        if k not in seen:
            seen.add(k)
            out.append({"file": f["name"], "epoch": f["epoch"], "slotId": f["slotId"], "params": f["params"]})
    return out


# ---------------------------------------------------------------------------- 15

def largest():
    mx = "9999-12-31T23:59:59.999999999Z"
    ext_sync = meta_json(meta({"%08x" % i: MAX for i in range(32)}, ["%016x" % i for i in range(8)], MAX,
                              "00000000-0000-4000-8000-000000000000", "purge", mx))
    ext_bytes = 1 + len(b'"sync":') + len(canonical(ext_sync))
    devices = {"%08x" % i: Obj([("label", '"' * 24), ("labelAt", mx), ("added", mx)]) for i in range(32)}
    s = Sync.__new__(Sync)
    s.vault, s.chain, s.since, s.devices = "0" * 64, ["%016x" % i for i in range(16)], mx, devices
    s.slots = ["%032x" % i for i in range(34)]
    s.removed = {"%032x" % (0x1000 + i) for i in range(64)}
    s.lww = {k: lww_item(MAX, "%08x" % 0, "%016x" % 0, mx) for k in LWW_KEYS}
    s.merge, s.forgot = {}, mx
    s.pub = {"dev": "%08x" % 0, "epoch": "%016x" % 0, "seq": MAX, "at": mx,
             "seen": {"%08x" % i: (MAX, "%016x" % 0) for i in range(1, 32)}}
    state = s.json()
    return {"extSync": text(ext_sync), "extSyncBytes": ext_bytes, "entryBytes": 14837 + ext_bytes,
            "syncState": text(state), "syncStateBytes": len(canonical(state))}


# ---------------------------------------------------------------------------- checks

def check(name, got, want):
    if got != want:
        FAILURES.append("%s:\n  got  %s\n  want %s" % (name, json.dumps(got, sort_keys=True)[:2000],
                                                      json.dumps(want, sort_keys=True)[:2000]))


def read_input(n):
    inp = {"kSync": bytes.fromhex(n["kSync"]), "localDevice": n["localDevice"], "now": n["now"], "vault": n["vault"],
           "live": read_snapshot(n["live"]), "peers": [read_snapshot(p) for p in n["peers"]]}
    if "index" in n:
        inp["index"] = n["index"]
    return inp


def main():
    global F7
    folder = sys.argv[1] if len(sys.argv) > 1 else os.path.dirname(os.path.abspath(__file__))
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location("check_format7_vectors", os.path.join(folder, "check_format7_vectors.py"))
    F7 = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(F7)
    with open(os.path.join(folder, "sync-merge-vectors.json"), encoding="utf-8") as f:
        d = json.load(f)
    k = bytes.fromhex(d["kSync"])
    count = 0
    for v in d["derivedIds"]:
        check(v["name"], derived(k, v["purpose"], *v["inputs"]), v["id"])
        count += 1
    for v in d["contentHashes"]:
        check(v["name"], H(parse(v["json"])), v["hash"])
        count += 1
    for v in d["valueHashes"]:
        check("V " + str(v["json"]), V(None if v["json"] is None else parse('{"x":%s}' % v["json"]).get("x")), v["v"])
        count += 1
    for v in d["merge"]:
        check(v["name"], merge(read_input(v["input"])), v["result"])
        count += 1
    for v in d["catchUp"]:
        check(v["name"], catch_up(v["input"]), v["result"])
        count += 1
    for v in d["epochs"]:
        check(v["name"], classify_epoch(v["ownVault"], v["ownChain"], v["peerVault"], v["peerChain"],
                                        v["opensOwnMaster"]), v["verdict"])
        count += 1
    for v in d["epochAppend"]:
        check(v["name"], append_epoch(v["chain"], v["epoch"]), v["result"])
        count += 1
    for v in d["sequences"]["peer"]:
        check(v["name"], peer_verdict(v["seenSeq"], v["seenIdent"], v["seq"], v["ident"]), v["verdict"])
        count += 1
    for v in d["sequences"]["own"]:
        check(v["name"], own_verdict(v["lastPublished"], v["publishes"], v["seq"], v["ident"]), v["verdict"])
        count += 1
    sc = d["slotChanges"]
    for v in sc["newCreated"]:
        check(v["name"], new_created(v["now"], v["replaced"]), v["created"])
        count += 1
    for v in sc["recordRemoval"]:
        try:
            got = {"result": record_removal(v["removedSlots"], v["id"]), "refused": None}
        except Refused as r:
            got = {"result": None, "refused": str(r)}
        check(v["name"], got, {"result": v["result"], "refused": v["refused"]})
        count += 1
    for v in sc["confirm"]:
        try:
            slots, rem = confirm(v["live"], v["removedSlots"], v["change"], v["slot"])
            got = {"slots": slots, "resultRemovedSlots": rem, "refused": None}
        except Refused as r:
            got = {"slots": None, "resultRemovedSlots": None, "refused": str(r)}
        check(v["name"], got, {"slots": v["slots"], "resultRemovedSlots": v["resultRemovedSlots"],
                               "refused": v["refused"]})
        count += 1
    for v in sc["rekeyState"]:
        check(v["name"], text(rekey_state(parse(v["state"]), v["localDevice"], v["epoch"], v["slots"], v["since"])),
              v["result"])
        count += 1
    for v in d["envelope"]:
        key = k_snap(bytes.fromhex(v["recordKey"]))
        check(v["name"] + " K_snap", key.hex(), v["snapshotKey"])
        unlock, payload = bytes.fromhex(v["unlock"]), bytes.fromhex(v["payload"])
        header = (b"hlsync2\0" + sha256(unlock[:32])[:8] + bytes.fromhex(v["dev"]) + struct.pack(">Q", v["seq"])
                  + bytes.fromhex(v["ident"]) + struct.pack(">I", len(unlock)) + unlock + struct.pack(">Q", len(payload)))
        tag = hmac.new(key, header + payload, hashlib.sha512).digest()
        check(v["name"] + " epoch", sha256(unlock[:32])[:8].hex(), v["epoch"])
        check(v["name"] + " tag", tag.hex(), v["tag"])
        check(v["name"] + " file", (header + tag + payload).hex(), v["file"])
        try:
            read_envelope(bytes.fromhex(v["file"]), key)
        except Bad as b:
            FAILURES.append("%s: refused %s" % (v["name"], b))
        count += 1
    for v in d["envelopeInvalid"]:
        try:
            read_envelope(bytes.fromhex(v["file"]), bytes.fromhex(v["snapshotKey"]))
            got = None
        except Bad as b:
            got = str(b)
        check(v["name"], got, v["reason"])
        count += 1
    for v in d["unlockMatch"]:
        u = parse_unlock(bytes.fromhex(v["unlock"]))
        p = v["payload"]
        ps = sorted((bytes.fromhex(s["id"]), s["kind"], bytes.fromhex(s["params"]), bytes.fromhex(s["wrapped"]))
                    for s in p["slots"] if s["kind"] in (1, 2))
        got = (u["salt"] == bytes.fromhex(p["tokenSalt"]) and (u["m"], u["t"], u["p"]) == (p["m"], p["t"], p["p"])
               and u["slots"] == ps)
        check(v["name"], got, v["matches"])
        check(v["name"] + " encoding", encode_unlock(u["salt"], u["m"], u["t"], u["p"], u["slots"]).hex(), v["unlock"])
        count += 1
    for v in d["unlockCandidates"]:
        check(v["name"], candidates(v["files"], None if v["registered"] is None else set(v["registered"])),
              v["candidates"])
        count += 1
    check("L1", largest(), d["limits"])
    count += 1
    if d["limits"]["entryBytes"] > 16320 or d["limits"]["syncStateBytes"] > 12000:
        FAILURES.append("L1: a largest value is above its bound")
    if FAILURES:
        for failure in FAILURES:
            print("MISMATCH " + failure)
        sys.exit(1)
    print("sync-merge-vectors.json: {} vectors match".format(count))


if __name__ == "__main__":
    main()
