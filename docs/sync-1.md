# Sync 1: merge specification

*Status: specification of the merge of [folder sync](concepts/folder-sync.md) (revision 4). The app
uses it since phase 1 for `ext.sync` on every edit and for the manual merge of a conflict copy
(section 18). This document fixes, independently of the Java code, what a device computes
when it merges snapshots of one vault, and the envelope a snapshot travels in, so that a second
implementation (the planned Rust core) reproduces it from the text and the vectors. The reasons are in
the concept; "FS 5.3" below refers to its sections, "F7 §9" to
[docs/vault-format-7.md](vault-format-7.md). The Java reference is the package `app.hatchlock.sync`; where
it and this text disagree, that is a bug in one of them. Known-answer vectors pin every rule (section 16).*

What is not here: reading and writing the exchange folder (FS 3), the sync cycle and its budgets (FS 3.4),
SQLite and the verification of a payload (FS 3.6 steps 5 to 7, F7 §18.2), the user interface. Those are
phases 1 to 3 of the concept (FS 14). The merge works on the **plaintext model** of section 4: records
already opened and verified.

## 1. Conventions

* As F7 §1: `||` concatenation, integers unsigned and big-endian, hex lower case, labels ASCII.
* JSON is format 7 JSON (F7 §8): parsed by the reader rules of F7 §8.1, written in the canonical form of
  F7 §8.4, number literals inside undefined values kept as written.
* An *instant* is F7 §8.2 (year 0001 to 9999, a valid date, seconds 00 to 59: no leap second); instants
  are compared as points in time (not as text). A value that is not such an instant is not an instant,
  wherever this text asks for one.
* "Bytes" of a string is its UTF-8. Strings compared "as bytes" are compared as unsigned byte strings, a
  proper prefix first. Hex strings of equal length compare the same as text.
* A *device id* is 8 lower-case hex digits (4 bytes). A *content hash* is 16 lower-case hex digits.
* `MAX` is 2^53 − 1 = 9 007 199 254 740 991.

## 2. Hashes, keys and derived ids

| Name | Definition |
|---|---|
| `H(x)` | the **content hash** of an entry or tombstone JSON `x`: the first 8 bytes, as 16 hex digits, of `SHA-512` of the canonical form of `x` with the member `sync` removed from its top-level `ext` (only there; other members of `ext` stay in their order) |
| `V(v)` | the **value hash** of a setting: the first 8 bytes, as 16 hex digits, of `SHA-256` of the canonical form of the JSON value `v`; of the empty byte string if the setting is absent |
| `epoch(s)` | the **epoch** of a token salt `s`: the first 8 bytes of `SHA-256(s)`; 16 hex digits in JSON, 8 bytes in the envelope |
| `K_sync` | the 32 bytes of `sync.vault` (section 8) |
| `K_snap` | `HKDF-Expand(RK, "seed-perm-pw-mgr/v1/sync/snapshot", 64)` (F7 §2, `RK` of F7 §6) |
| `K_rekey` | `HKDF-Expand(RK, "seed-perm-pw-mgr/v1/sync/rekey-copies", 64)`, `RK` that of the new epoch: in the place of `K_sync` for the copies of a catch-up (13.4) |

**Derived ids** (FS 4.3):

```
derived(purpose, inputs) = UUID form of the first 16 bytes of
    HMAC-SHA-512(K_sync, "seed-perm-pw-mgr/v1/sync/derived-id\0" || purpose || "\0" || inputs)
    with byte 6 = (byte 6 & 0x0f) | 0x40 and byte 8 = (byte 8 & 0x3f) | 0x80
```

For the copies of a catch-up, `K_rekey` takes the place of `K_sync` (13.4). `purpose` is ASCII. `inputs` is the concatenation, without separator, of the ASCII texts of its parts: an
id as its 36-character canonical UUID, a content hash as its 16 hex digits. The purposes:

| Purpose | Inputs | Names |
|---|---|---|
| `copy` | entry id, `H(loser)` | a conflict copy (6.5) |
| `copy-secret` | copy id, secret id | a secret of a copy |
| `copy-attachment` | copy id, attachment id | an attachment (header and chunks) of a copy |

The UUID form is the canonical UUID of F7 §1 (8-4-4-4-12 lower-case hex digits). Two devices that compute
the same derived id do not reuse an id; it is the same record.

## 3. `ext.sync`

An optional member `sync` of the `ext` of an entry and of a tombstone (FS 4.1). Never named in `crit`.

### 3.1 Form

An object with these members, in this canonical order; `vv`, `base` and `rev` are required, the others
optional, **no other member**:

| Member | Form |
|---|---|
| `vv` | object, 0 to 32 members; each key a device id, each value an integer (F7 §8.2) from 1 to `MAX` |
| `base` | array of 1 to 8 distinct content hashes |
| `rev` | integer from 1 to `MAX` |
| `copy` | object with exactly the members `of` (a canonical UUID) and `why` (`"edit"`, `"purge"` or `"rekey"`), in that order |
| `rekey` | an instant |

A value of `ext.sync` that breaks this form is **invalid**: the version is treated exactly like one
without `ext.sync` (section 6.2). It is not damage and refuses nothing. The keys of `vv` and the items of
`base` may be in any order; the reader treats them as a map and a set.

### 3.2 Writing

* **Canonical form:** the members in the order of 3.1; `vv` sorted by device id; `base` sorted; `copy` as
  `of`, `why`. Writers always write this form.
* **Position:** a writer that sets `ext.sync` replaces the value of an existing member `sync` in place;
  if `ext` has no `sync`, it is appended as the last member of `ext`. Every other member of `ext` keeps its
  position and its literal text (F7 §12 rule 1).
* `ext.sync` alone is not content: writing it changes neither `rev` nor `updated` (amends F7 §9.8).
* **A full vector:** an edit by a device that a vector of 32 members does not name writes no 33rd member,
  which would make `ext.sync` invalid (3.1). The entry starts a new vector: `"vv":{}`, `base` =
  `[H(the edited entry)]`, `rev` its `rev`, `copy` and `rekey` kept. A purge by such a device keeps in the
  tombstone the entry's stored `vv` and `base` as they are. Either way a version that a full count would
  have replaced may come back as a conflict copy; none is lost, since neither dominates a version its
  writer had not seen, and no other version dominates the edited entry.
* **Saturation:** every increment of a vector component (6.2, 7.4, 9.5) or of an `lww` counter (9.3)
  stops at `MAX`.
* **Joins:** the *join* of vectors is the member-wise maximum (absent members count 0). The join of bases
  is their union; if it has more than 8 items, the 8 smallest (as text) are kept.

## 4. The model

The merge is a function of plaintext records. An **input** is one vault:

| Part | Content |
|---|---|
| `device` | the publisher's device id; for the live vault, this device's |
| `epoch` | `epoch` of the vault's `token_salt` |
| `seq`, `ident` | of a snapshot: the sequence number (1 to `MAX`) and `ident` (64 hex digits) of its authenticated header (section 14) |
| `generation` | of the live vault: its manifest generation (F7 §18) |
| entries | id → entry JSON (F7 §9) |
| tombstones | id → tombstone JSON (F7 §13.3) |
| secrets | id → plaintext (F7 §10) |
| attachments | id → header JSON (F7 §14.2); chunks are not part of the model (their bytes are checked at the pull, FS 3.6 step 7) |
| slots | per slot: id, kind, `params` and the `created` of its meta (F7 §4) |
| keyring | the keys of F7 §15: salt, `m`, `t`, `p`, key |
| state | the state record JSON (F7 §16), which holds the key `sync` (section 8) |

**One merge** takes: `K_sync`, this device's id, `now` (an instant, the device's clock; used only where
this text says so), the live vault's token salt and parameters, the **live vault**, optionally the
**sync index** (section 7.4), and the **peers**: the snapshots pulled and authenticated in this cycle.
Every input has passed the reader rules of format 7.

**The result** is either a **refusal** (a reason, section 5.4; the live vault stays as it was) or: the
entries, tombstones, secrets (each with its referring entry), attachment headers (each with its referring
entry), the conflict copies made (id, `of`, `why`), the keyring, the state record, the slot outcome
(section 10) and notices. In both cases, the list of **excluded** snapshots with their reasons (5.2).
Excluded snapshots, copies and notices are listed sorted (excluded by device id, then `seq`; copies by
id; notices as text).

## 5. The merge

### 5.1 Steps

The steps run in this order, in one write transaction of the live vault (FS 5.1):

1. **Materialise** the live vault (section 6.1, 7.4, 9.3, 9.4, 10.1, 13.2).
2. **Select** the peers that take part (5.2). The *inputs* are then the materialised live vault followed
   by the accepted peers, sorted by device id and then `seq`.
3. **Entries and tombstones**, for every id that is an entry or a tombstone in any input, in ascending
   order of the id (sections 6 and 7).
4. **The state record** (sections 8 and 9), then the **settings** re-applied to the entries (9.5).
5. **Secrets and attachments** follow the resulting entries (7.5); the **keyring** (9.6); the **slots**
   (section 10).
6. **Limits** (5.4). A broken limit refuses the whole merge.

### 5.2 Which snapshots take part

Each peer, in the order of step 2, is excluded with the first reason that applies:

| Reason | Condition |
|---|---|
| `damaged-state` | its state key `sync` breaks the form of 8.1 |
| `other-vault` | its `sync.vault` differs from the live vault's |
| `other-epoch` | its `epoch` differs from the live vault's (after materialisation); such files go to section 13, never into a merge |
| `own-id` | its device id is this device's (FS 3.3; the engine decides by 11.2 what it is) |
| `removed-device` | the live vault's registry (`sync.devices`) holds its device id as a removed stub |
| `older`, `reused-seq`, `already-merged` | its sequence number, by section 11.1, against the live vault's `sync.pub.seen` |

A peer whose sequence number is `IMPLAUSIBLE` (11.1) takes part, is not recorded in `seen` (9.1) and gives
the notice `implausible-seq <device>`.

Then, over the peers left: **`damaged`** — a peer is excluded if it holds a secret, an attachment header
or a slot whose id the live vault also holds with other content (secrets: other bytes; headers: other
canonical bytes; slots: another kind, `params` or `created`), or an id that the live vault does not hold
and that another of these peers holds with other content (then every peer that holds that id is
excluded). Secrets and attachments are immutable (F7 §10, §14.2): one id with two contents is damage
(FS 5.6). An engine may merge excluded peers afterwards, one by one: a merge with fewer peers is a valid merge
(FS 5.11).

Then **capacity**, peer by peer in the order of step 2, starting from the live vault's slots, its
`removedSlots` and the ids of its registry; a peer that passes adds its slots, its `removedSlots` and its
registry ids to these sets, a peer that does not is excluded and adds nothing:

| Reason | Condition, with this peer added |
|---|---|
| `removed-slots-full` | the union of `removedSlots` holds more than 64 ids |
| `too-many-passkeys` | the slots (union by id) minus the removed ids hold more than 16 passkey slots |
| `too-many-device-slots` | … more than 16 device slots |
| `too-many-devices` | the union of registry ids holds more than 32 ids |

### 5.3 Notices

`implausible-seq <device>` (5.2), `new-device <device>` (a device id in the merged registry, not a removed
stub, that the live vault's registry did not hold; FS 5.8 step 4) and `this-device-removed` (the merged
registry holds this device as a removed stub; FS 3.3).

### 5.4 Refusals

The merge is refused, and nothing is written, with the first reason that applies:

| Reason | Condition |
|---|---|
| `damaged-state` | the live vault's state key `sync` breaks the form of 8.1 (checked before materialisation) |
| `removed-slots-full` | the materialised live vault records more than 64 removed slot ids (a writer without sync removed slots, 10.1) |
| `vector-full` | a vector of the result has more than 32 members: a join in 6.4 or 7.1, or the count of 9.5 |
| `keyring-conflict` | two inputs hold one `(salt, m, t, p)` with different keys (9.6) |
| `keyring-full` | the resulting keyring has more than 160 keys |
| `attachment-limit` | the sum of `size` over the resulting attachment headers exceeds 33 554 432 (F7 §14.1) |
| `record-limit` | a resulting entry's canonical form exceeds 16 320 bytes |
| `state-too-large` | the canonical form of the resulting `sync` exceeds 12 000 bytes, or the state record 16 320 |

## 6. Entries

### 6.1 Materialisation of the live vault's entries

For every entry `x` of the live vault, its `ext.sync` is set to `effective(x, this device)` (6.2). Only
`ext.sync` changes (3.2).

### 6.2 Effective vector

`effective(x, publisher)` of a version `x` (an entry JSON) written by `publisher`:

* `ext.sync` absent, invalid (3.1) or with `rev` greater than `x.rev`: `{"vv":{}, "base":[H(x)], "rev": x.rev}`
  (`copy` and `rekey` dropped);
* `ext.sync.rev` less than `x.rev` (a writer without sync edited it): the same `ext.sync` with
  `vv[publisher]` increased by `x.rev − ext.sync.rev` and `rev` set to `x.rev`;
* otherwise `ext.sync` as it is.

The publisher of a peer's version is the peer's device id; of the live vault's, this device.

### 6.3 Dominance and order

`a ≥ b` (a version or tombstone `a` dominates `b`), with their effective `ext.sync` and content hashes:

1. every item of `b.base` is an item of `a.base`;
2. `a.vv[d] ≥ b.vv[d]` for every member `d` of `b.vv` (absent counts 0);
3. `a.vv ≠ b.vv`, or `H(a) = H(b)`.

The **order key** of a version is `(updated, rev, H)`: `updated` as an instant, then `rev` as an integer,
then `H` as text; the largest wins.

### 6.4 One id

For an id that is an entry in at least one input and a tombstone in none:

1. **Versions:** the entry of each input that holds it, with its effective `ext.sync` (6.2).
2. **Combine** versions with the same `H`: one version, whose JSON is that of the version with the
   smallest canonical form (as bytes, `ext.sync` included), `vv` the join, `base` the join, `rev` its
   own, `rekey` the latest of the group, and `copy` that of the version with the smallest canonical form
   among those that have one (none if none has).
3. **Maximal versions:** those that no other version of step 2 dominates.
4. **One maximal version:** it is the result.
5. **Several:** the **winner** is the one with the largest order key. Every other maximal version becomes
   a conflict copy with `why = "edit"` (6.5), with the winner's attachment ids as the *shared* ones.
6. **The result** is the winner's JSON with `ext.sync` = `vv` the join of every maximal version's `vv`,
   `base` the join of their bases, `rev` the winner's `rev`, `copy` the winner's (if any), `rekey` the
   latest of every maximal version's (if any). If the join of `vv` has more than 32 members, the merge is
   refused (`vector-full`).

For an id with a tombstone in any input, section 7.

### 6.5 Conflict copies

`copy(entry id, loser, why, shared, rekey)` makes a copy of the version `loser` (its JSON as combined in
6.4 step 2, `ext.sync` as there):

1. `copy id = derived("copy", entry id, H(loser))`. If the copy id is an entry or a tombstone of any
   input, or an entry of the result already, **nothing is made**.
2. Every secret reference of the loser (F7 §10.1: `secret`, the `secret` of every history item, the
   `secret` and every item of `secrets` of every field) is replaced by
   `derived("copy-secret", copy id, secret id)`; the new secret holds the plaintext of the old one.
3. The loser's `attachments`: an attachment id in `shared` is **dropped** from the copy, unless the loser
   is read-only (F7 §12 rule 3: an unknown `kind`, or a non-empty `crit` on the entry, a field or a URL
   object). Every other one is replaced by `{"id": derived("copy-attachment", copy id, attachment id)}`,
   in its position; the new header is the old one (same `digest`, FS 5.4).
4. `ext.sync` of the copy = `{"vv":{}, "base":[H(c)], "rev": loser.rev, "copy":{"of": entry id, "why":
   why}}`, plus `"rekey": rekey` if given, where `c` is the copy's JSON after steps 2 and 3. Everything
   else (`rev`, `created`, `updated`, `trashed`, `title`, `ext` and `crit`) is the loser's.

A copy is listed in the result's copies.

## 7. Tombstones

### 7.1 Joining tombstones

The **effective `ext.sync` of a tombstone** `t` is its `ext.sync` if that is valid (3.1) and its `rev`
equals `t.rev`; otherwise the tombstone has none and is a *fallback tombstone* (7.3).

For an id with tombstones in one or more inputs, the result's tombstone is the one with the largest
`(deleted, rev, SHA-512 of its canonical form without ext.sync)` (an instant, an integer, then the 64
bytes as bytes). If at least one of the tombstones has an effective `ext.sync`, the result's `ext.sync` is
set (3.2) to `vv` the join and `base` the join over those that have one, `rev` the chosen tombstone's,
`copy` the chosen tombstone's own if it has an effective one, `rekey` the latest. Otherwise the chosen
tombstone is kept as it is.

### 7.2 Tombstones and versions

Every version of the id (6.4 step 1) is **deleted** if the joined tombstone has an `ext.sync` and
dominates it (6.3, with `H` of the joined tombstone), or if any fallback tombstone of the id dominates it
by 7.3. With the remaining versions, steps 2 and 3 of 6.4 give the maximal versions; **each** of them
becomes a conflict copy with `why = "purge"` and no shared attachments (6.5). The id itself stays a
tombstone; no entry with it is written.

### 7.3 Fallback

A fallback tombstone `t` dominates a version `v` if `v.rev < t.rev` and `v.updated ≤ t.deleted`
(instants), and nothing else.

**Order dependence.** The rule belongs to the fallback tombstone as an input. Once a merge has joined it
with a tombstone that has an `ext.sync` (7.1), the result carries that `ext.sync` and is no fallback
tombstone any more: a version that arrives later and that only the fallback rule would have deleted is
then kept as a `purge` copy (vectors L3a, L3b). The difference is a spurious copy, never a lost edit.

### 7.4 Materialisation from the sync index

The **sync index** (FS 5.5) is an application file of this device: the `sync.pub.seq` and the manifest
generation at its writing, and per entry id a vector and bases. It **applies** if its `seq` equals the
live vault's `sync.pub.seq` (after 13.2), the live vault's generation is not smaller than the index's,
and materialisation found no re-key (13.2).

For every tombstone of the live vault without an effective `ext.sync` whose id the applying index knows,
`ext.sync` is set to `{"vv": index vv with this device's member + 1, "base": index bases, "rev": t.rev}`; if that makes
more than 32 members, `vv` is the index's as it is (3.2).
Others stay fallback tombstones.

**Engine scope.** The engine passes an index only for a vault that certainly comes from the commit it was written with,
and leaves out entries for which this device gave out a higher counter since (FS 5.5). A vector that claims more than the
purge had seen would delete an edit; a missing one only leaves the fallback.

### 7.5 Secrets and attachments

**Adoption.** Where a result record equals a peer's record (same id, same plaintext, same aad), the
engine may take the peer's sealed bytes over unchanged, but only if that plaintext is already in the
canonical form of F7 §8.4; otherwise it writes the record anew in canonical form (F7 §19). The merge
result of this text is always the canonical form, so both ways give the same plaintext.

The result holds exactly the secrets and attachment headers that the resulting entries (copies included)
refer to, each with its referring entry: the secret with id `s` referred to by entry `e` is sealed with
aad `e || "/secret/" || s`, a header with `"attachment/" || e || "/" || a`, the chunks of attachment `a`
with `"chunk/" || a || "/" || dec(n) || "/" || dec(chunks)` (F7 §7.1). The plaintext comes from any input
that holds the id (5.2 makes them agree) or, for a derived id, from the record it copies. Records nobody
refers to are not in the result.

## 8. The state key `sync`

### 8.1 Members

| Member | Form |
|---|---|
| `vault` | 64 hex digits: the sync id (`K_sync`) |
| `epoch` | `{"chain": [epochs, oldest first, 1 to 16], "since": instant}`; `since` optional |
| `devices` | device id → `{"label": string, "labelAt": instant, "added": instant}` or a removed stub `{"removed": instant}` |
| `slots` | optional: sorted hex slot ids (32 digits) |
| `removedSlots` | sorted hex slot ids, at most 64 |
| `lww` | state key → `{"n": integer, "dev": device id, "v": value hash, "at": instant}` |
| `merge` | state key → `"lww"`, `"union"` or `"local"` |
| `forgot` | an instant or `null` |
| `pub` | `{"dev", "epoch", "seq", "at" (optional), "seen": {device id → {"seq", "ident" (16 hex)}}}` |

**Reader rule.** `sync` is an object with the members `vault`, `epoch`, `devices`, `removedSlots`,
`lww`, `merge`, `forgot` and `pub` (`slots` optional; other members are ignored), and:

* `vault` 64 hex digits; `epoch` an object with exactly `chain` (an array of 1 to 16 epochs of 16 hex
  digits) and optionally `since` (an instant);
* `devices`: every key a device id; every value either exactly `{"removed"}` with an instant, or exactly
  `label`, `labelAt`, `added`, with `label` a string of at most 48 bytes in its canonical form (quotes
  not counted) and the two others instants;
* `slots` (if present) and `removedSlots`: arrays of 32 hex digits;
* `lww`: every value exactly `n` (an integer 0 to `MAX`), `dev` (a device id), `v` (16 hex digits), `at`
  (an instant);
* `merge`: every value `"lww"`, `"union"` or `"local"`; `forgot`: `null` or an instant;
* `pub`: exactly `dev` (a device id), `epoch` (16 hex digits), `seq` (an integer 0 to `MAX`), `seen`, and
  optionally `at` (an instant); every key of `seen` a device id, every value exactly `seq` (1 to `MAX`)
  and `ident` (16 hex digits).

The counts of `devices` and `removedSlots` are bounded by 5.2 and 5.4, not here.

### 8.2 Canonical form

The members in the order of 8.1; `chain` in its order; `devices`, `lww`, `merge` and `seen` sorted by key;
`slots` and `removedSlots` sorted; device records as `label`, `labelAt`, `added` (or `removed`);
`lww` items as `n`, `dev`, `v`, `at`; `pub` as `dev`, `epoch`, `seq`, `at`, `seen`; `seen` items as
`seq`, `ident`; `forgot` written as `null` when absent. Writers always write this form; other members are
not written (a later revision of this specification that adds one says how it merges).

### 8.3 Merging `sync`

| Member | Result |
|---|---|
| `vault` | equal in every input (5.2) |
| `epoch` | the live vault's |
| `devices` | union by id; per id: a removed stub if any input has one, with the earliest `removed`; else `label` and `labelAt` of the record with the largest `(labelAt, label as bytes)`, and the earliest `added` |
| `slots` | the live vault's (local) |
| `removedSlots` | the union over the inputs |
| `lww` | per key as 9.2; the live vault's items for keys that are not merged as `lww` stay |
| `merge` | the union; a key declared with two different classes becomes `"local"` |
| `forgot` | the latest over the inputs (`null` is earlier than every instant) |
| `pub` | the live vault's, with `seen[d]` set to `{seq, first 16 hex digits of ident}` for every accepted peer `d` that is not `IMPLAUSIBLE`, if `seen[d]` is absent or smaller (if one device has two accepted files, the larger number) |

## 9. The state record

### 9.1 Classes

| Key | Class |
|---|---|
| `sync` | section 8 |
| `rotation` | 9.4 |
| `cardNumberHint`, `browserAccess` | `lww` (9.2) |
| `formatUpdates` | union of the items (by canonical bytes), ordered by `at` (instant), then `from` (integer), then canonical bytes; absent if no input has it |
| `migratedFrom`, `migratedAt`, `recoveryCode`, `preUpdateBackups` | `local` |
| any other key | the class the merged `merge` declares for it; undeclared: `local` |

* **`local`:** the live vault's value. If the live vault lacks the key: for the `local` keys of format
  7 above, absent (they describe this device's file); for any other key, the value with the smallest
  canonical form (as bytes) among the inputs that have it.
* **`union`** (declared): if every input's value of the key is an array, the union of the items by
  canonical bytes, ordered by canonical bytes; else as `local`.
* **Order of the result:** the live vault's keys in their order, each with its merged value (a key whose
  merged value is absent is removed); then keys the live vault lacks, sorted by key.

### 9.2 Last writer wins

For each key merged as `lww`: every input contributes `(n, dev, v)` from its `sync.lww.<key>`, or
`(0, "", V(its value))` if it has none. The input with the largest triple (`n` as an integer, then `dev`
and `v` as bytes) gives the value (absent if that input lacks the key) and its `lww` item (none if it had
none). No clock is compared; `at` is shown only.

A sync-aware writer that changes such a setting writes `lww.<key> = {"n": the live vault's n + 1 (or 1),
"dev": this device, "v": V(new value), "at": now}`, after it applied 13.2 (without 9.4) and 9.3 to the live state.

### 9.3 Materialisation of settings

For every key merged as `lww` (by the live vault's `merge`) whose `lww` item the live vault has, if
`V(value)` differs from the item's `v` (a writer without sync changed it), the item becomes
`{"n": n + 1, "dev": this device, "v": V(value), "at": now}`. Without an item nothing is recorded.

### 9.4 `rotation`, `epoch.since` and `forgot`

Materialisation: if the live vault has `rotation`, `epoch.since` becomes its `since`; otherwise, if
`epoch.since` is set and `forgot` is `null` or earlier, `forgot` becomes `epoch.since` (a forget step by a
writer without sync, FS 5.9).

Merge: with `forgot` the merged value (8.3), the result has `rotation` if some input has one whose `since`
is later than `forgot` (or `forgot` is `null`): `since` the latest such, `entries` the sorted union of
the `entries` of the inputs' rotations with that `since`. Otherwise the result has none. A `rotation` without
`since` counts as none.

### 9.5 Settings re-applied

After 9.2, with the merged `cardNumberHint` (absent means `true`):

* merged `false`: in every resulting entry that is not read-only, every field with a non-empty `hint`
  gets `hint = ""`;
* merged `true`: in every resulting entry that is not read-only, every field
  with a `hint` and role `card.number` gets the hint of F7 §9.3.1 computed from its secret (the last four
  ASCII digits of the value, or `""`), whatever the live vault had: an entry may come from a vault without
  hints (vector T11).

An entry changed so gets `rev + 1`, `updated` = the later of its `updated` and the `at` of the merged
`lww.cardNumberHint` item (its `updated` if there is no item), and `ext.sync` with this device's member
+ 1 and `rev` the new `rev`. An entry whose `rev` is `MAX` is skipped, and with `true` also one
whose vector has no room for this device (T12): a missing hint refuses no merge. The byte limit of F7 §9.9 does not
apply to the fill. `now` is not used: devices that re-apply the setting with the same merged `lww` item to the same
version write the same content, so that their versions combine (6.4 step 2) instead of becoming conflict copies
(vectors T8, T9). With different items `updated` can differ, which costs a copy, never an edit.

### 9.6 Keyring

The union of the inputs' keys by `(salt, m, t, p)`; one `(salt, m, t, p)` with two different keys
refuses the merge (`keyring-conflict`). The result keeps the keys some token of a resulting entry
(`token` and the history's tokens, F7 §17) needs: a token whose salt and parameters are not the live
vault's token salt and parameters. Order: the live vault's keys in their order, then the others sorted
by `salt/m/t/p` (salt hex, the numbers in decimal, joined by `/`). More than 160: `keyring-full`.

## 10. Slots

Slots are never changed by a merge. A slot change from another device is **held** until the user confirms
it on this device (FS 5.8).

### 10.1 Materialisation

If the live vault's `sync.slots` is present, every id in it that is not a slot of the live vault is added
to `removedSlots` (a writer without sync removed it). Then `sync.slots` is set to the live vault's slot
ids. (Not after a re-key found by 13.2.)

### 10.2 Candidate and pending changes

* `removed` = the union of `removedSlots` over the inputs.
* `candidate` = the union of the inputs' slot ids, minus `removed`.
* **Pending:** every id of `candidate` that is not a live slot is a pending `add`, with the sorted device
  ids of the inputs that hold it; every live slot that is not in `candidate` is a pending `remove`, with
  the sorted device ids of the inputs whose `removedSlots` names it. Pending changes are listed by id.
* **Decision:** if there is a pending change and the candidate holds more than one master: `two-masters`;
  else more than one recovery slot: `two-recovery`; else not exactly one recovery slot, or neither a
  master nor a passkey: `slot-set` (F7 §4.6). Otherwise none. Nothing is decided by `created`, a sequence
  number or a clock.

The result's slot outcome: the live slot ids (unchanged), `candidate`, `removed` and the pending changes
with the decision. `sync.slots` and the live slots stay as they are.

**Engine scope.** Keeping pending changes between merges is the engine's (in the sync index, FS 5.8 step 4): per device
that brought them, replaced by its next merged snapshot, until a change is applied, an added slot is in `removedSlots`,
or the epoch ends. The merge itself recomputes the pending changes from its inputs every time.

### 10.3 Confirmation

When the user confirms a pending change (the new master typed and opening the pending slot; "Was this
you?" for the rest):

* `add` of a master or a recovery slot removes the live slot of the same kind; `add` of another kind adds;
* `remove` removes the slot;
* keeping one's own master or recovery slot instead of a pending `add` of the same kind records the id of that `add`, and
  changes no slot;
* every slot that leaves is recorded (10.4); the result must satisfy F7 §4.6, else the confirmation is
  refused (`slot-set`).

The live vault is brought up to date first (10.1), also without any snapshot: the confirmation sets `sync.slots` to the new
slot ids, which would hide an unrecorded removal from the next merge.

### 10.4 Recording removals

A sync-aware writer that removes a slot adds its id to `removedSlots` in the same transaction; if that
would make more than 64, the change is refused (`removed-slots-full`; the message offers the re-key,
which empties the list, 13.1).

### 10.5 `created`

A new slot written with sync gets `created = max(now, c + 1 ms)` over the `created` `c` of every slot it
replaces, but never later than `9999-12-31T23:59:59.999999999Z` (then exactly that), written as F7 §8.2
writes instants (no fraction if zero, else 3, 6 or 9 digits).

## 11. Sequence numbers

Sequence numbers and `seen` are per epoch (13.1 resets them).

### 11.1 A peer's number

With `s` the peer's recorded `seen` (number and 16-hex ident; none: number 0) and the file's `seq` and
`ident`:

| Verdict | Condition |
|---|---|
| `IMPLAUSIBLE` | nothing recorded and `seq > 2^20`; or `seq − s.seq > 2^20` |
| `MERGE` | nothing recorded (and `seq ≤ 2^20`); or `seq > s.seq` (and not implausible) |
| `OLDER` | `seq < s.seq` |
| `KNOWN` (`already-merged`) | `seq = s.seq` and the first 16 hex digits of `ident` equal `s.ident` |
| `REUSED` (`reused-seq`) | `seq = s.seq` and another ident |

**One number, two idents in one merge.** If files that pass every check of FS 3.6 name one device with one `seq` and
different idents, only the one with the smallest ident (as bytes) takes part; the others count as `REUSED`. The choice
does not depend on the order of the files, so that every device that sees both takes the same one. Files of one device
with different numbers all take part, each compared with the recorded number.

### 11.2 A file with this device's id

With this device's last published number `L` (0 if none in this epoch) and its last (up to 16) publishes
`(seq, ident)`:

| Verdict | Condition, in this order |
|---|---|
| `SPLIT` | a publish has this `seq` with another `ident` |
| `ROLLBACK` | `seq < L`: an old copy of this device's file; not merged, published again; deleted if it is a copy (by `seq` and `ident`) of one of the publishes |
| `OWN_COPY` | `seq = L` and the last publish has this `ident`: a sync tool's copy of the current file, deleted (FS 3.7) |
| `SPLIT` | `seq = L` with another `ident` |
| `IMPLAUSIBLE` | `seq − L > 2^20` (reported, no split prompt) |
| `SPLIT` | otherwise (`seq > L`): another device publishes with this id (FS 3.3) |

## 12. Device registry

Merged as 8.3. A device that finds itself a removed stub stops syncing (notice `this-device-removed`).

## 13. Epochs

### 13.1 A re-key on this device

The state after a re-key: `epoch.chain` with the new epoch appended (the oldest dropped while more than
16), `epoch.since` and `rotation.since` the re-key's time (`rotation.entries` `[]`), `removedSlots` empty,
`slots` the new slot ids, every `lww.<key>.n` 0, `pub = {"dev": this device, "epoch": the new epoch,
"seq": 0, "seen": {}}`; `forgot` `null` unless it is before the re-key's time (a later one would end
the new rotation list by 9.4). A former re-key that the chain lacks is recorded
first (13.2, without 9.3 and 9.4). Never refused for
`removedSlots` (FS 5.8 step 7).

### 13.2 Materialisation of a re-key

If the live vault's epoch is not the last element of `epoch.chain` (a re-key by a writer without sync),
materialisation appends it (dropping the oldest beyond 16), sets `pub` as in 13.1, empties
`removedSlots`, sets every `lww.<key>.n` to 0 and `slots` to the live slot ids, sets `forgot` to `null` unless it
is before `rotation.since` (if the vault has one), and then applies 9.3 and 9.4. 10.1 does not record removals
then, and the sync index does not apply (7.4).

### 13.3 Classifying a peer's chain

For a peer whose (authenticated) state names `vault` and `chain`, against this device's, the first that
applies:

| Verdict | Condition |
|---|---|
| `OTHER_VAULT` | another `vault` |
| `SAME` | the same last element |
| `FORMER` | the peer's last element is in this device's chain: never read (FS 7.2) |
| `OLD_MASTER` | the passphrase that opened the peer's master slot also opens this device's master: refused (FS 7.2 step 3) |
| `CATCH_UP` | this device's last element is in the peer's chain (before its last): the catch-up may follow, after the user confirmed (FS 7.2 step 5) |
| `CONCURRENT` | another element of this device's chain is in the peer's: the user picks (FS 7.3) |
| `TOO_FAR_BEHIND` | no common element and the peer's chain has 16 elements: join again (FS 7.2 step 4) |
| `NOT_EXTENDING` | no common element |

`OLD_MASTER` is known, and refuses, as soon as a slot opens, before the peer's state is read; a master that another device set in the own
epoch and that waits for the user (10.2) counts as this device's too.

### 13.4 Catch-up

Both inputs' `sync` must pass 8.1 (else the file is damaged and there is no catch-up). Inputs: this
device's live vault of the former epoch (the *former*), its token salt and parameters, the
new epoch's snapshot (the *authority*), `K_sync`, this device's id and `now`. The authority decides
everything but the former's entries:

* **Entries:** the authority's, unchanged. Then for every entry `x` of the former, with
  `effective(x, this device)`:
  * the authority holds an entry with the id: nothing if `H` is equal or the authority's version
    (effective with the authority's device) dominates `x`; otherwise a copy (6.5) of `x` with
    `why = "rekey"`, the authority's attachment ids shared, and `rekey = now`;
  * the authority holds a tombstone with the id: nothing if it dominates `x` (by its effective
    `ext.sync`, or as a fallback tombstone by 7.3); otherwise a copy with `why = "rekey"`, nothing shared,
    `rekey = now`;
  * neither: `x` is **carried** under its own id, with `ext.sync` = `{"vv":{}, "base":[H(x)], "rev":
    x.rev, "rekey": now}`: its former vector is dropped, it starts a lineage of its own.

  Before it is copied or carried, `x` loses `ext.rotationDone` (F7 §12.2) unless its `crit` names it: a mark made under the former
  key must not keep the entry off the rotation list. `H(x)` above, for the base of a carried entry and the id of a copy, is that of `x`
  without it; what `x` is compared with is not.

  The input check of 5.2 for ids with two contents does not apply here: an entry that no rule excludes may be lost by it. Instead:
  * if the authority holds another secret value or attachment header under an id that `x` names, `x` is not equal to or dominated by
    anything (`H` covers only the ids): a copy;
  * if neither an entry nor a tombstone has the id of `x`, but the authority holds a secret or an attachment that `x` names, `x` is not
    carried but copied, so that its ids are its own;
  * a copy is made from the former's values, and of the authority's attachment ids only those with an equal header are shared.

  If the id of a copy is an entry or a tombstone of the authority already, no copy is made (6.5), and `x` is **listed** as not added.

  The ids of these copies, their secrets and attachments are derived as in 6.5, but with `K_rekey` instead of `K_sync`. Whoever has the
  former key has `K_sync` and could otherwise put something under the id of a copy before it is made. Every device that catches up
  into the same epoch still makes the same ids. They differ from those of an ordinary merge: an edit that the authority holds as a
  `purge` copy already, or held as one and deleted, is added once more.

  No former version ever wins: a former vector is self-asserted (FS 7.2, R2). Copies are made by 6.5
  against the ids of the authority's entries and tombstones.
* **Tombstones:** the authority's. A former tombstone whose id is an entry of the authority is **listed**
  for review, never applied.
* **Secrets and attachments:** as 7.5 over the result: the authority's entries with the authority's values, the others with the former's.
* **Slots and `removedSlots`:** the authority's. Former slot ids that are not the authority's are
  **listed** as discarded.
* **Keyring:** the authority's, then (in the order of the former's keyring, if not present) the former's
  keys that a token of a carried entry or a copy needs. If such a token uses the former vault's own token
  salt and parameters, the result says so (*former key needed*): the engine adds the former `DK` under
  them. If the authority holds another key under the parameters of such a token, or the keyring has no room for it, there is no
  catch-up: the entry would show a wrong password. Nor is there one if an added entry becomes larger than a record. The refusal
  names the entry, so that the user can purge it.
* **State:** the authority's keys in their order, except the `local` keys of 9.1, which are the former's
  (appended in its order); in `sync`: `slots` the authority's slot ids, `pub` reset as in 13.1 with the
  authority's epoch.

## 14. The envelope

### 14.1 Layout

```
file    = header || tag (64) || payload
header  = "hlsync2\0" (8) || epoch (8) || dev (4) || seq (8) || ident (32)
          || unlock length (4) || unlock || payload length (8)
tag     = HMAC-SHA-512(K_snap, header || payload)
```

`epoch = epoch(token_salt of unlock)`; `dev` the publisher's device id; `seq` 1 to `MAX`; `ident` the
SHA-256 of the payload's manifest record (FS 3.2); `payload` the format 7 vault file.

### 14.2 The `unlock` block

```
unlock = token_salt (32) || m (4) || t (1) || p (1) || slot count (1)
         || for each slot: id (16) || kind (1) || params length (2) || params || wrapped length (2) || wrapped
```

Its slots are the payload's master and passkey slots (kinds 1 and 2), sorted by id as unsigned bytes.

### 14.3 Reading a file

A reader checks, in this order, and refuses with the first reason that applies; nothing is derived from a
key before step 8:

1. `truncated`: fewer than 64 bytes (the fixed part up to and including `unlock length`).
2. `magic`: the first 8 bytes are not `hlsync2\0`.
3. `seq`: `seq` is 0 or greater than `MAX`.
4. `unlock-length`: `unlock length` > 32 768, or `64 + unlock length + 8 + 64` > the file size.
5. The `unlock` block, by its grammar, reading left to right:
   * `unlock-grammar`: fewer than 39 bytes;
   * `unlock-params`: `m`, `t`, `p` outside F7 §2;
   * `slot-count`: more than 17;
   * then per slot: `unlock-grammar` if fewer than 19 bytes remain; `slot-kind` if `kind` is not 1 or 2;
     `slot-order` if its id is not greater than the previous slot's (as unsigned bytes; equal ids
     included); `two-masters` at a second master; `too-many-passkeys` at a 17th passkey;
     `slot-params` if `params length` exceeds 48 (master) or 1 058 (passkey); `unlock-grammar` if fewer
     than `params length` + 2 bytes remain; `slot-params` if `params` is not a valid F7 §4.2 encoding of
     its kind with version 1 (master: 40 bytes with flag 0 or 48 with flag 1, Argon2id parameters within
     F7 §2; passkey: credential id length 1 to 1 023 and total length 35 + n); `wrapped-length` if
     `wrapped length` is not 161; `unlock-grammar` if fewer than 161 bytes remain;
   * `unlock-grammar`: bytes remain after the last slot (a count smaller than the slots, or an
     `unlock length` longer than the block; a larger count or a shorter length is a missing slot, above).
6. `payload-length`: `payload length` ≠ file size − header length − 64, or greater than 134 217 728.
7. `epoch`: `epoch` ≠ `epoch(token_salt)` of the block.
8. `tag`: the tag, compared in constant time, is not `HMAC-SHA-512(K_snap, header || payload)`.

A device that lacks the epoch's key (FS 7.2, 8.2) opens a master slot of the block (14.5) to derive `RK`
and `K_snap` before step 8; the slot's aad is computed from the block (F7 §4.3).

### 14.4 The block against the payload

After the tag, once the payload is opened (FS 3.6 step 6): the block must equal the payload's `vault` row
(`token_salt`, `m`, `t`, `p`) and its slots of kinds 1 and 2 sorted by id, each with the same id, kind,
`params` and `wrapped`; other slots (recovery, device) are not in the block.

### 14.5 Which slots a typed passphrase is tried on

Files are ordered: first the files whose name is `<device id>.hlsync` with a device id of this device's
registry (when joining, with no registry: every such name), sorted by name as bytes; then all others,
sorted by name as bytes. Going down this list, each file's master slot is a candidate unless an earlier
candidate had the same `(epoch, slot id, params)`; at most **3** candidates are tried per typed
passphrase, the first that opens ends the search (when joining: the search in its epoch, FS 8.2). One run is tried
on every distinct `wrapped` that files carry for this slot. For a catch-up (FS 7.2) only files count whose epoch is not in this
device's chain, and the first snapshot whose tag is right and whose chain is `CATCH_UP` or `CONCURRENT` (13.3) ends the search; a slot
that opens a file that fails there is followed by the next candidate. When joining or catching up, a slot is no candidate if its key file is missing, or
if it needs more memory than F7's default and the user did not pick its file.

## 15. Limits

| Value | Bound | Largest (vector L1) |
|---|---|---|
| `ext.sync` with its key and separator (`,"sync":` + value) | — | 1 204 bytes; an entry within the byte limit of F7 §9.9 (14 837) then takes at most 16 041 < 16 320 |
| `sync` (canonical) | 12 000 bytes (writer rule, 5.4) | 11 273 bytes, with `merge` empty |
| vector members | 32 | |
| bases | 8 | |
| `removedSlots` | 64 | |
| device registry ids | 32 | |
| epochs in the chain | 16 | |
| snapshot payload | 134 217 728 bytes | |
| `unlock` block | 32 768 bytes | |

The largest `ext.sync` has 32 members with value `MAX`, 8 bases, `rev` `MAX`, `copy` with `why` of 5
letters and `rekey` with 9 fraction digits. The largest `sync` has 32 devices with labels of 48 bytes in
their canonical form and instants of 9 fraction digits, 16 epochs, 34 slot ids, 64 removed ids, both
`lww` keys with `n` `MAX`, `forgot`, and `pub` with `seq` `MAX`, `at` and `seen` for 31 devices.
Declared merge classes (`merge`) are not bounded by this text; each costs its key and class.

## 16. Vectors

`src/test/resources/vectors/sync-merge-vectors.json` (format in the README of that folder), checked by
`SyncMergeVectorsTest` (Java) and recomputed by `check_sync_vectors.py` (Python standard library only):

| Group | Cases (FS 13.1) |
|---|---|
| `derivedIds`, `contentHashes`, `valueHashes` | D1; `H` with and without `ext.sync`, number literals; `V` |
| `merge` | M1–M24 (M13 in the tombstone group; M23 invalid instants, M24 saturation), M21a–d (index, fallback, index of a later generation); MAT1–4 (materialisation); X1–X5 (exclusions, malformed `sync` in a snapshot and in the live vault); Q1; L2 (attachment limit); L3a, L3b (the fallback after a join); S1–S6, S8, S9a, S9b, S10; T1–T12 (T8, T9: a setting re-applied on two devices, and their results merged without a copy; T10: local keys); K1, K2 |
| `catchUp` | E4, E5, E8, E9 and a carried entry |
| `epochs`, `epochAppend` | E1, E2, E3, E6, E7, same and former epochs |
| `sequences` | Q1 and every verdict of 11.1 and 11.2 |
| `slotChanges` | S7 (`created`), S9 (a full list refused, the re-key state), S8 and S6 confirmations |
| `envelope`, `envelopeInvalid`, `unlockMatch` | N1, N3, N5 and every refusal of 14.3 |
| `unlockCandidates` | N6 |
| `limits` | L1 |

Not in this file yet: N2 (`ident` of a snapshot made by `VACUUM INTO`) and N4 (opening an envelope's
master slot with Argon2id) need SQLite and Argon2id and come with the folder engine (FS 14, phase 2); the
Argon2id and slot constructions themselves are pinned by `crypto-vectors.json` and
`format6-vectors.json`.

## 17. Choices made by this specification

Where the concept leaves room, this text decides (conservatively: a spurious copy or a held change rather
than a lost edit or an applied one):

1. **Inputs of derived ids** are the ASCII texts of ids and hashes (2).
2. **An invalid `ext.sync`** (3.1), unknown members included, counts as absent: at worst a spurious copy.
3. **A tombstone's `ext.sync`** counts only if its `rev` equals the tombstone's (7.1); else the fallback.
4. **`V` of an absent setting** is the hash of the empty string (2), so that "absent" and every value are
   distinct.
5. **Combining** equal content picks the JSON with the smallest canonical form (6.4).
6. **Damage between peers** (one id, two contents, none of them the live vault's) excludes every peer
   holding it (5.2): the merge cannot tell which is right.
7. **Capacity exclusions** follow the order of device ids (5.2), so that the live vault decides
   deterministically which snapshot brings the excess.
8. **Several maximal versions next to a tombstone** each become a `purge` copy (7.2).
9. **The catch-up treats the authority's tombstone as its version** (13.4): a former version it
   dominates is not carried; a former tombstone of an id the authority does not hold changes nothing.
10. **Settings re-applied** clear hints when the result is `false` and fill the missing ones whenever it is
    `true`, whatever the live vault had before (9.5).
11. **Identity split by the last 16 publishes**: a number equal to one of them with another `ident` is a
    split even when smaller than the last; a copy of an earlier publish is a rollback, deleted (11.2).
12. **Unknown `local` keys the live vault lacks** take the value with the smallest canonical form; the
    `local` keys of format 7 are never taken from a peer (9.1).
13. **The re-key materialised** (13.2) resets the publisher block and empties `removedSlots`, as a re-key
    on this device does (FS 7.2).
14. **`added` of a device** is the earliest of the inputs' (8.3); the concept names only `label`.
15. **Members of `sync` this text does not define** are not written (8.2); a later revision defines how
    its own members merge.
16. **Vector S1 of the concept** ("`{M2,R1}`") predates the hold of FS 5.8 step 4: here `{M2,R1}` is the
    candidate, and the live slots stay `{M1,R1}` with the change pending until confirmed (10.2, 10.3).
17. **Refusal codes and their order** (5.4, 14.3) are fixed by this text so that two implementations
    report the same reason; the concept names only the conditions.
18. **Settings re-applied write `updated` from the setting's `at`** (9.5), not from the clock, so that
    re-application is deterministic; `at` is still never compared to decide a winner.
19. **A malformed `sync`** excludes that snapshot (`damaged-state`) and, in the live vault, refuses the
    merge (5.2, 5.4).

## 18. The manual merge of a conflict copy (FS 8.4)

The merge of a conflict copy of a live vault is section 5 with two inputs, the live vault and the copy
(`LocalMerge.mergeCopy`). The copy has no envelope, no sequence number and possibly no state key
`sync`, so before section 5:

1. **Live vault without `sync`:** it gets `{"vault": <32 new random bytes>, "epoch": {"chain": [its
   epoch], "since": <rotation.since if any>}, "devices": {}, "slots": <its slot ids>, "removedSlots":
   [], "lww": {}, "merge": {}, "forgot": null, "pub": {"dev": <this device>, "epoch": <its epoch>,
   "seq": 0, "seen": {}}}`, written with the result. A live `sync` that breaks 8.1 refuses
   (`damaged-state`).
2. **The copy's `sync`:** without one (or one that breaks 8.1) it gets the same form with its own
   slots; with one, it is kept, but with an empty
   `devices` if its `vault` is not the live vault's (its devices sync another vault), and its
   settings are brought up to date as 5.1 does it only for the live vault: if its epoch is not the last of `epoch.chain`,
   13.2 is applied to it (without 9.4), then 9.3 with `D` (below) as the device and the live vault's `merge`. In both cases its `vault` is replaced by the live vault's and its `pub`
   by `{"dev": D, "epoch": <its epoch>, "seq": 0, "seen": {}}`.
3. **The copy as a peer:** device `D` = the first 4 bytes, as hex, of SHA-256 of the ASCII bytes
   `seed-perm-pw-mgr/v1/sync/manual-copy\0` followed by the copy's `ident` (64 hex digits of the SHA-256
   of its manifest record); if that equals this device's id, its last hex digit is replaced by `1` if it
   is `0`, else by `0`. `seq` = 1.
4. **After section 5:** the result's `sync.pub` is replaced by the materialised live vault's: a manual
   merge records no sequence number.

An excluded copy (5.2) refuses the merge as a whole; the vault and the app enforce the rest (the copy
read like a snapshot, FS 3.6 steps 0, 1, 5 to 7; slots never changed; one transaction).
