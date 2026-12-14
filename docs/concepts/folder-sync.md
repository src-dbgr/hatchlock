# Concept: synchronising a vault through a shared folder

*Status: draft, December 2026 (revision 1: the findings of the author's attacker review and of
one independent adversarial review folded in, section 12). Not built. Section numbers of the form
"DESIGN 9.4" refer to [DESIGN.md](../../DESIGN.md), "F7 §16" to the specification
[docs/vault-format-7.md](../vault-format-7.md), "EM2 9.1" to the concept
[entry-model-2.md](entry-model-2.md) and "UR 15.5" to the concept
[unlock-and-recovery.md](unlock-and-recovery.md).*

Users keep one vault on two or three computers today by putting the vault folder into iCloud
Drive, Dropbox, OneDrive, Syncthing or a network share. That works as long as only one computer
writes at a time. Otherwise the sync service keeps one file and sets the other aside as a
*conflict copy* (`vault (conflicted copy 2026-12-24).db`, `vault 2.db`,
`vault.sync-conflict-…db`). The edits in that copy are stranded: Hatchlock lists such files
(DESIGN 9.4) but cannot bring their changes back. The sync service may also upload a file in the
middle of a transaction, replace a file while it is open, or restore an old copy.

This concept makes sync a feature of Hatchlock without a Hatchlock server. A plain folder that
some other tool copies between computers carries encrypted snapshots, one per device. Each device
merges the others' snapshots into its own local vault by deterministic rules. Format 7 was
designed for this (EM2 9.1): stable ids, a revision per entry, tombstones, immutable secrets and
attachments, and unknown properties that travel with the entry.

## 1. Goals and non-goals

Goals:

1. **One vault on several devices** of the same person, through a folder that a sync tool copies
   (iCloud Drive, Dropbox, OneDrive, Google Drive, Nextcloud, Syncthing) or that several computers
   mount (SMB, NFS). Hatchlock makes no network requests of its own.
2. **No lost edits.** Concurrent changes on two devices are merged. Where two versions of one
   entry cannot both be kept in one entry, both are kept as two entries, and the user is told.
3. **Deterministic merge.** Every device computes the same result from the same inputs, so that
   devices converge and do not undo each other. A second implementation (the Rust core, UR 17.10)
   reproduces it from the text and the vectors.
4. **Rollback and tampering are harmless.** An old, damaged or crafted file in the folder can
   delay sync. It can never take back a change that a device has already merged, bring back a
   removed slot or a deleted entry, or plant data, unless the file was made with the vault's data
   key.
5. **Key changes travel.** A new master passphrase, key file or recovery code reaches the other
   devices. A re-key on one device while another is offline ends with every device on the new
   key, without merging anything from the former key that the user has not seen.
6. **SQLite is never used in the sync folder** (section 2).
7. **Format 7 stays format 7.** Everything the sync stores fits into the extension points of
   format 7 (F7 §19 rule 4): an `ext` key and a state key. Older 2.x versions keep reading and
   writing a synced vault without damaging it.

Non-goals:

* **A Hatchlock server, an account, push notifications.** Sync is as fast as the folder tool.
* **Sharing between people.** Every device holds the data key `DK`, so every device can read
  everything and write anything. There is no per-device access control and no per-entry sharing.
  A device is removed for good only by a re-key (7.4).
* **Field-level merge** of two concurrent versions of one entry. That needs the common ancestor,
  which no device stores (15, question 2).
* **Freshness.** Without a server nobody can prove that a file is the newest. A device can tell
  when another device's file goes backwards, and how old the newest change of each device is
  (section 6); it cannot force a frozen folder to deliver.
* **Mobile access to the folder.** The iOS app reaches the folder through the system's file
  provider; how is decided by the native-app work.

## 2. Why the vault file itself is not synced

Today's way, a vault `.db` inside the synced folder, has problems that no care on Hatchlock's side
removes:

| Problem | Cause |
|---|---|
| A torn or mixed file on the other device | A sync client may upload `vault.db` while a transaction writes it, or upload `vault.db` and `vault.db-journal` at different times. The other device then gets pages of two states, or a hot journal that belongs to another file. The manifest check (F7 §18.2) refuses such a file, so nothing is accepted silently, but the device cannot open the vault until a whole copy arrives. |
| Writes lost under an open connection | Clients replace a file by renaming a new one over it. A process that has the old file open keeps reading and writing the old inode. Its next commit goes to a file that no longer has a name. |
| Conflict copies | Two devices commit while offline. The service keeps one file and renames the other. |
| Locks do not cross devices | SQLite's locks are local. On SMB and NFS they are often unreliable or disabled. The local lock files of Hatchlock (DESIGN 9.4) are local by design. |
| Write-ahead logging | A WAL database keeps committed transactions in `-wal` and its index in `-shm` (shared memory, `mmap`). A client that copies `vault.db` without the matching `-wal` loses commits or yields a corrupt database; `-shm` on a network file system breaks SQLite's locking. Format 7 forbids WAL (F7 §3); readers refuse a WAL file and every later format keeps `DELETE` (F7 §20, UR 15.6). That rule stays, and this concept relies on it. |
| Placeholders | iCloud Drive and OneDrive may evict a file and leave a placeholder (`.vault.db.icloud`). Opening the vault then fails or triggers a download of unknown duration. |
| Old copies brought back | Version history and "restore" in the service replace the file with an older valid one. Inside one file that is undetectable (DESIGN 9.7). |

Hence the design:

* The **live vault** that the app and `hatch` open stays on a **local disk**, outside any synced
  folder, with all of today's rules (DESIGN 9). SQLite only ever runs on it.
* The **sync folder** carries **snapshots**: complete, verified, read-only copies of the vault,
  one file per device. Each file is written by exactly one device, by an atomic rename, and is
  never opened in place.
* A device **pulls** the snapshots of the others, **merges** them into its live vault in one
  transaction, and **publishes** its own snapshot.

A file that only one device writes cannot become a conflict copy, except when two devices
believe they are the same device (3.3). A torn snapshot is refused by the same checks as a torn
vault, and the device simply tries again later. An old snapshot changes nothing, because merging
never goes backwards (section 5.1).

## 3. Architecture

### 3.1 Layout

```
<sync folder>/                         chosen by the user, e.g. ~/Dropbox/Hatchlock
  <exchange name>/                     one per synced vault, chosen at setup (default: the vault name)
    3f9c01ab.hlsync                    the snapshot of device 3f9c01ab
    a07e55d2.hlsync                    the snapshot of device a07e55d2
    .3f9c01ab.hlsync.tmp-<random>      only while device 3f9c01ab writes (3.5)
```

* The **exchange folder** holds nothing but snapshots and the transient files of 3.5. Nothing in
  it is in plain text but what format 7 has in plain text (the `vault` row's salt and parameters,
  the slot parameters, row ids). The device id in the file name is random (3.3). The vault's name
  appears only as the exchange name, as it does today as the file name.
* The live vault stays where it is (`~/.hatchlock/<name>.db` by default). Setting up sync refuses
  a live vault inside the sync folder (compared by real path), and warns when the live vault's
  folder looks synced: under `~/Library/Mobile Documents`, `~/Library/CloudStorage`, a folder with
  `.stfolder` (Syncthing), `.dropbox` or a `desktop.ini` of OneDrive, or a network mount. The
  warning offers to move the vault (`hatch vaults move`, the move rules of DESIGN 9.4).
* Per device and vault, a small **sync configuration** lives in the per-user, local, never-synced
  folder beside `locks` and `instances` (DESIGN 9.4): `sync/<sha256>.json` (owner-only; `<sha256>`
  as for the lock file), holding the sync folder's path, the exchange name, the device id, and
  the sequence numbers and SHA-256 of the last 16 snapshots it published (3.3). It holds no secret.
  Beside it, the **sync index** `sync/<sha256>.idx` (5.5), sealed under `RK`. Both are
  application conventions, like the lock files; losing them costs precision (3.3, 5.5), never
  data.

### 3.2 The snapshot

A snapshot is a **format 7 vault file** (F7 §3), written by `VACUUM INTO` from the live vault
right after a merge (3.4). It is the whole vault: slots, keyring, entries, secrets, tombstones,
attachments and chunks, the state record and the manifest. That makes it:

* verifiable by the existing reader, with the same bounds, schema and manifest checks;
* openable by a device that joins with the master passphrase (8.2);
* a full copy of the vault under its slots of that time, as every backup is (UR 9.4).

Its state record carries the publisher block `sync.pub` (4.2): device id, sequence number, time,
and what the device has merged. Nothing else distinguishes a snapshot from a vault. Extension
`.hlsync`, so that the vault list of the live folder never mistakes one for a vault or for a
conflict copy of one.

### 3.3 Device identity

* **Device id:** 4 random bytes as 8 lower-case hex digits, created when the device enables sync
  for a vault, unique within the vault's device registry (4.2; a collision is re-drawn when the
  device joins). It names the device's snapshot file and its component in version vectors (5.2).
  It is not secret.
* **Where it lives:** in the sync configuration (3.1) and in the live vault's `sync.pub.dev`. On
  unlock both must agree. If they differ, the vault file was copied from another device (a
  restore, a migration assistant, a cloned disk): the device does not publish and asks "This vault
  was synced as another device. Continue as a new device?", which draws a new id.
* **Two devices with one id.** A cloned home folder carries the configuration as well. Then two
  devices publish the same file name, and the sync tool makes conflict copies of it. A device
  notices it when a file with its own id as publisher has a sequence number **larger** than the
  last one it published, or the **same** number with another file hash (the last published number
  and the SHA-256 of that file are kept in the configuration; the number also in `sync.pub`). A
  smaller number is only an old copy of its own file (a rollback, 6.2): it is ignored and the
  device publishes again. On a split the device stops publishing, does **not** merge files of its
  own id (their vectors reuse its counters, so dominance would be wrong, 5.2), and asks the user to
  continue as a new device (a new id). Only that confirmation draws a new id, so a file planted in
  the folder cannot use up the registry (4.2).
* **A live vault restored from a backup** on the same device reuses counters as well: its
  `sync.pub.seq` is below the number in the configuration, below its own file's, or below what a
  peer's `seen` records for this device. Before anything else (before materialisation, 5.2) the
  device then merges its own file first, like a peer's, and continues counting from the largest of
  these numbers (6.2).
* **Labels** ("MacBook") are kept in the device registry (4.2), sealed. They are what the user
  sees; the ids are for the files.

### 3.4 The sync cycle

The sync engine runs inside the process that holds the vault lock (DESIGN 9.4), only while the
vault is unlocked and writable, because it needs `RK` and writes the live vault. One cycle:

1. **Scan** the exchange folder: the names, sizes and modification times of regular files, not
   following links, at most 64 files (more: the cycle stops with "the sync folder holds too many
   files", 3.7). Hidden files, transient names (3.5) and placeholders are skipped.
2. **Pull** every file whose verdict is not cached: the engine keeps, per file name, the size,
   modification time, SHA-256 and verdict of the last read, and reads a file again only when one of
   them changed. Copy it into a private local temporary file, pre-check and verify it (3.6), and
   decide what it is (3.7). A file that fails is skipped for this cycle and reported once (6.3).
   A failure of one file never stops the others.
3. **Merge** all accepted snapshots and the live vault in **one write transaction** of the live
   vault (section 5), after the restore check of 3.3: n-way, not one file after another, so that a
   version that is already superseded in some file never produces a conflict copy (5.4).
   Materialisation (5.2) is part of this transaction.
4. **Publish** if the live vault changed since the last publish by anything but the publish's own
   write of `sync.pub` and materialisation alone (a merge that took something, or a local write):
   write `sync.pub` (4.2) in a write transaction, then the snapshot (3.5).

**When.** At every unlock (after the purge of F7 §13.2), after every local write (debounced:
5 s without a further write, and at once when the vault locks), and while the vault is unlocked
when the exchange folder changes (a file-system watch where available, otherwise a scan every
30 s; a scan reads only names and attributes). A cycle never runs on a vault that is read-only
for this version (F7 §19 rule 2): such a device shows "sync paused: this vault uses a feature
of a newer Hatchlock".

**Non-interactive `hatch` runs** neither merge nor publish: a non-interactive unlock never writes
(F7 §5 step 4). Their local writes (`hatch add` in a script) are published by the next cycle of an
interactive session. `hatch sync now` runs one cycle in a terminal.

### 3.5 Writing to the exchange folder

Publishing writes one file atomically:

1. `VACUUM INTO` a private temporary file in the local per-user folder (never in the sync folder:
   `VACUUM INTO` creates a journal next to its target). Reopen it read-only and check it against
   the live vault cheaply: the same manifest record, `PRAGMA integrity_check`, and the size cap
   of 3.6 (a snapshot above the cap pauses publishing with a message on this device, so that the
   publisher learns why the others do not receive it). Compute its SHA-256.
2. Create `.<device id>.hlsync.tmp-<16 random hex>` in the exchange folder, relative to the
   folder's handle (3.6), with `CREATE_NEW` and without following links (a planted link or file of
   that name fails the creation; the cycle retries with another name), mode `600`. Copy the bytes,
   `fsync` the file (`F_FULLFSYNC` on macOS, as DESIGN 9 does for the vault).
3. Rename it to `<device id>.hlsync` with `ATOMIC_MOVE`, replacing the previous snapshot. A
   rename replaces the directory entry, never the target of a link that someone put there.
   `fsync` the folder where the system allows it.
4. Delete the local temporary file.

A crash leaves the previous snapshot in place, and at most a transient file, which the next
publish of the same device deletes (its own `.<id>.hlsync.tmp-*` older than one hour). Other
devices skip transient names.

Sync clients upload a file after it is closed or renamed; with the rename, the name
`<id>.hlsync` never holds a partial file on the writing device. A client on the receiving side
writes its own temporary file and renames it (Dropbox, Syncthing, OneDrive, iCloud). On a network
share, readers and the writer meet directly; the rename is atomic on SMB and NFS servers. Whatever
the tool does, a reader verifies what it got (3.6), so a torn file is a skipped file, not damage.

### 3.6 Reading from the exchange folder

Every file in the exchange folder is **untrusted** until verified, whoever wrote it:

0. **No races with the folder.** The engine opens the exchange folder once per cycle as a
   directory handle without following links (`O_DIRECTORY | O_NOFOLLOW`), and works relative to
   it: each file is opened with `openat(O_NOFOLLOW | O_NONBLOCK)` and checked on the open
   descriptor (`fstat`: a regular file, size within the cap), never by name and then opened by
   name. A link, FIFO or device swapped in after the scan is refused at the open. Deletions use
   `unlinkat` on the same handle after checking that the name still names the inode that was
   verified. Java's NIO cannot express this race-free; the implementation uses the foreign function
   interface (as for `prctl`, UR 11) on macOS and Linux, and on Windows `CreateFileW` with
   `FILE_FLAG_OPEN_REPARSE_POINT` and `GetFileInformationByHandle`.
1. Size at most **128 MiB**, else "too large", skipped. Format 7 bounds attachments (32 MiB) but
   not the number of entries; the cap is set from a vector of the largest vault the app supports
   (5 000 entries at the record limit, 32 MiB of attachments, every slot, with SQLite's page
   overhead), and the publisher checks its own snapshot against it (3.5).
2. Copy it into a private temporary file in the local per-user folder, reading through one
   reused buffer and at most cap + 1 bytes. Check on the descriptor that size and modification
   time did not change during the copy; if they did, the file was being replaced: skip, try next
   cycle.
3. Read the database header from the copy (F7 §20): `user_version` and the journal-mode bytes.
   A larger `user_version` is a snapshot of a newer Hatchlock: not merged, and the device says that
   Hatchlock must be updated here (6.3). WAL or another format: "not a snapshot", skipped.
4. Open the copy read-only (`immutable=1`, `trusted_schema = OFF`). **Pre-check:** check the
   bounds of F7 §18.2 step 0 for the `vault` row and open only the manifest and the state record
   (both sealed under `RK`). A failed tag means another key: a re-key elsewhere, a former key, or a
   file of another vault (section 7.2 decides). Read `sync.vault`, the epoch chain and `sync.pub`
   from the state and apply steps 5 and 6 **before** the full verification, so that old or
   foreign files cost two record openings, not a full read. (The state record alone proves only
   that its author had `RK`; whether it belongs to this file is checked by the full verification.)
5. Check the identity: the state's `sync.vault` equals the live vault's (4.2), and its epoch
   chain is the live vault's (7.2). A snapshot of another vault that happens to open (the same
   data key cannot happen; a vault copied before sync was set up can) is refused: "belongs to
   another synced vault". Against (K) (section 11) these checks give no authenticity: a holder of
   a former `DK` knows `sync.vault` and the chain (7.2 handles that).
6. Apply the rollback rules of section 6 to the publisher and sequence number.
7. **Full verification**, exactly as an unlock does (F7 §18.2, step 0 bounds first), with `RK`
   of the current epoch. Then the **chunks** of every attachment header that the live vault does
   not hold yet are read one at a time and checked against their header's `digest` (F7 §14.4):
   the manifest covers chunks by id only, so one changed byte in a chunk passes it. Any failure:
   "damaged", this file is skipped, and only this file.

Only then are its records used, and only inside the merge transaction (section 5). The copy is
deleted after the cycle.

### 3.7 Conflict copies and foreign files

Snapshots are identified by **content**, never by name. The canonical name of device `D`'s
snapshot is `D.hlsync`; any other name is only a hint:

| Seen in the folder | Example | What the engine does |
|---|---|---|
| A peer's canonical snapshot | `a07e55d2.hlsync` | pull, verify, merge |
| A conflict copy made by a sync tool | `a07e55d2 (conflicted copy 2026-12-24).hlsync` (Dropbox, Nextcloud), `a07e55d2 2.hlsync` (iCloud), `a07e55d2.sync-conflict-20261224-101500-ABCDEFG.hlsync` (Syncthing), `a07e55d2-LAPTOP.hlsync` (OneDrive), `a07e55d2 (1).hlsync` (Google Drive) | pull, verify, merge like any snapshot (the merge is idempotent and monotone, 5.1); attribute it to the publisher in its sealed `sync.pub`, not to its name |
| A conflict copy of **this** device's file | `3f9c01ab (conflicted copy …).hlsync` with `sync.pub.dev = 3f9c01ab` and a sequence number this device published (its hash in the configuration's list of the last 16 published files) | nothing to merge; delete it. A copy that does not verify is left alone and reported |
| An old copy of this device's file | own id, a smaller sequence number than the last published | rollback (6.2): ignored, publish again |
| A file of this device's id that it did not write | own id, a larger sequence number, or the same with another hash | identity split (3.3): stop publishing, do not merge it, ask |
| Transient files | `.a07e55d2.hlsync.tmp-…`, `.syncthing.*.tmp`, `~$…`, `.dropbox*`, `.*.icloud` | skipped; an `.icloud` placeholder of a peer's file is reported as "waiting for iCloud to download MacBook's copy" |
| Anything else | `notes.txt`, a `.db` file | skipped, listed once under "Other files in the sync folder" |

A device deletes in the exchange folder only its own transient files, conflict copies of its
own snapshot that it published (above), and the snapshots of removed devices (7.4, 8.3) once it
has merged the removal. It never deletes a file it could not verify.

### 3.8 SQLite and the sync folder: the rules

1. No SQLite connection is ever opened on a file in the sync folder. Snapshots are copied to a
   local temporary file first (3.6) and opened `immutable`, read-only.
2. No SQLite file with a journal is ever created there: `VACUUM INTO` targets a local file (3.5).
3. Format 7 and every later format keep `journal_mode = DELETE`; WAL files are refused (F7 §3).
4. The live vault is refused as a sync source if it lies inside the sync folder (3.1).
5. Lock files stay local (DESIGN 9.4). The format's own write guard (`BEGIN IMMEDIATE` and the
   byte-identical manifest, F7 §19) protects the live vault against any other writer; the
   exchange folder needs no lock, because every file there has one writer.

Users who keep the live vault in a cloud folder today (without this feature) are not broken: the
vault list keeps naming conflict copies, and section 8.4 adds a manual merge of such a copy.

## 4. What the sync stores in format 7

Everything below uses the extension points of format 7: a key of the entry's and the tombstone's
`ext` (F7 §12) and a state key (F7 §16). Neither needs a new `user_version` (F7 §19 rule 4). The
specification gets the additions of 4.4.

### 4.1 `ext.sync` on entries and tombstones

An optional key of the entry's and the tombstone's `ext`, never named in `crit`:

```json
"sync":{"vv":{"3f9c01ab":4,"a07e55d2":1},"base":["9d41c0a77b2e5f13"],"rev":12}
"sync":{"vv":{},"base":["0c1f…"],"rev":3,"copy":{"of":"<entry id>","why":"edit"}}
"sync":{"vv":{"3f9c01ab":2},"base":["9d41…"],"rev":7,"rekey":"2026-12-20T08:00:00Z"}
```

| Key | Type | Meaning |
|---|---|---|
| `vv` | object, device id → integer 1 to 2^53 − 1 | the **version vector**: how many edits each device made to this entry since its bases; at most 32 members |
| `base` | array of 1 to 8 distinct strings of 16 lower-case hex digits, sorted | the **bases**: content hashes (5.2) of the versions the lineages of this version started from (the content when sync first saw the entry, 5.2, or the content of a conflict copy when it was made). A merge joins the bases of the versions it combines (5.3) |
| `rev` | integer | the entry's `rev` when `vv` was last written; a smaller value than the entry's `rev` means a writer without sync changed the entry since (5.2). A larger value is invalid for the sync: the version is treated as one without `ext.sync` |
| `copy` | object, optional | on conflict copies only (5.4): `of` the id of the entry it was split from, `why` one of `edit`, `purge`, `rekey` |
| `rekey` | instant, optional | set by a catch-up (7.2): the entry carries changes made under a former key. It is open on the rotation list until its `rotationDone.at` (F7 §12.2) is at or after this instant |

* **Not a change of content.** Writing `ext.sync` alone changes neither `rev` nor `updated`
  (amends F7 §9.8, like re-sealing). Every other write by a sync-aware writer updates it in the
  same record: its own component + 1, `rev` set to the entry's new `rev`.
* **Not counted in the byte count** (amends F7 §9.9): the writer limit of 14 000 bytes applies
  to the entry without `ext.sync`. `ext.sync` takes at most **1 200** bytes (32 members of 27
  bytes, 8 bases, `rev` of 16 digits, and `copy` or `rekey`; a vector pins the largest), so an
  entry still fits into one record: 14 837 + 1 200 = 16 037 < 16 320 bytes (F7 §9.9). A join that
  would hold more than 8 bases keeps the 8 smallest as bytes: a version then dominates fewer
  others, which can only produce a spurious copy, never a lost edit (5.2).
* **Older versions** keep it unchanged (F7 §12 rule 1) when they edit the entry; `rev` then moves
  past `sync.rev`, which marks the vector as stale (5.2). An older writer that counts it in its
  byte count may refuse an edit of an entry close to the limit; that is the only effect.
* **Tombstones** carry the `ext.sync` of the purged entry with the purging device's component
  + 1 (5.5). Tombstones written without sync (`"ext":{}`, by an older version or before sync was
  on) are handled by 5.5.

### 4.2 The state key `sync`

```json
"sync":{
  "vault":"<64 hex>",
  "epoch":{"chain":["5be0…","c3a9…"]},
  "devices":{"3f9c01ab":{"label":"MacBook","labelAt":"2026-12-14T09:00:00Z","added":"2026-12-14T09:00:00Z"},
             "a07e55d2":{"label":"iMac","labelAt":"2026-12-14T09:20:00Z","added":"2026-12-14T09:20:00Z"},
             "77c0de11":{"removed":"2026-12-15T08:00:00Z"}},
  "slots":["<32 hex>","<32 hex>"],
  "removedSlots":["00112233445566778899aabbccddeeff:r"],
  "lww":{"cardNumberHint":{"at":"2026-12-14T10:00:00Z","dev":"3f9c01ab","v":"<16 hex>"}},
  "merge":{},
  "forgot":null,
  "pub":{"dev":"3f9c01ab","seq":118,"at":"2026-12-14T10:05:00Z",
         "seen":{"a07e55d2":{"seq":51,"file":"<16 hex>"}}}}
```

| Key | Merged as | Meaning |
|---|---|---|
| `vault` | must be equal | **sync id**: 32 random bytes, made when sync is first enabled, never changed (not by a re-key either). Identifies the vault across epochs (3.6 step 5) and is the HMAC key of derived ids (4.3). Sealed like every state value; a holder of `DK` learns it |
| `epoch.chain` | 7.2 | the first 8 bytes (16 hex digits) of SHA-256 of the token salt of each key epoch, oldest first, at most 32; the last is the current epoch |
| `devices` | union by id; `label` from the larger `(labelAt, label bytes)`; a removed device is a stub `{"removed": instant}` with the earliest `removed` of the inputs, and stays removed | the device registry: at most 32 ids ever, stubs included (15, question 6) |
| `slots` | **local**, never merged | the slot ids of the live vault after its last sync-aware write: how materialisation finds slots that a writer without sync removed (5.8) |
| `removedSlots` | union | `<hex id>:<why>` of slots removed while sync was on (5.8); `why` is `r` (removed by the user or a flow) or `c` (lost a conflict); at most 128 |
| `lww` | per key, the largest `(at, dev, v)` | the last change of each setting merged as last writer wins (5.9); `v` is the first 8 bytes of SHA-256 of the setting's canonical JSON value |
| `merge` | union; a key declared with two classes counts as `local` | merge classes of state keys of later versions (5.9) |
| `forgot` | the later instant | the `since` of the rotation whose forget step ran (5.9) |
| `pub` | **never merged**: each device keeps its own | the publisher block: this device, the sequence number of its last snapshot, when, and per peer the sequence number and file hash (first 8 bytes of SHA-256) it has merged (section 6). The hash of a device's own published file cannot be inside that file; it is kept in the configuration (3.3) |

The state record must still fit into one record plaintext (16 320 bytes, F7 §16): with 32
device ids, labels of at most 32 code units, 128 removed slots, the slot list and a full `seen`,
`sync` takes at most about 12 500 bytes; a vector pins the largest. A write that would make the
state record exceed the record limit is refused with its reason (a slot change: "sync your other
devices first", 5.8).

### 4.3 Derived ids

Conflict copies (5.4) and their secrets and attachments get ids that every device computes
alike, so that two devices that make the same copy make the same entry, and a copy deleted on
one device stays deleted everywhere (its tombstone has that id):

```
derived(purpose, inputs) = UUID form of the first 16 bytes of
    HMAC(K_sync, "seed-perm-pw-mgr/v1/sync/derived-id\0" || purpose || "\0" || inputs)
    with the version nibble set to 4 and the variant bits to 10
K_sync = the 32 bytes of sync.vault
purposes: "copy" (inputs: entry id || content hash of the copied version),
          "copy-secret" (copy id || secret id), "copy-attachment" (copy id || attachment id)
```

To anyone without `K_sync` the ids look random. F7 §1 says writers use random version 4 UUIDs;
the specification adds this exception.

### 4.4 Changes to the specification

Section 4 becomes a part of docs/vault-format-7.md before any device writes it (phase 0):

* `ext.sync` as F7 §12.3, on entries and tombstones; the state key `sync` in §16;
* §1 and §9: derived ids (4.3), and that two writers computing the same derived id is not a
  reuse of an id;
* §9.8: `ext.sync` alone is not content; a conflict copy keeps the loser's `rev` instead of
  starting at 1;
* §9.9: `ext.sync` is not in the byte count, with the new "why it fits" sum;
* §13.3: writers with sync write a non-empty tombstone `ext`, and a merge may rewrite a
  tombstone's `ext.sync` (5.5);
* §16 `rotation`: an entry whose `ext.sync.rekey` is later than its `rotationDone.at` (or that
  has none) is open;
* §4.5: writers with sync always write `created` in a slot meta, at least 1 ms after the
  `created` of the slot it replaces (5.8); readers compare it as a parsed instant, an absent or
  unparseable value as the earliest;
* §19: **a merge may put a peer's sealed record into the live vault byte for byte** when it has
  the same id and is sealed under the same `RK` (adoption, 5.6). Adoption keeps the record's
  `rev`, `updated` and `ext`.

The merge rules themselves (section 5) go into their own specification, docs/sync-1.md, with
known-answer vectors (13.1), so that the Rust core can implement them from the text.

## 5. Merge rules

### 5.1 Principles

* **The live vault is the authority on its device.** It is never replaced by a file from the
  folder; files from the folder only add to it, through the rules below.
* **Monotone.** Every rule is a *join*: commutative, associative and idempotent on what it keeps.
  Merging a file twice, or an older file after a newer one, changes nothing. Deletions are
  explicit records (tombstones, removed slot ids) that are joined like everything else, so a file
  that predates a deletion cannot undo it.
* **n-way.** One cycle merges the live vault with every accepted snapshot at once (3.4).
* **Deterministic.** Every choice depends only on the records, never on which device merges, the
  order of files or the local clock. Ties end on a byte comparison.
* **All or nothing.** The merge is one write transaction of the live vault (`BEGIN IMMEDIATE`,
  the manifest compared, F7 §19). A defect of one snapshot excludes that snapshot only (3.6, 5.6,
  5.8); the merge then runs with the others. If a rule refuses the merged result as a whole (a
  limit, 5.11), nothing is written, the cycle reports why, and sync of this vault pauses until the
  user acts.

### 5.2 Versions and how they compare

A *version* of an entry is its JSON in one of the inputs (the live vault or a snapshot).

* **Content hash** `H(x)`: the first 8 bytes, as 16 hex digits, of SHA-512 over the canonical form
  (F7 §8.4) of the entry JSON **without** the key `sync` in its top-level `ext`. Two versions with
  the same `H` have the same content.
* **Materialisation** (the first step of every merge transaction, a write of `ext.sync` only,
  4.1; after the restore check of 3.3). For each entry of the **live vault**:
  * no `ext.sync` (written before sync was on, or by a version without sync), or `sync.rev` >
    `rev`: set `{"vv":{}, "base":[H(x)], "rev": x.rev}`;
  * `ext.sync.rev` < `rev` (a writer without sync changed it here since): add
    `rev − sync.rev` to **this device's** component, set `sync.rev = rev`. Only a writer on this
    device writes this file, so the edits are this device's.

  Tombstones and slots are materialised in the same step (5.5, 5.8), settings by `lww.v` (5.9).
* **Effective vector of a peer's version.** A snapshot comes from a device that materialised before
  publishing, so its versions are never stale. If one is (a bug, a crafted file), its missing edits
  are counted to the snapshot's publisher, as above; a version without `ext.sync` gets
  `base = [H(x)]` and an empty vector.
* **Dominance.** `a ≥ b` if
  1. every base of `b` is a base of `a`,
  2. `a.vv[d] ≥ b.vv[d]` for every device `d` (absent members count 0), and
  3. `a.vv ≠ b.vv` or `H(a) = H(b)`.

  Rule 3 makes two versions with **equal vectors and different content** concurrent. That happens
  only when counters were reused (two devices with one id, a live vault restored from a backup,
  3.3, or two copies edited by versions without sync); without it, either version would silently
  win. Versions whose bases do not nest never dominate each other: two lineages that started from
  different content (two copies of a vault edited without sync, two vaults updated from format 6
  on their own, EM2 3.2) are treated as concurrent. Bases are only ever joined, so once a merge has
  combined two lineages, the result dominates every older version of both (5.3).
* **Order key** for concurrent versions: `(updated, rev, H)`, compared in this order: `updated` as
  an instant (F7 §8.2), `rev` as an integer, `H` as bytes. The largest key wins.

### 5.3 Entries

For each entry id present in any input, after the tombstones of 5.5 are applied:

1. Collect the versions. First combine versions with the same content hash into one (vectors
   joined member-wise, bases joined as a set, 4.1). Then remove every version that another
   version dominates. What is left are the **maximal versions**.
2. **One maximal version:** it is the result.
3. **Several:** the **winner** is the one with the largest order key (5.2). The result is the
   winner's content with `vv` = the join (member-wise maximum) of all maximal versions' vectors and
   `base` = the join of all their bases. Every other maximal version becomes a **conflict copy**
   (5.4).
4. The result's `ext.sync.rev` is the winner's `rev`; its `rev`, `updated` and everything outside
   `ext.sync` are the winner's. `ext.rekey` is kept if any maximal version has it (the latest).

The result is written into the live vault: by adoption of the winner's sealed record (5.6) when
its `ext.sync` already equals the result, otherwise as the winner's JSON with the new `ext.sync`,
sealed under `RK`.

Why entry-level, and why this winner: a field-level merge without a common ancestor cannot tell
which side changed a field. A whole entry from one side is always a state the user saw.
`updated` makes the later edit the main entry, which is what users expect in most cases; the
other edit is still there, next to it. A device whose clock runs ahead wins more often; nothing is
lost by that.

Read-only entries (an unknown kind or `crit`, F7 §12 rule 3) are merged by the same rules: the
merge decides by `ext.sync` and the content hash and never interprets anything else. Adoption and
copies of them change only ids and `ext.sync`, which rule 3 allows to the sync as it allows
re-sealing (5.4 keeps their attachment list whole).

### 5.4 Conflict copies

A conflict copy keeps a losing version as an entry of its own:

* id = `derived("copy", entry id || H(loser))`;
* its JSON is the loser's JSON with every secret reference and attachment reference replaced as
  below, and `ext.sync = {"vv":{}, "base":[H(copy)], "rev": loser.rev, "copy":{"of": entry id,
  "why": "edit"}}` (`purge` in 5.5, `rekey` in 7.2); `rev`, `created`, `updated` and `trashed`
  are the loser's. The title is unchanged: the app marks copies from `ext.sync.copy` (section 9).
  `H(copy)` is computed after the references are replaced.
* **Secrets.** Each secret the loser refers to is copied into a new secret record with id
  `derived("copy-secret", copy id || secret id)`, sealed with the copy's id in the aad (F7 §10).
  Secrets are small; a copy is complete for every password, previous password and hidden value.
* **Attachments.** An attachment that the winner also refers to stays with the winner only; the
  copy does not refer to it (its entry says so: "Attachment kept in the other version"). An
  attachment only the loser refers to moves to the copy: new header and chunk records with id
  `derived("copy-attachment", copy id || attachment id)`, chunks re-sealed one at a time as in a
  re-key (DESIGN 9.20, memory), the `digest` unchanged and checked while copying (F7 §14.4).
  **A read-only loser** (F7 §12 rule 3) keeps its attachment list whole: shared attachments are
  duplicated under derived ids as well, because removing a reference would be an edit of an entry
  the merge does not understand. Duplicates count towards the 32 MiB (5.11).
* If the copy id already exists as an entry (another device made the same copy) or as a tombstone
  (the user already deleted that copy), nothing is made.
* A copy of a trashed version stays in the trash; it is purged by the usual rule.

The user resolves a conflict by keeping one entry and deleting the other (9.2). Because copies
have derived ids, every device makes the same copies and the deletion propagates as a tombstone.

### 5.5 Tombstones

* **Tombstone and tombstone** with the same id (two devices purged the same entry): the result is
  the one with the larger `(deleted, rev, SHA-512 of its canonical JSON without ext.sync)`, with
  `ext.sync.vv` and `base` the joins of all. Leaving `ext.sync` out of the hash keeps the choice
  the same in every merge order. (Both purges were of the same trashed entry; which one is kept
  does not matter, the choice only has to be the same everywhere.)
* **Tombstones without `ext.sync`** (written by a version without sync, or before sync was on,
  F7 §13.3 `"ext":{}`) are materialised on the device that holds them in its live vault. That
  device knows what the purged entry was: the **sync index**, an application file beside the sync
  configuration (3.1), sealed under `RK` (aad `sync-index/` and the sync id), holds for every entry
  of the live vault its id, vector, bases and content hash as of the last merge, and is rewritten
  by every merge. The tombstone gets that vector with this device's component + 1, and those bases.
  If the index is missing, belongs to another sequence number than the live vault's `sync.pub.seq`
  (a restore, 3.3), or does not know the id, the tombstone stays without `ext.sync`, and every device
  applies the **fallback** to it: it dominates every version `v` with `v.rev < t.rev` and
  `v.updated ≤ t.deleted`, and nothing else. The fallback can
  delete a concurrent edit that an older version did not see, in that narrow case only (10).
* **Tombstone `t` and versions of the entry:** every version `v` with `t ≥ v` (5.2) is deleted:
  the purging device had seen it. A maximal version that `t` does not dominate was edited, restored
  or trashed concurrently with the purge. It is kept as a **conflict copy** with `why = "purge"`
  (5.4), because an entry and a tombstone with the same id cannot exist together (F7 §13.3). The
  tombstone stays.
* **Purge after a merge.** A purge writes the tombstone with `ext.sync` = the entry's with this
  device's component + 1. The interactive purge (F7 §13.2) runs on every device; two devices
  purging the same entry produce two tombstones, merged as above.
* **Tombstones are never removed** while sync is on (as F7 §13.3); section 15, question 3, asks
  whether they may go once every device has acknowledged them.

### 5.6 Secrets, attachment headers and chunks

These records follow their referring entry: after 5.3 to 5.5, the live vault holds exactly the
secrets and attachments that the resulting entries refer to (F7 §10.1, §14.5). Records that no
entry refers to any more are deleted in the same transaction, as every writer does.

* **Adoption.** A record the live vault lacks is taken from the snapshot whose version won, byte
  for byte (same id, same `RK`, same aad). Before the commit the merge opens each adopted secret
  and header with its aad. The chunks of adopted attachments were already checked against their
  header's `digest` when the file was pulled (3.6 step 7), so that a damaged chunk excludes that
  one file, not the whole merge. Memory: one chunk at a time, as in a re-key.
* **Same id, other bytes.** If the live vault and a snapshot both hold a secret or header with one
  id and their records differ (a re-key re-sealed one of them, 7.2), both are opened: the
  plaintexts must be equal (secrets and attachments are immutable, F7 §10, §14.2). If they are
  not, that snapshot is excluded from this merge with "damaged data in <device>'s copy", and the
  merge runs without it (5.1).

### 5.7 Keyring and the `vault` row

* **Keyring** (F7 §15): the union of the keys of all inputs, keyed by `(salt, m, t, p)`, then
  reduced to the keys some token of the result needs (F7 §15 writer rule). One `(salt, m, t, p)`
  with two different keys is damage: refused. More than 160 keys: refused with "too many imported
  token keys; delete entries with tokens from other vaults on one device first".
* **The `vault` row**: `token_salt` and the parameters are the same in every snapshot of one epoch
  (section 7.2 handles another epoch). `created` is informational and stays local.

### 5.8 Slots

Slots are immutable and replaced whole with a new id (F7 §19), so their merge is a set merge with
explicit removals:

1. **Removal is recorded.** A sync-aware writer that removes a slot (a new master, a new recovery
   code, a passkey or device removed, the recover flow) adds `<id>:r` to `sync.removedSlots` in the
   same transaction, and keeps `sync.slots` equal to the slot ids of the vault. A writer without
   sync does neither; materialisation (5.2) therefore compares the live vault's slot ids with
   `sync.slots` (sealed, in the same file, so a restored file compares with its own list, 3.3) and
   records the ids that disappeared as removed.
2. **New slots** written with sync get a `created` of at least 1 ms after the latest `created` of
   the slots they replace (as `T` of DESIGN 9.20), so that a replacement never looks older than
   what it replaced, whatever the clock. `created` is compared as a parsed instant; absent or
   unparseable counts as the earliest.
3. **Result:** the union of the slots of all inputs, minus every id in the union of their
   `removedSlots`. Removal always wins; a slot never comes back from an older file.
4. **The slot set rule** (F7 §4.6) must hold afterwards. Two masters or two recovery slots appear
   when two devices changed the master (or the recovery code) concurrently:
   * **two master slots:** the one with the later `created` in its meta (F7 §4.5), tie: the larger
     slot id, is kept; the other is added as `<id>:c` (lost a conflict);
   * **two recovery slots:** the one with the larger sequence number (F7 §4.2), then the later
     `created`, then the larger id, is kept; likewise.
   * **No recovery slot, or neither master nor passkey** (A removed the master of `{M, R, P}`
     while B removed its last passkey): the slots of the inputs that were removed by an `r` entry
     only, of the missing kinds, are put back, the latest `created` first, until the rule holds;
     their `r` entries are dropped from the result. The user is told ("The master passphrase was
     kept, because the last passkey was removed on iMac at the same time").
   * More than 16 passkey or 16 device slots: this merge excludes the snapshot that brings the
     excess and says so; the user removes slots on one device first.
5. **Capacity.** When `removedSlots` holds 128 ids, the oldest ids that every active device has
   acknowledged (its `seen` covers a snapshot of the remover that no longer held the slot) are
   dropped first; a slot change that still finds no room is refused with "sync your other devices
   first" (4.2).
6. **Unknown slot kinds** are merged by id like all others; a device that does not understand one
   is read-only and does not merge at all (3.4).
7. Every change of the slot set that a merge brings is **shown to the user** (9.3) with the device
   and the time, with "Not you? Re-key now".

### 5.9 The state record

Each state key (F7 §16) has a merge class:

| Key | Class | Rule |
|---|---|---|
| `sync` | own rules | 4.2 |
| `rotation` | epoch | the `rotation` of the current epoch; within one epoch, `since` is the same everywhere (only a re-key sets it, never a merge or a catch-up). Absent on one side: absent in the result if `sync.forgot` ≥ the other side's `since` (the forget step ran), else present. `entries`: union of ids (writers with sync write none; entries carried by a catch-up are marked in the entry, 4.1 `rekey`) |
| `cardNumberHint`, `browserAccess` | last writer wins | the value of the input with the largest `(at, dev, v)` in `sync.lww.<key>`; an input without an entry counts as `at` = 0001-01-01, `dev` = `""`, `v` its value's hash, so the final tie ends on the value. A change writes `lww.<key>` with `at` = the later of now and the previous `at` + 1 ms. Materialisation detects a change by a writer without sync (the value's hash differs from `v`) and records it as this device's change now |
| `formatUpdates` | union | union of the items, ordered by `at`, then `from` |
| `migratedFrom`, `migratedAt`, `recoveryCode`, `preUpdateBackups` | local | the live vault's value is kept: they describe this device's file and its backups |
| unknown keys (later versions) | declared | a later version that adds a state key declares its class (`lww`, `union`, `local`) in `sync.merge`; a device applies a declared class to keys it does not know (for `lww` the later version writes `sync.lww.<key>`). An undeclared unknown key is `local`, and a key present only in a snapshot is taken over |

After the merge, settings are applied again (5.11).

### 5.10 Manifest

The manifest of the live vault is written by the merge transaction as by every write: generation
+ 1, digest over the resulting rows (F7 §18). A snapshot's manifest is only verified, never taken
over; generations of different devices are not comparable.

### 5.11 After the merge, and refusals

In the same transaction, after the records are merged:

* **Settings re-applied.** If `cardNumberHint` is `false`, every writable entry with a non-empty
  hint is cleared (F7 §16), as a local edit (`rev` + 1, this device's component + 1); likewise for
  later settings that rewrite entries.
* **Limits** of the result (F7 §14.1 32 MiB of attachments, §15 keyring, §4.6 slots, the state
  record size): if one is broken, the merge refuses. Example: both devices added different
  attachments close to the limit. The message names the limit and what to remove, on which device.
* **The rotation list** (7.2) gets the ids the merge put on it.

Every refusal leaves the live vault as it was and pauses sync for this vault with the reason; the
local vault stays fully usable. The next cycle tries again; most reasons need an action of the
user.

## 6. Rollback, freezing and damaged files

### 6.1 What an old file can do

An attacker who controls the sync folder, or a sync service that restores old versions, can put
any earlier snapshot of any device back, delete files, or withhold new ones. Because the merge is
monotone (5.1):

* An earlier snapshot can add nothing that the live vault does not already dominate: older
  versions are dominated, deleted entries meet their tombstones, removed slots meet
  `removedSlots`, settings meet a later `lww`.
* **Data is lost only if every device that held a change loses it.** A change lives in the live
  vault of the device that made it and of every device that merged it. Rolling back the folder
  only delays its delivery to the others.

### 6.2 Noticing it

Each device records, per peer, the sequence number and file hash it last merged
(`sync.pub.seen`, sealed and covered by the manifest). A peer's snapshot

* with a **smaller sequence number** than recorded is an older file: not merged (checked from
  the state record before the full verification, 3.6 step 4), reported once:
  "The sync folder holds an older copy of iMac's vault (from 12 Dec). It was ignored. Your sync
  service may have restored an old version." (It would change nothing anyway; not merging it keeps
  the report honest.)
* with the **same number and another hash**: the device has two identities (3.3), or the file was
  replaced by one with a reused number. Not merged, reported.
* **Freezing.** The status shows, per device, the time of its newest merged snapshot
  (`sync.pub.at`, sealed). A device not heard from for 14 days is marked in the status ("iMac:
  no changes received for 16 days"). That is all a folder without a server can say.

A device's own sequence number continues from the largest of its live vault's `sync.pub.seq`,
the configuration's last published number, its own file in the folder, and every peer's
`seen` entry for it (a device restored from an old backup merges its own file first, 3.3). An old
copy of its own file in the folder is a rollback, not a second identity: it is ignored and the
device publishes again (3.7).

### 6.3 Damaged and hostile files

A file that fails 3.6 is skipped. Reported to the user, once per file and content:

* "damaged" (bounds, schema, manifest, decoding): "MacBook's copy in the sync folder is damaged
  and was ignored. It will be replaced when MacBook syncs again.";
* a known peer's file that does not open with the current key: section 7.2;
* "too large", "too many files", "not a snapshot", "newer Hatchlock".

A crafted file meets the same reader as a crafted vault: every size is bounded before it is read,
the schema is checked, the manifest is a 512-bit tag under `RK`. Without `RK` it is noise; with
the former `RK` it is a file of a former epoch (7.2); with the current `RK` its author already has
the vault (11).

## 7. Key changes across devices

### 7.1 Master passphrase, key file, recovery code, passkeys

These change slots and keep `DK` (UR 2). They travel by the slot merge (5.8):

* **Master changed on A.** B merges: the old master slot is in `removedSlots`, the new one is in
  the union. B's vault opens with the new master from its next unlock. B says so after the merge:
  "The master passphrase was changed on MacBook on 14 Dec. From the next unlock, use the new one."
  The current session is not affected (it holds `DK`).
* **Changed on both while apart:** the later one is kept (5.8 step 3), and both devices say which:
  "The master passphrase was changed on MacBook and on iMac. The one set on iMac on 14 Dec, 10:12
  is valid; the one set here no longer opens this vault." The user typed both, so neither is
  unknown to them.
* **Recovery code replaced on two devices:** the larger sequence number, then the later one, is
  kept; the message names the valid sheet by its number and date ("Recovery code 4, made on
  MacBook on 14 Dec"). The other sheet opens nothing in the merged vault.
* **Key file turned on, off or replaced:** a new master slot; as above. The message names the
  key file by the id shown in the app.
* **Recover flow on one device:** replaces master and recovery slot (F7 §5); as above.
* **Passkeys and device slots:** union minus removals; added and removed ones are shown (5.8).

As today, a removed slot still opens **older copies** of the file (UR 2, consequence 2): earlier
snapshots in the sync service's version history open with the old master. Only a re-key helps;
the messages above say so when the change was made because of a suspected leak.

### 7.2 Re-key while another device is offline

A re-key (DESIGN 9.20) replaces `DK`, the token salt, every slot, and re-seals every record. The
new key opens nothing of the former files, and the former key opens nothing of the new ones.
Each `DK` is a **key epoch**; `sync.epoch.chain` lists the token salts' hashes of all epochs of the
vault, so that a device can recognise a former epoch from the plain-text `token_salt` of a file
(F7 §3) without opening it.

**The device that re-keys (A)** appends the new salt's hash to the chain, and from then on:

* publishes under the new key;
* **never merges a snapshot of a former epoch.** Whoever holds the former `DK` is exactly whom the
  re-key locks out: a snapshot made with it may be forged. A former-epoch file of a known peer is
  shown as "iMac has not taken over the re-key yet. Its changes arrive when you unlock there with
  the new master passphrase." A former-epoch file of an unknown or removed device is ignored and
  reported.

**The device that was offline (B)** finds A's file: its manifest does not open with B's `RK`, and
its `token_salt` hash is not in B's chain. B cannot tell a re-key from a crafted file or a file of
another vault yet, so it:

1. stops merging **any** file of its own (former) epoch from other devices, because one of them
   may be a forgery made with the leaked key (12.1, A6), and shows: "Hatchlock was re-keyed on
   another device (or MacBook's copy is damaged). Unlock it with the new master passphrase to
   continue syncing." *Ignore this file* ends the pause for that file (a garbage file must not stop
   sync for good);
2. on the user's request, runs one Argon2id with the typed passphrase on the snapshot's master
   slot (a passkey slot once passkeys exist). The bounds of F7 §5 step 1 apply. A wrong
   passphrase changes nothing;
3. **refuses a new epoch that opens with the former master.** If the same passphrase (and key
   file) also opens B's own master slot, the candidate is refused: a real re-key requires a new
   master passphrase (DESIGN 9.20), and (K), who may know the former master, could otherwise make
   a "new epoch" of its own that the user unlocks with the old passphrase, and every later edit
   would be readable by (K). This costs a second Argon2id run with the typed passphrase on B's own
   slot (B no longer holds a key derived from it, UR 5.3);
4. verifies the snapshot under the new key (3.6), and checks that its `sync.vault` equals B's and
   that its epoch chain **extends** B's (B's chain is a prefix of it). Otherwise: "This file does
   not belong to this vault", and step 1's pause ends for that file. These checks keep files of
   other vaults out; against (K) they prove nothing (3.6 step 5); step 3 and the user's knowledge
   of the new master are what does;
5. shows the new epoch before taking it: made on <device label> at <`rotation.since`>, its slots
   (master, recovery code number, passkeys), and asks "Was this vault re-keyed on <device>?".

Then B **catches up**: in one transaction of a new file, written next to the live vault and
moved over it only after it verifies (B's live vault is under the former key and every record
changes). The new epoch's snapshot is the **authority**; B's former epoch only contributes
entries, and only as material for review:

* **Taken from the new epoch only:** the `vault` row, the slots, `removedSlots`, the keyring
  (plus the former `DK` if B brings tokens that need it and A's forget step had removed it),
  and the state record: `sync.devices`, `lww`, `merge`, `forgot`, `rotation`, the settings.
  Changes that B or any other device made to these under the former key are **discarded** and
  listed ("The recovery code made on this computer on 18 Dec was not taken over: this vault was
  re-keyed on MacBook on 17 Dec"). A slot, a removal mark or a removed device of the former epoch
  can therefore never reach the new one.
* **Entries.** For each entry, B's version is compared with the new epoch's version (5.2):
  * equal, or dominated by the new epoch's version: nothing is carried;
  * anything else: the new epoch's version stays the main entry, and B's version is carried as a
    **conflict copy** with `why = "rekey"` (5.4), marked `ext.sync.rekey` = the catch-up time.
    An entry the new epoch does not have is carried the same way (as an entry with its own id, if
    the id is not taken, else as a copy).

  No former-epoch version ever wins against a new-epoch version, whatever its vector says: the
  vector of a former-epoch file is self-asserted, and (K) can claim any component, A's included.
* **Tombstones.** A former-epoch tombstone is never applied to an entry the new epoch holds; it is
  listed for review ("Deleted on this computer before it took over the re-key"). The user deletes
  again if it was meant.
* **The rotation list.** Every carried entry is open on it (`ext.sync.rekey`, 4.1): a password made
  or stored while the former key was the vault's key must be assumed known. `rotation.since` is not
  changed.
* B's former-epoch snapshot in the folder is replaced by B's first snapshot of the new epoch.

Before the commit B shows what it carries: "N entries changed on this computer before it took
over the re-key are added for review and put on the rotation list." The catch-up keeps no backup
under the former key (DESIGN 9.20, the same reason).

**What remains for (K).** Until B sees a file of the new epoch, (K) is indistinguishable from a
peer of B's epoch, and B merges what (K) writes. After the catch-up such content exists only as
review copies on the rotation list, never as a main entry, a slot or a setting.

### 7.3 Concurrent re-keys

If two devices re-keyed while apart, both chains extend the common prefix with different last
elements. There is **no automatic choice**: a "later" re-key is exactly what (K) would claim with a
date in the future. A device that re-keyed never leaves its own epoch without the user's explicit
decision. When a device meets another epoch that extends the same prefix (and passes steps 2 to 4
of 7.2 with the other epoch's new master), it shows both, each with its device, its time and its
slots, and the user picks the epoch to keep. The device whose epoch was not picked catches up into
the chosen one as in 7.2, its own re-key discarded (its new recovery code and master no longer
apply, and the message says so). Rare; the cost is one more master passphrase to type.

### 7.4 Removing a device

*Remove device* (Settings → Sync, with a re-entry) makes it a stub in the registry
(`{"removed": …}`, 4.2), deletes its snapshot from the folder, and from then on ignores files of
that publisher. It removes the device's device slot, if it has one. It does **not** take `DK` away
from the removed device: a lost or untrusted device still opens every copy it has and can still
write files with the current key, also under another device id. The dialog asks "Could someone
else use this device?" and offers the re-key (UR 13.6); after a re-key the device's files are of a
former epoch and ignored (7.2).

## 8. Setting up, joining, leaving

### 8.1 Turning sync on

Settings → Sync → *Sync this vault through a folder*: choose the sync folder and the exchange
name; the checks of 3.1; a label for this device. The vault gets `sync.vault`, `sync.epoch`, the
registry with this device; every entry is materialised (5.2); the first snapshot is published.
The dialog says what the folder will hold (a complete encrypted copy of the vault, as a backup
would), that the sync service's version history will keep copies that open with the master
passphrase of their time (UR 9.4), and that whoever can read the folder can guess the master
offline at one Argon2id run per guess (11); for a vault in a cloud folder it recommends a key file
kept off the cloud, or passkeys only once they exist.

### 8.2 Joining from another device

*Add this computer to a synced vault*: choose the exchange folder; the app lists the snapshots
(publisher labels only after unlock); the user types the master passphrase; the app opens the
snapshot with the newest file time, verifies every snapshot of the folder with that key (3.6),
merges them, and writes the result as a new local vault (a name of the user's choice) with a new
device id. It then publishes.

A joining device has no history: if every file in the folder is old (rolled back, 6.1), it starts
from the old state and catches up as soon as another device publishes. If the folder holds
snapshots of more than one epoch that the typed passphrase opens, the device does not choose: it
shows each epoch with its device, time and slots, and the user picks (as in 7.3). A file of an
epoch whose chain the chosen one extends is ignored (7.2).

### 8.3 Leaving

*Stop syncing on this computer* publishes a last snapshot in which this device is a removed
stub (4.2), and leaves that file in the folder: the other devices merge the mark from it and then
delete the file, as for a removed device (7.4). Deleting it at once would delete the mark with it.
The device then deletes its sync configuration. The live vault
stays as it is. The data that went through the folder stays in the service's history.

### 8.4 Vaults that are already in a cloud folder

Users who keep the live vault in a synced folder and have conflict copies get a **manual merge**,
which needs no sync set-up: *Manage vaults* → "Possible sync conflict copies" (DESIGN 9.4) gains
*Merge into <vault>* next to *Restore*; `hatch vaults merge <file> <vault>` does the same.

* The copy is read like a snapshot (3.6: copied to a local temporary file, verified with the
  vault's keys; a copy under another key asks for the copy's master passphrase, as a former epoch
  would, and its records are merged into the current epoch with `why = "rekey"` for differing
  versions).
* The merge is section 5 with two inputs. Versions without `ext.sync` have different bases
  whenever their content differs, so every differing entry becomes a pair (main entry and
  conflict copy) and nothing is decided by guesswork.
* The source file is never changed. After the merge, the app offers to move it to `.trash/`.

From the release of phase 1 on, every writer maintains `ext.sync` (with a device id per vault and
device, even without sync), so that copies made after that release merge with real version
vectors.

## 9. What the user sees

### 9.1 Status

* **Settings → Sync:** the folder, this device's label, and per device: label, last change
  received ("iMac: 2 minutes ago"), and state (in sync, waiting for the file, older copy ignored,
  damaged copy, not taken over the re-key, removed). *Sync now*. *Remove device*. *Stop syncing on
  this computer*.
* **A small sync indicator** in the header: synced, syncing, paused (with the reason on hover and
  in the settings). Nothing interrupts the user for a successful merge.

### 9.2 Conflicts

After a merge that made conflict copies: a banner "2 entries were changed on two devices at the
same time. Both versions were kept." with *Review*. The list filter *Conflicts* shows copies (from
`ext.sync.copy`). The detail view of a copy says "Version from iMac, 14 Dec 10:02. The other version
is in <title>." and offers *Keep this version* (moves it over the main entry: the main entry
becomes this content, `rev` + 1, and the copy is purged at once) and *Delete this version* (purges
the copy). For `why = "purge"`: "This entry was deleted on MacBook while it was changed here."
For `why = "rekey"`: "Changed before this vault was re-keyed; check it and change its password."
A copy that is read-only for this version (F7 §12 rule 3) shows both versions but offers neither
action; a newer Hatchlock resolves it.

### 9.3 Notices

Shown once after the merge that brought them, and kept under Settings → Sync → *Recent changes from
other devices*:

* master passphrase, key file, recovery code changed elsewhere (7.1), with the exact consequence;
* passkey or device slot added or removed elsewhere, with "Not you? Re-key now";
* a re-key elsewhere (7.2), with the catch-up action;
* an older copy ignored, a damaged copy, a device not heard from for 14 days (6.2, 6.3);
* a merge refused, with the limit and what to do (5.11).

### 9.4 Command line

`hatch sync status`, `hatch sync now`, `hatch sync enable <folder>`, `hatch sync join <folder>`,
`hatch sync leave`, `hatch sync devices [remove <label>]`, `hatch sync conflicts`, and
`hatch vaults merge <file> <vault>` (8.4). Writing subcommands need a terminal (as the re-key).

## 10. Limits

* **Not real time.** Changes travel as fast as the folder tool, plus the debounce (3.4). Two
  devices editing the same entry within that window produce a conflict copy.
* **Whole-entry conflicts.** A tag added on one device and a password changed on the other, at the
  same time, give two entries, not one with both changes (15, question 2).
* **Clocks.** The winner of a conflict is the later `updated`; a device with a wrong clock wins or
  loses more often. Nothing is lost either way.
* **Each device's snapshot is a full copy.** N devices keep N copies in the folder; every publish
  uploads the whole file. Sync clients that transfer changed
  blocks help little, because `VACUUM INTO` lays pages out anew. A later format could keep
  attachments as separate immutable files (16).
* **Memory.** The JVM never frees memory (Epsilon GC, DESIGN 7.2). A pull of a new file reads
  every record once to verify the manifest (about the size of the file in allocations); old,
  foreign and already-seen files are rejected from the state record or the verdict cache first
  (3.4, 3.6), so a folder full of valid old copies costs two record openings each. A merge opens
  only the records whose bytes differ from the live vault's (adoption keeps unchanged records
  byte-identical across devices). A publish checks its file against the live vault's manifest
  without opening every record (3.5), but `VACUUM INTO` and the copy still move the file through
  SQLite's native memory. Each cycle checks the heap like an upload (EM2 7.4: estimated cost plus
  used heap below 80 %) and otherwise pauses sync with "Sync paused until Hatchlock is restarted".
  The budget for pulls and publishes is measured in phase 2 (14) and is section 15, question 8.
* **Tombstones written by an older version** without the sync index (a restore, a lost index) are
  compared by the fallback of 5.5, which can delete a concurrent edit in a narrow case.
* **Snapshots above 128 MiB** (a vault with very many entries at the record limit) are not
  published; the device says so (3.5).
* **iCloud Drive and OneDrive may evict files** to save space. The engine does not force a
  download (that needs platform APIs); it reports "waiting for iCloud" and the help recommends
  *Keep Downloaded* for the folder.
* **Up to 32 device ids per vault**, ever, removed ones included (4.2); a new id is drawn only on
  the user's confirmation (3.3). 64 files in the exchange folder (3.4).
* **Visible to the folder's host:** the number of devices, when each published, file sizes, the
  exchange name. Not visible: anything inside the files (as today for the vault file).
* **Older versions on a synced device.** A 2.x version without sync can open the live vault and
  edit it; its edits are counted to this device at the next materialisation (5.2), and slots it
  removed are recorded (5.8). It cannot pull or publish.

## 11. Threat model

Attackers as in DESIGN 1, EM2 11 and UR 12, and in particular:

* **(F) the folder:** whoever can read and write the sync folder without `DK`: the sync service or
  its operator, someone with the cloud account, another person sharing the folder, a program with
  access to the folder only, a network share's administrator. Can read, delete, replace, restore,
  rename and plant files, at any time, and withhold or reorder deliveries.
* **(K) a former key:** has `DK` of a former epoch (a leaked key, a lost device before the re-key)
  and (F).
* **(D) the current key:** has the current `DK` (a device in the registry, malware on a device
  while unlocked) and (F).

| Threat | Measure | What remains |
|---|---|---|
| (F) reads the files | every record sealed under `RK`; slot secrets as today | sizes, times, number of devices (10) |
| (F) puts back an old snapshot | monotone merge (5.1); sequence numbers per peer (6.2) | delivery delayed |
| (F) deletes or withholds files | nothing is deleted locally; status per device (6.2) | freezing is not prevented, only shown |
| (F) corrupts, truncates, mixes files | copy to local, bounds, schema, manifest, chunk digests on adoption (3.6, 5.6) | that copy is skipped |
| (F) plants a crafted SQLite file (triggers, huge rows, WAL, hot journal) | never opened in place; `immutable`, read-only, `trusted_schema = OFF`, step 0 bounds, size cap (3.6) | — |
| (F) plants links or temp-name files | `lstat`, no links followed, `CREATE_NEW`, rename replaces the entry (3.5, 3.6) | a failed publish, retried |
| (F) swaps files between two synced vaults | the manifest does not open; and if it did (a vault copied before set-up), `sync.vault` differs (3.6) | — |
| (F) moves a file of a former epoch back | never merged by a device of the new epoch (7.2) | — |
| (F) fakes a re-key (garbage with a new salt) to stall sync | B pauses its own epoch's peers until the user resolves (7.2) | availability; the message offers "Ignore this file" |
| (F) makes many files, huge files, many valid old copies | 64 files, 128 MiB, cheap pre-check from the state record, verdict cache, heap check (3.4, 3.6, 10) | sync pauses |
| (F) swaps a link, FIFO or device in after the scan; replaces the folder by a link | one directory handle, `openat` without following links, checks on the descriptor, bounded reads (3.6 step 0) | — |
| (F) changes one byte of a chunk (the manifest covers chunks by id only) | chunks of headers to be adopted checked against `digest` at the pull; only that file is skipped (3.6 step 7) | — |
| (F) guesses the master offline | every snapshot, and every version in the service's history, is a full vault with its master slot: one Argon2id run (1 GiB) per guess, as for any copy of the file (DESIGN 9.8). After a master change, an old snapshot with the old master still yields `DK` (UR 2) | a strong master; better a key file or passkeys only (no offline oracle, UR 12); the set-up dialog says so (8.1) |
| (F) reads plain-text metadata | the `vault` row and slot parameters are plain text (F7 §3, §4.2): a new kek salt shows a master change, the flag a key file, the count of passkey and device slots, the recovery code's sequence number, a new `token_salt` a re-key | not hidden; as for a vault file in a cloud folder today |
| (K) forges snapshots after the re-key | new-epoch devices never merge former-epoch files (7.2) | a device that has not caught up merges them until it sees the new epoch (12.1, A6) |
| (K) makes a "new epoch" that opens with the former master, or one dated in the future | a new epoch that opens with the device's current master is refused; the user confirms the re-key and picks between concurrent epochs; no automatic choice by date (7.2, 7.3, 8.2) | a user who types a passphrase (K) knows, and confirms a re-key they did not make |
| (K) suppresses the new epoch's file so an offline device keeps merging forgeries | the catch-up takes slots, keyring, settings and the registry from the new epoch only; former-epoch entries only as review copies on the rotation list; former-epoch tombstones only listed (7.2) | forged content reaches the new epoch as copies the user must review |
| (D) injects entries, removes or adds slots, changes settings | out of scope: (D) has the vault. Slot changes are shown with "Not you? Re-key now" (5.8, 9.3) | as without sync: whoever has `DK` has the vault until a re-key |
| a buggy or older writer | materialisation (5.2, 5.8), strict refusal on inconsistent data (5.6, 5.11) | a spurious conflict copy |
| two devices with one id | identity split detection (3.3) | publishing stops until the user decides |
| the live vault in a synced folder | refused as a sync source; warned (3.1, 3.8) | users who ignore the warning keep today's risks |

## 12. Attacker review

### 12.1 Author's review while drafting

Read as (F) and (K) against revision 0; each finding is resolved in this revision.

| # | Finding | Severity | Resolution |
|---|---|---|---|
| A1 | Merging slots as a union brought removed slots back from any older file: an old master passphrase would open the vault again after it was changed. | high | Removals recorded in `removedSlots` and joined; removal always wins (5.8). Writers without sync detected by comparison with the last snapshot. |
| A2 | Choosing the newer entry by `rev` alone silently lost one side of concurrent edits; vaults updated from format 6 all start at `rev = 1` (EM2 3.2). | high | Version vectors with `base`; concurrent versions both kept (5.2–5.4); equal `rev` with other content is concurrent. |
| A3 | A snapshot that opened with the user's master was taken as "this vault after a re-key", so a file of another vault with the same master could be merged into this one. | high | `sync.vault` must match and the epoch chain must extend the device's (3.6, 7.2). |
| A4 | Former-key files after a re-key: a device holding the former `DK` in its keyring (until the forget step) could open them and merge forgeries. | high | Former-epoch files are never merged by a device of a newer epoch, whatever keys it holds (7.2). |
| A5 | Opening a snapshot in place let a sync client replace it under the open connection and left a journal in the folder. | high | Copy to a private local file, check that it did not change during the copy, open `immutable` (3.6, 3.8). |
| A6 | An offline device B merges whatever its own epoch's key opens; (K) can forge such files and suppress the new epoch's file. | medium | B stops merging its own epoch's peers as soon as it sees an unknown epoch of a known peer; the catch-up carries former-epoch entries only as review copies on the rotation list (7.2, tightened after R1, R2). Residual: before B sees any sign of the re-key, (K) is indistinguishable from a peer; that is the time the re-key has not reached B. |
| A7 | Two devices making the same conflict copy with random ids produced two copies; deleting one left the other on the second device. | medium | Derived ids under `K_sync` (4.3); an existing copy or tombstone of that id stops a second copy (5.4). |
| A8 | Conflict copies sharing attachment ids broke "referenced exactly once"; duplicating them could exceed 32 MiB. | medium | Shared attachments stay with the winner; only the loser's own move to the copy (5.4); limit check refuses the whole merge with a message (5.11). |
| A9 | Adopted chunks were not verified (unlock reads only chunk ids), so a torn snapshot could bring damaged attachments that pass the manifest. | medium | Adopted chunks are checked against the header `digest` before the commit (5.6). |
| A10 | A sequence number kept only in the local configuration was lost with it, and the rollback notice could be defeated by deleting the configuration. | low | Kept in the sealed state (`sync.pub.seen`), covered by the manifest (6.2). The merge does not depend on it anyway. |
| A11 | Device-local state keys (`preUpdateBackups`) taken from a peer would list backups that do not exist here. | low | Merge classes per key; local keys stay local (5.9). |
| A12 | Pulling every 30 s under the Epsilon GC would exhaust the heap in hours. | medium | Pull only changed files; heap check per cycle; adoption keeps records byte-identical so merges open few records; budget measured (10, 14). |
| A13 | Settings merged by "any side" flipped back and forth (card hint). | low | Last writer wins with `(at, dev)` in `sync.lww`, then the setting is re-applied to entries (5.9, 5.11). |
| A14 | An entry edited concurrently with its purge could not be kept under its id (an entry and a tombstone with one id are invalid). | medium | Kept as a conflict copy with `why = "purge"` (5.5). |

### 12.2 Independent adversarial review

One round of review of revision 0 (after the author's review) by a reviewer who had not written it,
briefed as an attacker who controls the sync folder (F) and, separately, holds a former key (K),
against this text, the format specification and DESIGN.md. Every finding was checked against the
text before it was accepted. Resolutions are in revision 1:

| # | Finding | Severity | Resolution |
|---|---|---|---|
| R1 | The catch-up merged B's former-epoch slots, removal marks, registry, settings and tombstones into the new epoch: a forged `removedSlots` naming the new master, a former master with a later `created`, a recovery slot with a huge sequence number, or forged tombstones could lock the user out or delete entries in the new epoch. | high | The new epoch is the authority for the `vault` row, slots, keyring, registry, settings and rotation; former-epoch changes to them are discarded and listed; former-epoch tombstones are only listed (7.2). |
| R2 | Classifying carried edits by vector components is forgeable: (K) can claim A's component, so a forged version dominates A's and becomes the main entry. | high | No former-epoch version ever wins in a catch-up: anything not equal to or dominated by the new epoch's version becomes a `rekey` copy (7.2). |
| R3 | (K), who may know the former master, can make a "new epoch" that opens with it; "later `since` wins" and "newest epoch" let (K) pull even the re-keying device or a joining device into it. | high | A new epoch that opens with the device's current master is refused; the user confirms the re-key and picks between concurrent epochs; no automatic choice by date (7.2 steps 3 and 5, 7.3, 8.2); 3.6 says the identity checks prove nothing against (K). |
| R4 | Equal vectors with different content dominated each other, so one version won silently (two devices with one id, a restored live vault). | high | Rule 3 of dominance: equal vectors with different content are concurrent (5.2); restore detection before materialisation; files of a split id are not merged (3.3). |
| R5 | A single `base` taken from the winner was not monotone: older versions of the other lineage were never dominated again and kept producing copies; a tombstone of one lineage never deleted versions of the other. | high | `base` is a set joined by every merge; dominance requires inclusion (4.1, 5.2, 5.3). |
| R6 | Tombstones written without sync (`"ext":{}`) dominated nothing, so every purge by an older version came back as a copy on every device. | high | Materialised from the sealed sync index, with a fallback by `rev` and time (5.5); the narrow fallback case is a stated limit (10). |
| R7 | The tie-break of two tombstones hashed JSON that included the joined `ext.sync`, so the choice depended on the merge order. | medium | Hash without `ext.sync` (5.5). |
| R8 | Slot conflicts: removals on two devices could leave `{R}` with no remedy; clock skew could remove every master; `created` was optional and loosely parsed; `removedSlots` filled up. | medium | New slots dated after what they replace; parsed-instant comparison; removal reasons with slots put back to restore the slot set rule; capacity rule (5.8, 4.4). |
| R9 | Slot removals by older writers were detected against the last snapshot in the folder, which (F) can delete, and a restored vault would record new slots as removed. | medium | Compared with `sync.slots` in the same sealed state (4.2, 5.8). |
| R10 | An old copy of a device's own file was treated as an identity split; (F) could force new ids until the registry was full; a restored device's numbers could fall below what peers had seen. | medium | Only a larger number or the same number with another hash is a split; new ids only on the user's confirmation; numbers continue from every known source (3.3, 3.7, 6.2). |
| R11 | One changed byte in a chunk of one peer's file passed the manifest and then refused the whole merge, pausing sync for every peer. | medium | Chunks checked at the pull; a defect excludes only that file (3.6 step 7, 5.1, 5.6). |
| R12 | Last-writer-wins settings had no deterministic tie without `lww` entries, missed changes by older writers, and a future `at` was sticky. | medium | Tie ends on the value hash; `v` detects older writers; `at` at least the previous + 1 ms; the catch-up takes settings from the new epoch only (5.9, 7.2). |
| R13 | Setting `rotation.since` on overflow contradicted "one `since` per epoch"; listed ids with an older `rotationDone` were not reopened. | medium | Carried entries are marked in the entry (`ext.sync.rekey`); `since` is set only by a re-key; F7 §16 amended (4.1, 4.4, 5.9). |
| R14 | The 48 MiB cap was below valid vaults (format 7 has no entry count limit); a peer would skip such a snapshot for ever without the publisher knowing. | medium | 128 MiB from a vector of the largest supported vault; the publisher checks its own snapshot and pauses with a message (3.5, 3.6). |
| R15 | `lstat` then open by name left a race: a link, FIFO or device swapped in, or the folder replaced by a link. | medium | One directory handle, `openat` without following links, checks on the descriptor, bounded reads, `unlinkat` after an inode check; the implementation route is named (3.6 step 0). |
| R16 | Full verification of every publish and of every planted valid old copy exhausted the heap. | medium | Pre-check from the state record, verdict cache, cheap publish check, publishes in the budget (3.4, 3.5, 3.6, 10). |
| R17 | The threat model missed the offline oracle on every snapshot and its history, and the plain-text metadata of slots and the `vault` row. | medium | Rows added to 11; the set-up dialog recommends a key file or passkeys (8.1). |
| R18 | A conflict copy of a read-only entry dropped shared attachment references, which is an edit the reader must not make. | low | Read-only losers keep their attachment list; shared attachments duplicated (5.4). The conflict actions are not offered for read-only copies (9.2). |
| R19 | `sync.pub.file` was the hash of the file it is part of, and writing it would trigger another publish. | low | Own file hashes kept in the configuration; writes of `sync.pub` alone do not trigger a publish (3.3, 3.4, 4.2). |
| R20 | Missing amendments to the specification and points a second implementation could not resolve (result `sync.rev`, the order of combining and removing versions, label merge, conflicting declarations, `sync.rev` > `rev`, materialisation's transaction, the leave order). | low | All listed in 4.4 or settled in 4.2, 5.2, 5.3, 3.4 and 8.3. |

No high or medium finding is open. Residual risks are in sections 10 and 11.

## 13. Test vectors and tests

### 13.1 Merge vectors

`src/test/resources/vectors/sync-merge-vectors.json`, produced and checked by the Java reference
(`SyncMergeVectorsTest`) and recomputed by `check_sync_vectors.py` (Python standard library only),
before any second implementation exists (UR 17.10). The inputs are plaintext records with fixed
ids, a fixed `K_sync` and fixed device ids; the outputs are the resulting plaintext records, the
copies with their derived ids, and the refusals. Cases:

| # | Inputs | Expected |
|---|---|---|
| M1 | the same entry, same content, vectors `{A:1}` and `{A:1}` | unchanged |
| M2 | `{A:2}` and `{A:1}`, same base | the `{A:2}` version |
| M3 | `{A:2}` and `{A:1,B:1}`, `updated` of the second later | the second wins, vector `{A:2,B:1}`, a copy of the first with its derived id |
| M4 | as M3 with equal `updated` | the larger `rev` wins |
| M5 | as M4 with equal `rev` | the larger content hash wins |
| M6 | two versions without `ext.sync`, `rev = 1`, different content (two format 6 updates) | both kept: different bases |
| M7 | two versions without `ext.sync`, same content | one, no copy |
| M8 | a live entry with `sync.rev` 3 below its `rev` | materialised: this device's component + 3 |
| M9 | three concurrent versions, merged in all six orders and n-way | the same winner and the same two copies in every order |
| M10 | a version dominated by one input and concurrent with another, n-way | no copy of the dominated version |
| M11 | an entry with a tombstone that dominates it | deleted |
| M12 | a tombstone and a concurrently restored version | the tombstone, and a copy with `why = "purge"` |
| M13 | two tombstones of one entry | the larger `(deleted, rev, hash)`, vectors joined |
| M14 | a copy whose id is already a tombstone | no copy |
| M15 | a loser with a password, two history items and a hidden field | copy with derived secret ids, aad of the copy |
| M16 | winner and loser share one attachment, the loser has one of its own | shared stays with the winner; the loser's moves with derived id; chunk aads |
| M17 | a read-only entry (`crit`) in conflict | the same rules; content unchanged but ids |
| M18 | an `ext` with number literals `1e2`, `1.50` in both versions | kept literal for literal in result and copy |
| M19 | equal vectors `{A:3}`, different content (a reused id) | concurrent: winner and copy |
| M20 | lineages with bases `[x]` and `[y]` merged, then an old `[x]` version | the merged `[x,y]` version dominates it; no copy |
| M21 | a tombstone without `ext.sync`, with and without a sync index entry | dominance from the index; else the fallback by `rev` and `deleted` |
| M22 | `sync.rev` greater than `rev` | treated as without `ext.sync` |
| S1 | slots `{M1,R1}` and `{M2,R1}` with `removedSlots = [M1]` | `{M2,R1}` |
| S2 | `{M2,R1}` (removed M1) and an old file `{M1,R1}` | `{M2,R1}` |
| S3 | two new masters | the later `created`; the other in `removedSlots` |
| S4 | two new recovery slots, sequence numbers 4 and 4 | the later `created` |
| S5 | 17 passkeys in the union | the snapshot that brings the excess is excluded |
| S6 | `{M,R,P}`: A removes M, B removes P | M put back (removed by `r` only), the user told |
| S7 | a master replaced on a device whose clock runs behind | the replacement's `created` is after the replaced one's |
| T1 | `cardNumberHint` false at 10:00 on A, true at 10:05 on B | true; hints filled |
| T2 | `formatUpdates` with different items | union in order |
| T3 | `rotation` present on A, absent on B with `forgot` = its `since` | absent |
| T4 | an unknown state key declared `lww`, and an undeclared one | as declared; local |
| K1 | keyrings with different imported keys | union, pruned to needed keys |
| K2 | one `(salt, m, t, p)` with two keys | refused |
| E1 | a snapshot with a chain that extends the device's | catch-up allowed |
| E2 | a chain that does not extend it; a matching chain with another `sync.vault` | refused |
| E3 | two chains with different last elements | no automatic choice: the user picks |
| E4 | a catch-up where B's version claims a larger component of A | A's version stays main; B's is a `rekey` copy with `ext.sync.rekey` |
| E5 | a catch-up with a former-epoch `removedSlots` naming the new master, a former recovery slot with sequence 2^32 − 1, and a former tombstone | slots and marks from the new epoch only; the tombstone listed, not applied |
| E6 | a "new epoch" whose master slot opens with B's current master | refused |
| D1 | `derived("copy", …)`, `derived("copy-secret", …)`, `derived("copy-attachment", …)` for fixed inputs | the UUIDs (version 4, variant 10) |
| L1 | the largest `ext.sync` (32 members) and the largest `sync` state key | their byte counts; the entry still within the record limit |

### 13.2 Other tests

* **Property tests** (jqwik or a seeded generator): three to five simulated devices with their own
  live vaults perform random edits, trashes, restores, purges, attachment changes, master and
  recovery changes and settings, exchange snapshots in random order, with random rollbacks,
  duplicates and deletions of files in between. Assert: after every device has merged every
  other's last snapshot, all live vaults have the same **logical digest** (the plaintexts of all
  records and the slot set, without `sync.pub`, generations and nonces); no edit was lost (every
  version ever written is a result, a dominated ancestor of a result, or a copy); the slot set rule
  and every format limit hold; the merge of an old file after a newer one changes nothing.
* **Folder tests** with a fake sync client: uploads in the middle of a write (the old file, the
  transient file), renames over an open copy, conflict copies with every tool's naming pattern,
  `.icloud` placeholders, a symbolic link at the snapshot name and at the transient name, a file
  growing during the copy, a FIFO and a link swapped in after the scan, 65 files, a file one byte
  above the cap, a chunk with one changed byte, a crafted file with a trigger, a WAL file, a hot
  journal, a file of another vault, a file of a former epoch, a garbage file with a new salt.
* **Identity tests:** a cloned configuration on two devices; a live vault restored from a backup;
  a vault copied to a new device.
* **Re-key tests:** A re-keys while B is offline with edits; B catches up (review copies,
  `ext.sync.rekey` on the rotation list, former key back in the keyring when needed); a forged
  former-epoch file is never merged by A, and by B only before it sees the new epoch; a forged
  former-epoch file that claims A's component, removes A's new slots, adds a recovery slot with
  sequence 2^32 − 1, sets settings with a future `at` or tombstones entries changes no slot,
  setting or entry of the new epoch (vectors E4, E5); a "new epoch" that opens with the former
  master is refused (E6); concurrent re-keys wait for the user's choice; a crash at every step of
  the catch-up leaves B's former live vault intact.
* **Format compatibility:** the released 2.x jars open a synced live vault, edit entries and change
  the master; the next materialisation counts the edits and records the removed slot.
* **Memory:** bytes allocated per pull, merge and publish for 500 and 2 000 entries and 32 MiB of
  attachments, as `RekeyMemoryTest` measures a re-key; and for a folder with 63 valid old copies
  (each rejected from its state record).

## 14. Implementation plan

Small pull requests, each with its DESIGN.md, API.md, user-guide and SECURITY.md changes.

0. **Specification.** Section 4 into docs/vault-format-7.md; docs/sync-1.md with section 5 as
   reader and writer rules; `sync-merge-vectors.json` and `check_sync_vectors.py`.
   *Done when:* the Python script recomputes every vector of 13.1 from the text alone, and
   `Format7VectorsTest` passes with an entry and a tombstone carrying `ext.sync` and a state record
   carrying `sync` (kept byte for byte by the current writer).
1. **Merge engine and manual merge.** `ext.sync` written on every edit (device id per vault and
   device in the local configuration), materialisation, the merge of section 5 with derived ids and
   conflict copies, `hatch vaults merge`, *Merge into <vault>* for conflict copies, the conflict
   review (9.2). *Done when:* every vector of 13.1 passes in Java; the property test of 13.2
   converges over 10 000 seeded runs with two inputs; merging a conflict copy of the fixture vault
   keeps every version of every entry; merging the same copy twice writes nothing the second time;
   a crafted copy with a damaged chunk, a duplicate secret id with other content, or 33 MiB of
   attachments in the union is refused and the live vault is byte-identical afterwards.
2. **Folder sync.** Exchange folder, snapshots, publish and pull (3.4–3.7), device registry,
   sequence numbers and the rollback notices (6.2), slot merge with notices (5.8, 9.3), status UI,
   `hatch sync …`. A re-key on a vault with sync is refused in this phase ("stop syncing on the
   other devices, re-key, set up sync again"). *Done when:* the folder, identity and property tests
   of 13.2 pass with three to five devices; an old snapshot put back is reported and changes
   nothing; a master change on one device opens the vault on the others after their next merge,
   and the old master opens no merged vault; no SQLite file and no `-journal` ever appears in the
   exchange folder (asserted by the fake client); memory per pull and merge is measured and stays
   within the budget decided under 15, question 8.
3. **Re-key across devices.** Epoch chain, never merging former epochs, the pause and catch-up of
   7.2, concurrent re-keys, device removal with the re-key offer. *Done when:* the re-key tests of
   13.2 pass, including the forgeries and the crash at every step of the catch-up; every entry
   carried from the former epoch is a review copy on the rotation list; no slot, setting or
   registry entry of the new epoch differs from the re-keying device's after the catch-up.
4. **Retention** (only after the owner decides 15, question 3): dropping tombstones and removed
   slot ids that every active device has acknowledged. *Done when:* the property test with
   retention never resurrects an entry or a slot, including a device that returns after the
   retention period (it is refused and asked to join anew).
5. **Native core.** The Rust core passes `sync-merge-vectors.json` unchanged.

## 15. Open questions for the owner

1. **Architecture.** Snapshots per device with a local live vault (recommended), or merging the
   conflict copies of a live vault kept in the synced folder (simpler set-up, but keeps every
   problem of section 2)?
2. **Entry-level conflicts with copies** (recommended), or a field-level three-way merge, which
   needs each device to keep the last merged version of every peer (a second local file per peer,
   about the size of the vault)?
3. **Tombstones and removed slot ids:** keep for ever (about 150 bytes and 35 bytes each), or drop
   once every active device has acknowledged them and a device that returns after that must join
   anew (phase 4)?
4. **Slot changes from another device:** apply with a notice (recommended: the other device had
   `DK` anyway), or hold them until the user confirms on this device with a re-entry?
5. **Deleting files in the folder:** is deleting this device's merged conflict copies automatically
   (3.7) acceptable, or should the user confirm?
6. **Limits:** 32 device ids per vault ever, 64 files, 128 MiB per snapshot?
7. **Specification:** the merge rules as their own document docs/sync-1.md (recommended), or as a
   section of docs/vault-format-7.md?
8. **Memory budget under the Epsilon GC:** accept a measured allocation per pull (about the
   snapshot's size) with the 80 % heap check and "restart to continue", or move verification of
   snapshots into a short-lived helper process (which would need the keys passed to it)?
9. **Non-interactive `hatch`:** never sync (recommended), or publish after a scripted write?
10. **Conflict winner:** later `updated` (recommended) or "this device's version stays the main
    entry" (different on every device, so not deterministic; would need the copy to be chosen per
    device in the UI only)?
11. **Re-key across devices:** is the confirmation step of 7.2 (step 5) and the user's choice
    between concurrent epochs (7.3) acceptable, or should a re-key on a synced vault first require
    every other device to be removed (simpler, and the devices join again afterwards)?
12. **Sync index:** a sealed application file beside the configuration (5.5), or accept the
    fallback for tombstones of older versions and do without it?

## 16. Later or rejected

* **Syncing the vault file itself** with a merge of its conflict copies as the main design:
  rejected (section 2); kept only as the manual merge of 8.4.
* **A change log** (append-only journal files of operations instead of snapshots): rejected for
  now. Smaller uploads, but replaying operations needs their order and a causal history that the
  folder cannot guarantee, and a lost journal file loses changes. Snapshots carry state, which a
  monotone merge can take in any order.
* **Attachments as separate content-addressed files** in the exchange folder, so that a publish
  uploads only what changed: later, with a format that allows it.
* **Field-level merge:** later, if question 2 is decided so.
* **Per-device keys and revocation without a re-key** (a device that leaves loses access): needs
  the vault encrypted per device, which is a different design; rejected for format 7.
* **Merging through the browser extension or the native apps' own cloud storage** (CloudKit,
  `storage.sync`): rejected; the folder is the only transport, and the native apps use it through
  the file provider.
* **Real-time sync** over a local network between running instances: later, if asked for; it
  would be another transport for the same snapshots and merge.
