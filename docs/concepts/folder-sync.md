# Concept: synchronising a vault through a shared folder

*Status: draft, December 2026 (revision 4: the final check folded in, 12.5; revision 3: a
re-review, 12.4; revision 2: a second independent adversarial review, 12.3; revision 1: the
author's attacker review and a first independent review, 12.1 and 12.2). The attacker review has no
open high or critical finding. Phase 0 (specification) and phase 1 (merge engine and manual merge,
section 14) are built; of folder sync (phase 2) only listing, reading and writing the exchange
folder is (3.4 step 1, 3.5 steps 3 to 5, 3.6 steps 0 to 3), making this device's snapshot (3.4 step 4, 3.5 steps 1
and 2), and what a device remembers of it (3.3: the
configuration, the high-water file, the sequence numbers, the new device id) with the set-up and the device
registry (8.1, 4.2, the checks of 3.1), and one cycle
(3.4), none of it yet used by the app: when a cycle runs (3.4 "When") is still
missing for the user, as is a way to leave (8.3, built in the engine), of 3.3 the messages and the mark on an id that was given up, of 3.7 every deletion of a file. Section numbers of the form "DESIGN 9.4" refer to
[DESIGN.md](../../DESIGN.md), "F7 §16" to the specification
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
* The live vault stays where it is (`~/.hatchlock/<name>.db` by default). Setting up sync refuses a sync folder inside the local `sync/`
  folder, and
  a live vault, or the local `sync/` folder below, inside the sync folder or the exchange folder (compared by real path, and
  each folder above by file identity, since a mount gives a folder a second path), and warns when the live vault's
  folder looks synced: under `~/Library/Mobile Documents`, `~/Library/CloudStorage`, a folder with
  `.stfolder` (Syncthing), a file `.dropbox` or a folder `.dropbox.cache` (a folder `.dropbox` holds only the settings of the
  Dropbox app) or a `desktop.ini` of OneDrive, or a network mount (on Windows only a share opened by its name: a mapped
  drive cannot be told from a disk). iCloud also keeps `~/Documents` and `~/Desktop` if the user chose so. Nextcloud and iCloud
  for Windows leave no trace that is looked for. The warning offers to move the vault (`hatch vaults move`, the move rules of DESIGN 9.4).
* Per device and vault, a small **sync configuration** lives in the per-user, local, never-synced
  folder beside `locks` and `instances` (DESIGN 9.4): `sync/<sha256>.json` (owner-only; `<sha256>`
  as for the lock file), holding the sync folder's path, the exchange name, the device id, this device's label, and
  the sequence numbers and `ident`s of the last 16 snapshots it published (3.3), a copy of the master slot that waits
  for the user at the unlock, if there is one (5.8 step 4), and the ids of the devices that the user has confirmed here (5.8). It holds no
  secret. Beside it: the **high-water file** `sync/<sha256>.hw` (3.3, kept out of backups), the
  **sync index** `sync/<sha256>.idx` (5.5, sealed under `RK`), and the folder `sync/tmp/` for
  temporary copies (3.4). All are application conventions, like the lock files; losing them costs
  precision or a new device id (3.3, 5.5), never data.

### 3.2 The snapshot

A snapshot is a **format 7 vault file** (F7 §3), written by `VACUUM INTO` from the live vault
right after a merge (3.4), inside an **envelope** that authenticates it before any SQLite code
reads a byte of it. The vault file is the whole vault: slots, keyring, entries, secrets,
tombstones, attachments and chunks, the state record and the manifest. That makes it:

* verifiable by the existing reader, with the same bounds, schema and manifest checks;
* openable by a device that joins with the master passphrase (8.2);
* a full copy of the vault under its slots of that time, as every backup is (UR 9.4).

```
file    = header || tag (64) || payload
header  = "hlsync2\0" (8) || epoch (8) || dev (4) || seq (8) || ident (32)
          || unlock length (4) || unlock || payload length (8)
unlock  = token_salt (32) || m (4) || t (1) || p (1)                         the payload's vault row
          || slot count (1, 0 to 17)
          || for each master and passkey slot of the payload, sorted by id:
             id (16) || kind (1) || params length (2) || params || wrapped length (2) || wrapped
payload = the format 7 vault file, `payload length` bytes
epoch   = first 8 bytes of SHA-256(token_salt)                                7.2
dev     = the publisher's device id (4 bytes)                                 3.3
seq     = the publisher's sequence number in this epoch, 1 to 2^53 − 1       6.2
ident   = SHA-256 of the payload's manifest record (193 bytes as stored)     the snapshot's identity
K_snap  = HKDF-Expand(RK, "seed-perm-pw-mgr/v1/sync/snapshot", 64)
tag     = HMAC(K_snap, header || payload)                                     HMAC-SHA-512 (F7 §2)
```

Every length is bounded before it is read: `unlock` at most 32 KiB, each `params` within its
kind's bound (F7 §18.2 step 0), each `wrapped` exactly 161 bytes (97 + 64), `payload length`
equal to the file size minus header and tag and at most the cap (3.6). The `unlock` block has a
strict grammar; anything else refuses the file before any key derivation: `unlock length` equals
the bytes the grammar consumes (no trailing bytes); the parameters pass F7 §2; `slot count` equals
the number of slots that follow; every slot's `kind` is 1 (master) or 2 (passkey), an unknown kind
is refused; at most one master and at most 16 passkeys; slot ids distinct and strictly increasing
as unsigned bytes; each `params` decodes as F7 §4.2 for its kind with version 1.

* **Authenticated before SQLite.** A device of the same epoch checks the tag over the whole file
  with a streaming HMAC through one reused buffer, over its finished private copy, before it opens
  that copy with SQLite (3.6). A file from someone without `RK` is
  noise to it; the SQLite parser, the schema check and the bounds of F7 §18.2 are a second line,
  no longer the first.
* **Unlock without SQLite.** The `unlock` block carries what a device needs to reach `RK` of the
  file's epoch: the token salt and parameters, and the master and passkey slots (parameters and
  wrap, F7 §4). A device that lacks that epoch's key (a re-key elsewhere, 7.2; joining, 8.2) opens
  a slot from the header with the typed passphrase (aad of F7 §4.3 computed from the header),
  derives `RK` and `K_snap`, and checks the tag before SQLite sees a byte of the payload. The block
  is covered by the tag, and after the tag the reader checks that it equals the payload's `vault`
  row and slots (3.6 step 6). It contains nothing that the payload does not hold in plain text
  already (F7 §3, §4).
* **Identity.** `VACUUM INTO` copies the manifest record byte for byte, so `ident` is the hash of
  the live vault's manifest record at the publish. It names a snapshot independently of nonces,
  page layout and file names; `seen` (4.2) and the configuration (3.3) record it.
* **In plain text:** the epoch, the device id (also the file name), the sequence number (how often
  the device published), the lengths and the unlock block (all plain text in the payload as well).

The state record of the payload carries the publisher block `sync.pub` (4.2), which must agree
with `dev` and `seq` of the header. Extension `.hlsync`, so that the vault list of the live folder
never mistakes one for a vault or for a conflict copy of one.

### 3.3 Device identity

* **Device id:** 4 random bytes as 8 lower-case hex digits, created when the device enables sync
  for a vault, unique within the vault's device registry (4.2; a collision is re-drawn when the
  device joins). It names the device's snapshot file and its component in version vectors (5.2).
  It is not secret.
* **Where it lives:** in the sync configuration (3.1), in the live vault's `sync.pub.dev` once this
  device published, and in the **high-water file** below. Before the first commit after an unlock, of any
  kind, the configuration and the high-water file must agree with each other and with the vault. Another
  device in `sync.pub.dev` is no contradiction: computers that take turns on one vault file name each other.
* **The high-water file** `sync/<sha256>.hw`, beside the configuration, holds the device id, the
  epoch, the last sequence number published, the sum of the counters given out (below), and the manifest
  generation of the live vault after the last write of a sync-aware writer on this device. It is written (with `fsync`) **only after a
  write transaction has committed**, with the generation that commit wrote (never before the commit,
  never for a merge that was refused or rolled back), and by every publish (3.5 step 2). A crash
  between a commit and this write leaves the file one generation behind the vault, which reads as
  "only writers without sync wrote" and changes nothing; the opposite order would leave it ahead of
  the vault and burn a device id for nothing. A file that **cannot be written** after a commit is deleted (a new
  id at the next unlock), since one that stays behind for long would accept a restored vault; if it cannot be
  deleted either, the next commit is refused, in this session and after the next unlock. With a new id it is written at once, with the generation the vault
  has. It is **kept out of backups**: on macOS with the Time
  Machine exclusion attribute (`tmutil addexclusion`), on Windows it lies in `%LOCALAPPDATA%`, which
  File History does not back up by default; on Linux backup tools have no common exclusion, and the
  help says to exclude the folder. A backup therefore usually cannot bring it back together with an
  old vault (exceptions in 10).
* **The `sync/` files follow the vault.** `<sha256>` is derived from the vault's path (3.1).
  `hatch vaults move`, a rename of the vault and *Restore* under the same name move or re-key the
  configuration, high-water file and sync index together with the vault in the same operation (without the index if it
  cannot be moved);
  until all is moved, a high-water file that agrees with nothing stands under the new name, so a crash from then on
  costs the id and never brings an old configuration back;
  a vault moved by other means (Finder) finds no high-water file at its new path and takes a new
  device id (the safe side).
* **Restore and copy detection (automatic, local).** If the high-water file is **missing**, names
  **another device id**, or records a **later state than the live vault** (a larger generation or
  sequence number: the vault went back), the vault's counters may already have been used for other
  content (a whole-device restore, a vault restored from a backup, a vault copied to another
  computer). So it is if its epoch is not one of the vault's, and if the **configuration** is behind it (a smaller
  sum of counters or last sequence number: an old configuration under another computer's vault file would agree
  with that file; so does a configuration without folder sync beside a high-water file). The device then takes a **new device id** without asking, marks the old id as a
  removed stub in the registry (4.2), merges the old id's snapshot in the folder like a peer's,
  deletes it after the merge, and tells the user ("This computer syncs as a new device, because
  its vault was restored"). **The mark waits for the merge:** the others ignore the files of a removed device, so an id is
  marked only once its snapshot was merged, never because its file is missing: it may only not have arrived yet, and
  hold the only copy of the edits made after the backup. Until then the old id stays in the list of devices, which
  costs a stale line, never an edit. An id given up by a set-up through another folder (8.1) is marked at once if
  the vault still holds the publisher block of its last snapshot, or it published none: the vault then holds all that
  the snapshot does. The counters do not tell, since a new entry has none. (A cloned computer that still uses that id then stops as
  removed.) A new id does not bring a computer back whose last id is marked as removed (7.4; after a restore of
  the local files this can be its own mark): it registers only after a new set-up. The new component starts at 0, so no counter is ever reused. A
  generation that only grew (a writer without sync wrote) is normal and changes nothing.
* **The counters given out (every edit, with or without a sync folder).** All of 5.2 rests on one
  rule: a pair (device, counter) in the vector of one entry id stands for one content, for ever.
  Sequence numbers and the generation cannot guard it alone: a sync service that holds the vault file
  itself (8.4) may put another device's file, with the *same or a higher* generation, in the place
  of this device's. The configuration therefore also records, for every entry and tombstone, the
  **highest counter this device gave out** (the entry id as a hash). The device id is used on a live
  vault only while the vault holds **exactly** these counters:
  * one is **lower**, or its entry is **missing**: a file without this device's last edits took the
    vault's place, and the next edit would give a counter out again. New device id;
  * one is **higher** than recorded: something else gives counters out under this id (an old
    configuration came back, a cloned computer). New device id; the same if a copy to be merged
    holds such a counter.

  Counting on above the highest counter would not do: the vector would then claim the edits in the
  file that was replaced (they are below it), and a merge would drop them. An equal counter is proof
  only because it is read as **stored**: the edits of a writer without sync, which 5.2 adds to it,
  are not compared, since two different edits on two computers give the same number. A
  tombstone without `ext.sync` agrees with every counter: its id never becomes an entry again.
  The counters are written, with `fsync`, **before** the transaction that uses them commits, and
  taken back only if it certainly did not commit. A crash in between leaves them ahead of the vault:
  a new id, never a counter used twice. If they cannot be written, the file is deleted (no file: a
  new id at the next unlock), with folder sync the high-water file instead, which keeps the folder's settings; if
  that fails too, the edit is refused. If a new id is due and cannot be written, or
  the configuration cannot be read, none is used: the high-water file is made invalid, which forces a new id
  later, and the vault is written as by a version without sync. Devices that take turns on one file
  keep their ids, since every file then holds all earlier counters. A new id is used up only when a
  file really went missing from the line, so the 32 of 4.1 and 4.2 last.
* **Two devices with one id.** A direct computer-to-computer migration may copy the high-water file
  too. Then two devices publish the same file name, and the sync tool makes conflict copies of it.
  A device notices it when a file with its own id as publisher has, in this epoch, a sequence
  number **larger** than the last one it published, or the **same** number with another `ident`
  (the configuration keeps the numbers and `ident`s of the last 16 publishes). A smaller number is
  only an old copy of its own file (a rollback, 6.2): it is ignored and the device publishes again.
  On a split the device stops publishing, does **not** merge files of its own id (their vectors
  reuse its counters, so dominance would be wrong, 5.2), and asks the user to continue as a new
  device (a new id). Only that confirmation or the automatic rule above draws a new id; a file
  planted in the folder never does (4.2).
* **Its own counter** continues from the largest of the live vault's `sync.pub.seq`, the
  configuration and the high-water file, in the current epoch. A peer's `seen` entry for this
  device never moves it (a holder of `DK` could write any number there).
* **Labels** ("MacBook") are kept in the device registry (4.2), sealed. They are what the user
  sees; the local configuration keeps this device's own as well, in plain text, for the time before it is registered
  under a new id; the ids are for the files.
* **Removed.** A device that finds its own id as a removed stub in a merged registry (7.4) stops
  syncing and says "This computer was removed from sync on <device> on <date>"; it can join again
  as a new device (8.2).

### 3.4 The sync cycle

The sync engine runs inside the process that holds the vault lock (DESIGN 9.4), only while the
vault is unlocked and writable, because it needs `RK` and writes the live vault. One cycle:

1. **Scan** the exchange folder: names, sizes and modification times of regular files, not
   following links. Hidden files, transient names (3.5) and placeholders are skipped. Files are
   taken in this order: the canonical names of registered devices (`<id>.hlsync`), then the others
   by name; at most 64 per cycle. The rest are skipped and reported ("the sync folder holds too
   many files"); they never stop the files that come first. The canonical names are looked up, not
   searched for, and a listing ends after 1 024 entries of any kind: the JVM frees no memory (10),
   and a listing can be made endless.
2. **Pull**, within a **byte budget** of 512 MiB read per cycle, and at most 1 GiB per hour spent on
   files whose tag turned out wrong (further such files wait for the next hour): for each file read
   the header (3.2) and skip it without reading further if its `(dev, epoch, seq, ident)` belongs to
   a file whose tag **verified** earlier (merged, ignored, or refused) or earlier in this cycle. An
   unauthenticated header never causes a skip by itself: a planted copy of a real header only costs
   one read. Otherwise copy the file into a private local temporary file, authenticate and verify it
   (3.6), and decide what it is (3.7). Verdicts are cached by `(dev, epoch, seq, ident)` for files
   with a valid tag and by the SHA-256 of the whole file for those with a wrong tag, so a renamed or
   touched file is not read again (a file refused before its tag costs at most its header, is not
   hashed, and is known again by its name, size and time only). A file that fails is reported once (6.3) and its name is retried with back-off (1
   minute, doubling, at most 1 hour). A failure of one file never stops the others.
3. **Merge** all accepted snapshots and the live vault in **one write transaction** of the live
   vault (section 5), after the identity checks of 3.3: n-way, not one file after another, so that
   a version that is already superseded in some file never produces a conflict copy (5.4).
   Materialisation (5.2) is part of this transaction.
4. **Publish** if the live vault changed since the last publish by anything but a change of
   `sync.pub` (its `seen` included) and materialisation alone (a merge that took something else,
   or a local write), or if the last publish is more than 24 hours old (a **heartbeat**, so that
   the others can tell a quiet device from a withheld one, 6.2): write `sync.pub` (4.2) in a write
   transaction, then the snapshot (3.5). Because merging a peer's heartbeat changes only `seen`,
   heartbeats never cause publishes elsewhere (no ping-pong). Each heartbeat costs every peer one
   pull of the whole file per day; that is part of the budget of question 8 (15).

**What the cycle adds to these steps** (`SyncCycle`):

* **The own file first.** This device's file is read before the others' and before the budget. Nothing is published
  before it was judged as it is listed now, since a snapshot of a cloned computer under the same id must be seen, not
  replaced (3.3). If it stays unread (not downloaded, changing, unreadable), an edit waits 2 minutes and goes out all the
  same, or an evicted file would hold every edit; a clone's file can then be replaced unseen. On a computer that cannot
  take files in (a full disk) the header decides, though anyone may have written it: a number that this device did not
  give out holds the publish. A file under this id of another epoch is replaced: whether a clone re-keyed is for 7.2.
  After a publish, or if its size or time changed, the own file is checked in full, at most every 10 minutes.
* **What is unpublished.** The vault's manifest record is compared with that of the last snapshot made, which is on
  record on this computer; a merge that brought nothing leaves nothing to publish. A snapshot that was made but did not
  get into the folder is made anew: the own file is compared with the last one made in every cycle. (If it is not
  downloaded, after a crash at that moment, the edit goes out with the next one or the heartbeat.)
* **The own file is missing or was replaced by an older one:** published again, after 1 minute, then twice as long each
  time, at most an hour. Someone who deletes it again and again would otherwise use up this device's memory.
* **Verdicts** are in memory, for one unlock: the vault file may be replaced while it is locked. A file whose size and
  time are unchanged is not opened for an hour; then its header is read again, since the time comes from elsewhere. A
  file with a right tag that could not be merged waits by its number and ident, whatever its name.
* **Old snapshots** with a right tag end with the verdict of their header: the vault is not gone through for them.
* **Limits beyond step 2.** Once 1 GiB of files that failed was read in an hour, a file under a registered device's name is
  still read if it has not failed yet. Under any other name at most 256 files are opened in an hour. A folder with more
  names than a cycle takes is listed once an hour; the registered devices' names are looked up every time.
* **Trouble with the others' files** (a full disk) does not hold this device's edits: the vault is brought up to date
  alone and published. It then takes one file per cycle until all are in, those last that
  failed here before. Pulling and publishing wait on their own; only trouble with the vault itself, and too little
  memory, pause the whole cycle.
* **An id that this computer gave up** is not marked as removed by a cycle (3.3), though its file may be merged: that a
  later one is still on its way cannot be ruled out here, and the others would ignore it for ever.

**When** (`SyncSchedule`). At every unlock (after the purge of F7 §13.2), after every local write (debounced:
5 s without a further write, 30 s at most), and every 30 s while the vault is unlocked; a scan reads only names and
attributes. There is no file-system watch: on macOS Java polls for it as well, and a network share reports nothing.

* **Distances.** (*Sync now* passes over them, at most 6 times an hour: 8.1.) A cycle that publishes allocates about 50 KB per entry (96 MB with 2 000), which the JVM never frees; an
  idle one 0.12 MB. After a cycle that published, the next one therefore waits 30 s, 2 minutes once a quarter of
  the heap is used, and 4 minutes from half of it on. A cycle that could not take everything in is followed by the next after 1 s,
  at most 20 times an hour.
* **A lock comes first.** It is announced before it waits for the vault, and a merge or snapshot in progress ends before
  its next file or commit; nothing is half written. No lock waits for the folder, except that the user's own *Lock* and
  *Quit* first let the edits made so far go out, for at most 2 s, and not at all if none waits or sync has a problem. The
  idle lock and the lock on wake never wait. What did not get out goes out after the next unlock. A cycle that waits for a
  folder that hangs holds no key: once the vault is locked, it gets none any more. (A lock
  while the tag of a local copy is computed is over before the key is wiped: at most 128 MiB of local reading.)
* **Closing.** The lock of the vault file is released only when the cycle has ended. If it hangs in a dead folder,
  a switch to another vault goes on and the old one counts as in use until then; a rename is refused.

A cycle never runs on a vault that is read-only
for this version (F7 §19 rule 2): such a device shows "sync paused: this vault uses a feature
of a newer Hatchlock".

**Non-interactive `hatch` runs** neither merge nor publish: a non-interactive unlock never writes
(F7 §5 step 4). Their local writes (`hatch add` in a script) are published by the next cycle of an
interactive session. `hatch sync now` runs one cycle in a terminal.

**Local temporary files** live in the owner-only folder `sync/tmp/` beside the configuration. The
engine deletes its copies at the end of every cycle, and before it reads the next file whatever an earlier run
left there (a crash leaves at most the files of one cycle, all of them copies of encrypted data). When the app opens a
vault, it deletes what is left of this vault, and of others what is older than a day (their merge may be running in another
process).

### 3.5 Writing to the exchange folder

Publishing writes one file atomically:

1. `VACUUM INTO` a temporary file in `sync/tmp/` (never in the sync folder: `VACUUM INTO`
   creates a journal next to its target). Reopen it read-only and check it against the live vault
   cheaply: the same manifest record, the manifest computed anew over its rows (none is opened),
   `PRAGMA integrity_check`, and the size cap of 3.6 (a
   snapshot above the cap pauses publishing with a message on this device, so that the publisher
   learns why the others do not receive it). Write the envelope (3.2) around it, still locally.
2. Record the new sequence number and `ident` in the configuration and the high-water file, and
   `fsync` both, **before** the file can appear in the folder. A crash after this step and before
   the rename leaves a number that was never published, which is harmless (the next publish uses a
   larger one); the reverse order could leave a published file the device does not know as its
   own, which would look like a second device with its id (3.3).
3. Create `.<device id>.hlsync.tmp-<16 random hex>` in the exchange folder, relative to the
   folder's handle (3.6), with `CREATE_NEW` and without following links (a planted link or file of
   that name fails the creation; the cycle retries with another name), mode `600` (on Windows the
   file gets the folder's access rights: the sync client may run as another account). Copy the bytes,
   `fsync` the file (`F_FULLFSYNC` on macOS, as DESIGN 9 does for the vault).
4. Rename it to `<device id>.hlsync` with `ATOMIC_MOVE`, replacing the previous snapshot. A
   rename replaces the directory entry, never the target of a link that someone put there. (A folder
   under that name, on Windows also a junction, is not replaced: the publish fails and says so.)
   `fsync` the folder where the system allows it.
5. Delete the local temporary file.

A crash leaves the previous snapshot in place, and at most a transient file, which the next
publish of the same device deletes (its own `.<id>.hlsync.tmp-*` older than one hour, and only
while it is among the first 1024 entries that the folder lists). Other devices skip transient names.

Sync clients upload a file after it is closed or renamed; with the rename, the name
`<id>.hlsync` never holds a partial file on the writing device. A client on the receiving side
writes its own temporary file and renames it (Dropbox, Syncthing, OneDrive, iCloud). On a network
share, readers and the writer meet directly; the rename is atomic on SMB and NFS servers. Whatever
the tool does, a reader authenticates what it got (3.6), so a torn file is a skipped file, not
damage.

### 3.6 Reading from the exchange folder

Every file in the exchange folder is **untrusted** until authenticated, whoever wrote it:

0. **No races with the folder.** The engine opens the exchange folder once per cycle as a
   directory handle without following links (`O_DIRECTORY | O_NOFOLLOW`), and works relative to
   it: each file is opened with `openat(O_NOFOLLOW | O_NONBLOCK)` and checked on the open
   descriptor (`fstat`: a regular file, size within the cap), never by name and then opened by
   name. A link, FIFO or device swapped in after the scan is refused at the open. Deletions use
   `unlinkat` on the same handle after checking that the name still names the inode that was
   verified. Java's NIO cannot express this race-free; the implementation uses the foreign function
   interface (as for `prctl`, UR 11) on macOS and Linux, and on Windows `CreateFileW` with
   `FILE_FLAG_OPEN_REPARSE_POINT` and `GetFileInformationByHandle`. `CreateFileW` opens by path, not
   relative to a handle. So the folder's handle is opened without sharing deletion, which keeps
   anyone from renaming or replacing the folder while it is open, and of every opened file the
   system is asked for its real path (`GetFinalPathNameByHandleW`): not directly in that folder is
   refused. The second check is needed: a local program can turn the folder itself, while it is
   empty, into a mount point in place, in spite of the open handle. A reparse point is refused unless it is a sync client's own mark (`IO_REPARSE_TAG_CLOUD`).
   Windows deletes through the checked handle. POSIX cannot: between the check of the inode and
   `unlinkat` a moment remains in which someone who may write the folder can put another file there.
1. Payload at most **128 MiB**, else "too large", skipped (so a file of more than that, the longest
   header and the tag is refused by its size alone, before a byte is read). Format 7 bounds attachments (32 MiB) but
   not the number of entries; the cap is set from a vector of the largest vault the app supports
   (5 000 entries at the record limit, 32 MiB of attachments, every slot, with SQLite's page
   overhead), and the publisher checks its own snapshot against it (3.5).
2. **Header** (3.2): the magic, every length within its bound, `payload length` = file size −
   header − 64, `seq` within bounds, and `epoch` = the first 8 bytes of SHA-256 of the `unlock`
   block's token salt. `epoch` decides the path: the current epoch goes on with step 3; an epoch in
   this device's chain before the current one is a **former epoch**: ignored and reported, never
   read further (7.2); an unknown epoch goes to 7.2, which reads nothing but the header without
   the user, and nothing of the payload before the tag verified.
3. Copy the file into `sync/tmp/` through one reused buffer, at most cap + 1 bytes, then compute the
   HMAC over the copy (so the bytes verified are the bytes later opened). The key is derived only then and wiped
   after it, never while the folder is waited for: it may hang, and the vault be locked meanwhile (3.4). Header and tag go into the HMAC and the comparison only: the copy holds the
   payload alone, a file that SQLite can open. Check on the descriptor that size and modification time did not change during
   the copy; if they did, the file was being replaced: skip, try next cycle. **A wrong tag**:
   "damaged", skipped. Nothing of the payload has reached SQLite.
4. Apply the rollback and plausibility rules of 6.2 to `dev` and `seq` (now authenticated).
5. Read the database header from the payload (F7 §20): `user_version` and the journal-mode bytes.
   A larger `user_version` is a snapshot of a newer Hatchlock: not merged, and the device says
   that Hatchlock must be updated here (6.3). WAL or another format: "damaged", skipped.
6. Open the payload read-only (`immutable=1`, `trusted_schema = OFF`) and verify it exactly as an
   unlock does (F7 §18.2, step 0 bounds first). Then check: `sync.vault` equals the live vault's
   (4.2); the last element of its epoch chain is the header's `epoch`, which is also the first 8
   bytes of SHA-256 of the payload's `token_salt`; the header's `unlock` block equals the payload's
   `vault` row parameters and its master and passkey slots; `sync.pub.dev` and `sync.pub.seq` equal
   the header's; `sync.devices` names that device, removed or not (one that hid there would never be announced, 5.8); its manifest record hashes to `ident`. Against (K)
   (section 11) these checks give no authenticity: a holder of a former `DK` knows `sync.vault`
   and the chain; 7.2 handles that.
7. The **chunks** of every attachment header that the live vault does not hold yet are read one at
   a time and checked against their header's `digest` (F7 §14.4): the manifest covers chunks by id
   only. Any failure in steps 5 to 7: "damaged", this file is skipped, and only this file.

Only then are its records used, and only inside the merge transaction (section 5). The copy is
deleted after the cycle.

### 3.7 Conflict copies and foreign files

Snapshots are identified by **content**, never by name. The canonical name of device `D`'s
snapshot is `D.hlsync`; any other name is only a hint:

| Seen in the folder | Example | What the engine does |
|---|---|---|
| A peer's canonical snapshot | `a07e55d2.hlsync` | pull, authenticate, verify, merge |
| A conflict copy made by a sync tool | `a07e55d2 (conflicted copy 2026-12-24).hlsync` (Dropbox, Nextcloud), `a07e55d2 2.hlsync` (iCloud), `a07e55d2.sync-conflict-20261224-101500-ABCDEFG.hlsync` (Syncthing), `a07e55d2-LAPTOP.hlsync` (OneDrive), `a07e55d2 (1).hlsync` (Google Drive) | pull, authenticate, merge like any snapshot (the merge is idempotent and monotone, 5.1); a duplicate `ident` is read once (3.4); attribute it to the publisher in its authenticated header, not to its name |
| A conflict copy of **this** device's file | `3f9c01ab (conflicted copy …).hlsync` with `dev = 3f9c01ab` and a `(seq, ident)` this device published (in the configuration's list of its last 16 publishes) | nothing to merge; delete it. A copy that does not authenticate is left alone and reported |
| An old copy of this device's file | own id, this epoch, a smaller sequence number than the last published | rollback (6.2): ignored, publish again |
| A file of this device's id that it did not write | own id, this epoch, a larger sequence number, or the same with another `ident` | identity split (3.3): stop publishing, do not merge it, ask |
| Transient files | `.a07e55d2.hlsync.tmp-…`, `.syncthing.*.tmp` (on Windows `~syncthing~*.tmp`), `~$…`, `.dropbox*`, `.*.icloud` | skipped; an `.icloud` placeholder of a peer's file is reported as "waiting for iCloud to download MacBook's copy" |
| A placeholder under the file's own name | `a07e55d2.hlsync` of iCloud since macOS 14 (`SF_DATALESS`) or of OneDrive (`FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS`) | recognised by its attributes and not opened, since a read would download it; reported like an `.icloud` placeholder |
| Anything else | `notes.txt`, a `.db` file, a file that does not start like a snapshot (one that does, with an invalid header, is "damaged", 6.3) | skipped, listed once under "Other files in the sync folder" by its name only (a name is never taken as a device) |

A device deletes in the exchange folder only its own transient files, conflict copies of its
own snapshot that it published (above). The snapshots of removed devices stay (7.4, decided 2027-01-01). It never deletes a file it could not authenticate.

### 3.8 SQLite and the sync folder: the rules

1. No SQLite connection is ever opened on a file in the sync folder. Snapshots are copied to a
   local temporary file first (3.6), authenticated by their envelope (3.2), and only then opened
   `immutable`, read-only. This holds for an unknown epoch (7.2) and for joining (8.2) too: the
   slot is opened from the envelope's header, without SQLite. The one exception is the manual
   merge of a conflict copy of a live vault, which has no envelope and is picked by the user (8.4).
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
* **Canonical form.** Keys in the order of the table (`vv`, `base`, `rev`, `copy`, `rekey`);
  the members of `vv` sorted by device id, `base` sorted; `copy` as `of`, `why`. `ext.sync` is
  the only `ext` value whose member order the writer decides; its position among the other keys
  of `ext` is kept (F7 §12 rule 1).
* **Not counted in the byte count** (amends F7 §9.9): the writer limit of 14 000 bytes applies
  to the entry without `ext.sync`. `ext.sync` takes at most **1 210** bytes (32 members of 27
  bytes, 8 bases, `rev` of 16 digits, `copy` and `rekey`, and the key with its separator; vector
  L1 computes the exact maximum), so an entry still fits into one record: 14 837 + 1 210 =
  16 047 < 16 320 bytes (F7 §9.9). A join that
  would hold more than 8 bases keeps the 8 smallest as bytes: a version then dominates fewer
  others, which can only produce a spurious copy, never a lost edit (5.2).
* **A full vector.** A vector names at most 32 devices. An edit by a further one starts a new vector for the
  entry (docs/sync-1.md 3.2), and a purge leaves the vector as it is: valid either way, at the price of
  a spurious copy in a later merge and of a new id for the devices whose counts it held (3.3).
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
  "epoch":{"chain":["5be0…","c3a9…"],"since":"2026-12-10T07:00:00Z"},
  "devices":{"3f9c01ab":{"label":"MacBook","labelAt":"2026-12-14T09:00:00Z","added":"2026-12-14T09:00:00Z"},
             "a07e55d2":{"label":"iMac","labelAt":"2026-12-14T09:20:00Z","added":"2026-12-14T09:20:00Z"},
             "77c0de11":{"removed":"2026-12-15T08:00:00Z"}},
  "slots":["<32 hex>","<32 hex>"],
  "removedSlots":["00112233445566778899aabbccddeeff"],
  "lww":{"cardNumberHint":{"n":7,"dev":"3f9c01ab","v":"<16 hex>","at":"2026-12-14T10:00:00Z"}},
  "merge":{},
  "forgot":null,
  "pub":{"dev":"3f9c01ab","epoch":"c3a9…","seq":118,"at":"2026-12-14T10:05:00Z",
         "seen":{"a07e55d2":{"seq":51,"ident":"<16 hex>"}}}}
```

| Key | Merged as | Meaning |
|---|---|---|
| `vault` | must be equal | **sync id**: 32 random bytes, made when sync is first enabled, never changed (not by a re-key either). Identifies the vault across epochs (3.6 step 6) and is the HMAC key of derived ids (4.3). Sealed like every state value; a holder of `DK`, also of a former one, learns it |
| `epoch.chain` | 7.2 | the first 8 bytes (16 hex digits) of SHA-256 of the token salt of each key epoch, oldest first, at most 16 (a 17th re-key drops the oldest, 7.2); the last is the current epoch |
| `epoch.since` | taken with the epoch (7.2) | the `rotation.since` this device last saw in the current epoch, so that materialisation notices a `rotation` removed by a writer without sync (5.9) |
| `devices` | union by id; `label` from the larger `(labelAt, label bytes)`; a removed device is a stub `{"removed": instant}` with the earliest `removed` of the inputs, and stays removed | the device registry: at most 32 ids ever, stubs included (15, question 6); a label is at most 48 bytes in its canonical form (F7 §8.4) |
| `slots` | **local**, never merged | the slot ids of the live vault after its last sync-aware write: how materialisation finds slots that a writer without sync removed (5.8) |
| `removedSlots` | union | hex ids of slots removed while sync was on (5.8), at most 64; never shortened before phase 4 (5.8) |
| `lww` | per key, the largest `(n, dev, v)` | the last change of each setting merged as last writer wins (5.9): `n` a counter (one more than the largest `n` the writer has seen for the key), `v` the first 8 bytes of SHA-256 of the setting's canonical JSON value, `at` the writer's clock, shown only and never compared |
| `merge` | union; a key declared with two classes counts as `local` | merge classes of state keys of later versions (5.9) |
| `forgot` | the later instant | the `since` of the rotation whose forget step ran (5.9); a re-key clears one that is not before it (7.2) |
| `pub` | **never merged**: each device keeps its own; **reset at every re-key and catch-up** (7.2) | the publisher block: this device, the epoch, the sequence number of its last snapshot in that epoch, when, and per peer the sequence number and `ident` (first 8 bytes) of the last snapshot it merged in that epoch (section 6). The `ident` of a device's own published file is kept in the configuration (3.3) |

**Size.** The state record must fit into one record plaintext (16 320 bytes, F7 §16). The canonical
form of `sync` is bounded to **12 000 bytes** (writer rule), leaving 4 000 bytes for the other
state keys (today's take under 300). With 32 device ids and labels of 48 bytes (about 5 100), 34
slot ids (1 200), 64 removed slot ids (2 300), 16 epochs (350), a full `seen` (1 900) and the rest,
the maximum is about 11 200; vector L1 computes it exactly. A change that would pass the bound is
refused with its reason (a slot change: "sync your other devices first", 5.8).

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

The copies of a catch-up (7.2) use `K_rekey`, a key of the new epoch, in the place of `K_sync` (sync-1 2 and 13.4).

To anyone without `K_sync` the ids look random. F7 §1 says writers use random version 4 UUIDs;
the specification adds this exception. `K_sync` never changes, not even at a re-key: a holder of
any former `DK` knows it and can predict derived ids. In an ordinary merge that gives nothing beyond what (K) already
has (11): a record with such an id still needs the current `RK` to enter a vault of the current
epoch. In a catch-up it would: (K) could put a record under the id of a copy into the former vault, or into the other one before the
re-key, and the copy would not be made. Hence `K_rekey`.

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
  `created` of the slot it replaces (5.8). It is shown to the user and never decides anything;
* §19: **a merge may put a peer's sealed record into the live vault byte for byte** when it has
  the same id and is sealed under the same `RK` (adoption, 5.6). Adoption keeps the record's
  `rev`, `updated` and `ext`;
* §12 rule 3 (read-only entries): besides re-sealing, the sync may adopt a read-only entry, write
  its `ext.sync`, and make a conflict copy of it that differs only in its id, the ids of its
  secrets and attachments, and `ext.sync` (5.3, 5.4); nothing else of a read-only entry is
  changed;
* the snapshot envelope (3.2) with its label `seed-perm-pw-mgr/v1/sync/snapshot` goes into
  docs/sync-1.md, with vectors.

Outside the format, one change of the app: **with sync on, a master passphrase or recovery code
changed because of a suspected leak is always a re-key.** The triage of DESIGN 9.20 ("only a slot
secret was seen and no copy of the file can have left the computer") does not hold for a synced
vault: every snapshot in the service's history opens with the old secret and yields `DK` (7.1,
12.3 H3). DESIGN 9.20 and the *Something leaked?* dialog say so.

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
   `ext.sync` are the winner's. `ext.sync.rekey` is kept if any maximal version has it (the latest).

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
  configuration (3.1), holds for every entry of the live vault its id, vector, bases and `rev` as of the last merge or
  publish, and the unlock methods held (5.8). It is sealed in pieces under `RK` (aad `sync-index/`, the sync id, a random
  id of the file, number and count of the pieces), so that a re-key ends it. Every merge that writes the vault and every publish of a
  sync-aware writer that syncs through a folder rewrites it, **before** the commit, and that commit always seals the
  state record anew: the index names the SHA-256 of the sealed state record and this device's id. If the
  index cannot be written, a merge of snapshots commits nothing; a manual merge and a publish go on, since the old
  index then names another state record. Nor do these two replace an index that they cannot read, since the unlock
  methods in it would be lost. A merge that only changes those writes them into the index and leaves the rest as it is.
  The vectors apply **only to a vault that holds this very state record** under the same device id. Its nonce is random and
  purges and edits leave it alone, so such a vault comes from that commit: not a restored one, not one after a crash
  before the commit, not another computer's fork that merged the same snapshots. A changed setting or registry ends
  them too, until the next merge or publish. Nor do they apply to an entry for which this device has given out a
  higher counter since (3.3): the purge may have been made on a file without that edit, and the next counter would
  claim it. The tombstone gets the indexed vector with this device's component + 1 (as it is if it has no room for
  it), and those bases. If the index is missing, does not apply, or does
  not know the id, the tombstone stays without `ext.sync`, and every device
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
explicit removals. Unlike entries, **a slot change from another device is never applied on this
device without the user**: a slot decides who can open the vault here, and a snapshot with a slot
change can come from anyone with `DK`, including someone who opened an old snapshot from the
service's history with an old slot secret (12.3, H3).

1. **Removal is recorded.** A sync-aware writer that removes a slot (a new master, a new recovery
   code, a passkey or device removed, the recover flow) adds its id to `sync.removedSlots` in the
   same transaction, and keeps `sync.slots` equal to the slot ids of the vault. A writer without
   sync does neither; materialisation (5.2) therefore compares the live vault's slot ids with
   `sync.slots` (sealed, in the same file, so a restored file compares with its own list) and
   records the ids that disappeared as removed.
2. **New slots** written with sync get a `created` of at least 1 ms after the latest `created` of
   the slots they replace. `created` is shown to the user; it never decides anything.
3. **Candidate:** the union of the slots of all inputs, minus every id in the union of their
   `removedSlots`. Removal always wins; a slot never comes back from an older file.
   `removedSlots` itself is merged (union) at once, so that the record of a removal travels even
   while it is held here.
4. **Held until confirmed.** Where the candidate differs from the live vault's slot set (a slot
   added elsewhere, a slot of this vault removed elsewhere), the merge does not change the live
   vault's slots. It keeps the difference as **pending** in the sync index (5.5), with the slot
   rows, the device and the time of the snapshot that brought it; the live vault keeps its slots
   and publishes them. Peers that applied the change keep it, because removal wins there (step 3);
   once this device confirms, all agree. Confirmation, per change, each in one transaction:
   * **a new master replacing the one this device has:** the user types the **new** master once
     here ("The master passphrase was changed on MacBook on 14 Dec. Type the new one to take it
     over here."). It must open the pending slot (one Argon2id run). Until then the old master
     still opens the vault on this device. So that this works at the **unlock screen** too, before
     `RK` is available to open the sync index, the pending master slot's id, parameters and wrap
     (not secret: the same bytes are plain text in every snapshot, F7 §4) are also kept in the sync
     configuration (3.1). A passphrase that does not open the vault's master slot is tried on that
     copy (one more Argon2id run for every wrong passphrase while a change is pending; the
     unlock screen says that a new master is waiting). The configuration is not sealed, and a former master slot
     from a backup wraps the same `DK`, so a copy that opens proves nothing. It only yields the `DK` to look
     further with: the vault unlocks only if **the sealed sync index holds this very slot** (id, parameters and wrap, byte
     for byte), and it alone waits to take the place of this vault's master, whose removal is recorded. In every other
     case the passphrase counts as wrong, and the master that the vault has still opens it. Then the change is applied
     from the index's copy, never from the configuration's; if that fails (too little memory, a full disk), if a script
     unlocks, or if this computer may not write the vault or was removed from sync, the vault is open all the same and the change goes on waiting, and a re-entry asks for the former master.
     Not tried at the unlock, but decided in the open vault where the choice is shown: one of several pending masters, a
     conflict (step 5), and a master without a key file while this vault's needs one. If the index is lost, only the former
     master opens the vault until the device that made the change publishes again; who no longer knows it uses
     the recovery code;
   * **a new recovery slot:** "Was this you? Recovery code 4 was made on MacBook on 14 Dec.";
   * **a passkey or device slot added or removed elsewhere:** "Was this you?";
   * **a new device in the registry** (4.2): "New device <label> joined sync. Not you? Re-key now." New is every device in the
     registry that is neither this computer under an id it knows of, nor confirmed here before. That includes one that arrives marked as
     removed, since the snapshot that brings the mark brings its edits too (8.3); only its id and the instant of the mark are left to show. The confirmed ids are in
     this computer's configuration (3.1), so nothing hangs on the merge that brought a device: a crash loses no notice, and a lost
     configuration asks about every active device again. A set-up and a join start with those that were removed by then (a question about one of them that was still open ends there), so every active device is asked about once: nobody vouches for
     the file that a join starts from (8.2). A move to another folder and a new id of this computer keep them. "Not you?" says what to do
     (stop syncing everywhere, then re-key), since a re-key is refused while the vault syncs. Unlike the changes above and below, the answer needs
     no re-entry: it changes nothing in the vault. It is a help, no proof: a holder of `DK` can also write under a known id.

   Everything but a new master also needs a re-entry with the master this device has, as every other change of the slots.
   What is applied is the very slot that was shown: if the device's next snapshot brought another one under the same id
   meanwhile, the user is asked again. A device never takes over the mere **removal of its master**, since it could not
   unlock the vault any more: the master leaves only through a new one, whose change includes the removal of the old. Nor
   does it take over a slot that it does not understand. If the index is lost or damaged, nothing is held until the device
   that brought the change publishes again.

   *Yes* applies the change. *No* leaves it pending and offers the re-key (7.2), which ends with
   every slot new; a rejected change is never applied. Pending changes are kept per
   device that brought them, and its next merged snapshot replaces them: a valid vault holds at most one master, one
   recovery slot, 16 passkeys and 16 device slots, which bounds them, and the user is asked about the latest state, not
   every step. A change goes when it is applied here, when an added slot is recorded as removed, or with the epoch; not
   when the device that brought it is removed, since a restored computer marks its old id (3.3), whose last snapshot
   may hold the only copy of a new recovery slot.
5. **No automatic winner.** Two masters or two recovery slots in the candidate (two devices changed
   the master, or the recovery code, while apart), or a candidate that breaks the slot set rule
   (F7 §4.6: A removed the master of `{M, R, P}` while B removed its last passkey) are held as in
   step 4, and the user decides on one device: which master to keep (typing it), which recovery
   sheet to keep, or "set a master or add a passkey first". The decision is an ordinary local slot
   change (the unchosen slot is removed and recorded), so it travels by step 3. Nothing is decided
   by `created`, a sequence number or a clock, and nothing is put back by rule.
   * If both devices decide while apart, and both keep their own or both take the other's, `removedSlots` names both slots.
     Each then holds only the removal of its own one, which it cannot take over. An ordinary new master or recovery code
     on either device ends it; the other takes that over.
   * A third device that still has the old slot is offered both new ones. After it took one, the other is a conflict there
     too, which it can take or reject.
6. **Limits.** More than 16 passkey or 16 device slots in the candidate: the snapshot that brings
   the excess is excluded from this merge and the user is told.
7. **Capacity.** `removedSlots` holds at most 64 ids and is never shortened within an epoch before
   phase 4. A snapshot whose ids would take the union beyond 64 is excluded from the merge and
   reported, like an excess of passkeys (step 6). A local slot change that finds no room is refused
   with "This vault has recorded too many removed unlock methods. Re-key it to start anew." The
   **re-key** is never refused for this: it replaces every slot, and the new epoch starts with
   `removedSlots` empty (7.2), because ids of former-epoch slots mean nothing in it (former-epoch
   files are never read). Someone with `DK` who fills the list with junk ids (12.4, N1) can
   therefore block slot changes, but not the re-key that removes them. Phase 4 replaces ids that
   every registered device has acknowledged by a compact floor `{"before": T, "live": [ids]}` (every
   slot created before `T` that is not in `live` counts as removed); its join rule gets its own
   review in that phase.
8. **Unknown slot kinds** are merged by id like all others; a device that does not understand one
   is read-only and does not merge at all (3.4).

### 5.9 The state record

Each state key (F7 §16) has a merge class:

| Key | Class | Rule |
|---|---|---|
| `sync` | own rules | 4.2 |
| `rotation` | epoch | the `rotation` of the current epoch; within one epoch, `since` is the same everywhere (only a re-key sets it, never a merge or a catch-up). Absent on one side: absent in the result if `sync.forgot` ≥ the other side's `since` (the forget step ran), else present. A forget step by a writer without sync removes `rotation` without setting `forgot`; materialisation notices it (`epoch.since` is set, `rotation` is gone) and sets `forgot` to `epoch.since`. `entries`: union of ids (writers with sync write none; entries carried by a catch-up are marked in the entry, 4.1 `rekey`) |
| `cardNumberHint`, `browserAccess` | last writer wins | the value of the input with the largest `(n, dev, v)` in `sync.lww.<key>`; an input without an entry counts as `n` = 0, `dev` = `""`, `v` its value's hash, so the final tie ends on the value. A change writes `lww.<key>` with `n` one more than the largest `n` of the key in any input of the last merge. No clock decides (a far-future `at` wins nothing). Materialisation detects a change by a writer without sync (the value's hash differs from `v`) and records it as this device's change |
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
  hint is cleared (F7 §16), as a local edit (`rev` + 1, this device's component + 1); if it is `true`, every card
  number without its hint gets it, also one that came from a vault without hints; likewise for
  later settings that rewrite entries.
* **Limits** of the result (F7 §14.1 32 MiB of attachments, §15 keyring, §4.6 slots, the state
  record size): if one is broken, the merge refuses. Example: both devices added different
  attachments close to the limit. The message names the limit and what to remove, on which device.
* **The rotation list** (7.2) gets the ids the merge put on it.

If a merge of several snapshots is refused, each is merged alone, in a transaction of its own (of one device the
smaller number first): one file that breaks a limit or contradicts the vault never keeps the others out. This can leave
a conflict copy more. The same goes for files that a merge of several excluded (docs/sync-1.md 5.2: a contradiction,
capacity), so that of two files that contradict each other one still gets in. Files of devices that another file marks as
removed come first, as a merge of all would still take them (if two
devices removed each other, one of the two files is too late). A file refused alone is reported and read again in later
cycles, with a back-off: every attempt costs memory that is not freed.

A refusal of the live vault itself, without any snapshot, leaves it as it was and pauses sync for this vault with the reason; the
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

Sequence numbers and `seen` are **per epoch**: they start anew at every re-key and catch-up
(7.2), so nothing written under a former key can affect them. Each device records, per peer, the
sequence number and `ident` of the last snapshot it merged in the current epoch (`sync.pub.seen`,
sealed and covered by the manifest). The header of a peer's file (3.2) is authenticated before
these rules apply (3.6 step 4). A peer's snapshot

* with a **smaller sequence number** than recorded is an older file: not merged, reported once:
  "The sync folder holds an older copy of iMac's vault (from 12 Dec). It was ignored. Your sync
  service may have restored an old version." (It would change nothing anyway; not merging it keeps
  the report honest.)
* with the **same number and another `ident`**: the device has two identities (3.3), or the file was
  replaced by one with a reused number. Not merged, reported. Of two such files in one cycle, the one with the
  smaller `ident` is merged, whatever their order (docs/sync-1.md 11.1).
* with a number **more than 2^20 above** the recorded one: implausible (a device publishes a few
  thousand times a year). It is merged like any snapshot, but the number is **not recorded** and
  the user is told ("iMac's copy carries an implausible sequence number"), so that one file cannot
  make every later file of that device look old. When nothing is recorded yet for that device in
  this epoch, the bound is absolute: a first number above 2^20 is treated the same way. The same
  two bounds apply to a file with this device's own id before the identity-split prompt of 3.3: a
  number more than 2^20 above its own last publish (or above 2^20 in a fresh epoch) is reported as
  implausible, not taken as a second device. Only someone with the current `DK` can write such a
  file (11, (D)); a re-key ends its effect.
* **Freezing.** The status shows, per device, the time of its newest merged snapshot
  (`sync.pub.at`, sealed). Every device publishes at least daily while unlocked (the heartbeat,
  3.4). A device not heard from for 14 days is marked in the status ("iMac: no changes received
  for 16 days").
* **Cross-check.** Each snapshot carries its publisher's `seen`. If C's file says it merged A's
  snapshot number 40 and this device has only A's number 31, A's newer files are being withheld
  from this device (or are still on their way): "MacBook has published changes that have not
  reached this computer yet", shown after one hour.

**What this does not give.** There is no fork consistency: an attacker who controls the folder can
show different devices different subsets of the files for as long as it controls every path
between them. The cross-check and the heartbeat make a withheld device visible when at least one
honest file gets through; with full control of the folder nothing can.

A device's own sequence number continues as in 3.3, never from a peer's `seen`. An old copy of
its own file in the folder is a rollback, not a second identity: it is ignored and the device
publishes again (3.7).

### 6.3 Damaged and hostile files

A file that fails 3.6 is skipped. Reported to the user, once per file content (by `ident` or the
SHA-256 of the file):

* "damaged" (a wrong tag, bounds, schema, manifest, decoding): for a file whose tag is valid,
  "MacBook's copy in the sync folder is damaged and was ignored. It will be replaced when MacBook
  syncs again."; for a file whose tag is not valid, the device is **not** named after the file
  name or the unauthenticated header (either can be forged): "A file in the sync folder
  (`a07e55d2.hlsync`) is damaged or was not written by a device of this vault, and was ignored.";
* a file of an unknown epoch: section 7.2;
* "too large", "too many files", "not a snapshot", "newer Hatchlock".

A crafted file meets the envelope first (3.2): without `RK` it is noise, refused before SQLite
sees it; with a former `RK` it is a file of a former epoch, never read (7.2); with the current
`RK` its author already has the vault (11). The SQLite reader with its bounds and schema checks is
the second line.

## 7. Key changes across devices

### 7.1 Master passphrase, key file, recovery code, passkeys

These change slots and keep `DK` (UR 2). They travel by the slot merge (5.8) and take effect on
each device when the user confirms them there:

* **Master changed on A.** B merges and holds the change: B's vault keeps opening with the old
  master until the user types the new one on B once ("The master passphrase was changed on MacBook
  on 14 Dec. Type the new one to take it over here."). The current session is not affected.
* **Changed on both while apart:** nothing is decided automatically (5.8 step 5). On the first of
  the two devices to merge, the user picks which master to keep by typing it; the other is removed
  from there on. The user typed both, so neither is unknown to them.
* **Recovery code replaced on one or two devices:** "Was this you?"; with two new codes, the user
  picks the sheet to keep by its number and date ("Recovery code 4, made on MacBook on 14 Dec").
  The other sheet then opens nothing in the merged vault.
* **Key file turned on, off or replaced:** a new master slot; as above. The message names the
  key file by the id shown in the app. A master that no longer needs one is taken over in the open vault only, not at the
  unlock (5.8 step 4).
* **Recover flow on one device:** replaces master and recovery slot (F7 §5); as above.
* **Passkeys and device slots:** union minus removals, each confirmed (5.8).

**Old secrets keep working on old copies.** As today, a removed slot still opens **older copies**
of the file (UR 2, consequence 2): every earlier snapshot in the sync service's version history
opens with the old master and yields `DK`, which opens every current snapshot as well. With sync,
an old copy is always somewhere, so a change of master or recovery code **because of a suspected
leak is a re-key** (4.4). A plain change ("I want a longer passphrase") stays a slot change.

**While the change has not arrived.** A device that has not received the change (offline, or the
folder withholds A's file) keeps opening with the old master, and its snapshots carry the old master
slot: what it writes is protected by the old secret only. A therefore keeps a status warning
("iMac still uses the old master passphrase") until every registered device has published a
snapshot without the old master slot, and the change dialog says: "Unlock this vault on each of
your other devices now."

### 7.2 Re-key while another device is offline

A re-key (DESIGN 9.20) replaces `DK`, the token salt, every slot, and re-seals every record. The
new key opens nothing of the former files, and the former key opens nothing of the new ones.
Each `DK` is a **key epoch**; `sync.epoch.chain` lists the token salts' hashes of the last 16
epochs of the vault, and the envelope carries the epoch of each file in plain text (3.2), so that
a device recognises a former or unknown epoch without reading the payload.

**The device that re-keys (A)** appends the new salt's hash to the chain (dropping the oldest if
there are 16 already), resets `sync.pub` (sequence numbers and `seen` start anew, 6.2), empties
`removedSlots` (every slot is new; 5.8 step 7), sets every `lww.<key>.n` to 0 (so that a counter
pushed up under the former key wins nothing in the new epoch), sets `epoch.since` to the new
`rotation.since`, clears `forgot` unless it is before that (it would end the new rotation list), and from then on:

* publishes under the new key;
* **never merges a snapshot of a former epoch.** Whoever holds the former `DK` is exactly whom the
  re-key locks out: a snapshot made with it may be forged, and its header cannot be
  authenticated with the new key. It is not read. A registered device that has not published in
  the new epoch is shown as "iMac has not taken over the re-key yet. Its changes arrive when you
  unlock there with the new master passphrase."; the former-epoch file itself is reported by its
  file name only (6.3).

**A re-key by a writer without sync** (an older version on this device) leaves the chain's last
element unequal to the hash of the vault's `token_salt`. Materialisation (5.2) notices it, appends
the hash, and treats it as a re-key of this device: `sync.pub` reset, `removedSlots` emptied and
`sync.slots` set to the new slots, `lww` counters reset, `epoch.since` set, `forgot` cleared
as above, and the rules above from then on.

**While the re-key has not arrived.** A device that has not seen A's new epoch keeps working, and
publishing, under the former `DK`: whatever the user writes there is readable by whoever holds that
key. A therefore keeps a status warning ("iMac has not taken over the re-key") until every
registered device has published in the new epoch or been removed, and the re-key ends with
"Unlock this vault on each of your other devices now".

**The device that was offline (B)** finds A's file: its header names an epoch that is not in
B's chain. B cannot authenticate it (it lacks that epoch's `RK`), and cannot tell a re-key from a
crafted file or a file of another vault yet. The rollback rules of 6.2 do not apply to it (they are
per epoch). B:

1. stops merging **any** file of its own (former) epoch from other devices, because one of them
   may be a forgery made with the leaked key (12.1, A6), and shows: "Hatchlock was re-keyed on
   another device (or MacBook's copy is damaged). Unlock it with the new master passphrase to
   continue syncing." *Ignore this file* ends the pause for that file content (keyed by the
   SHA-256 of the file, so that a different file of the same name asks again; a garbage file must
   not stop sync for good). Its wording warns: "Ignore it only if this vault was not re-keyed on
   another device.";
2. on the user's request, takes the master slot from the envelope's `unlock` block (3.2; a passkey
   slot once passkeys exist), within its bounds, and runs one Argon2id with the typed passphrase on
   it. No byte of the payload is read and SQLite is not involved. A wrong passphrase changes
   nothing. **One prompt costs few runs:** candidates are the distinct `(epoch, master slot id,
   params)` of the unknown-epoch files, the canonical files of registered devices first; they are
   tried in that order, the first that opens ends the search, and one typed passphrase is tried on
   at most **3** candidates (each a run of up to the largest parameters of F7 §2). Planted files
   with invented epochs can therefore cost at most three runs per prompt, and the prompt names the
   files it tried. If it opens, B derives that epoch's `RK` and `K_snap` and checks the tag over the
   whole file before anything else (3.6). A planted file with an invented epoch can therefore make B
   ask for the passphrase, but it gets nothing back: the typed passphrase never leaves B, and a file
   whose slot does not open, or whose tag does not verify, is refused;
3. **refuses a new epoch that opens with the former master.** If the same passphrase (and key
   file) also opens B's own master slot, the candidate is refused: a real re-key requires a new
   master passphrase (DESIGN 9.20), and (K), who may know the former master, could otherwise make
   a "new epoch" of its own that the user unlocks with the old passphrase, and every later edit
   would be readable by (K). This costs a second Argon2id run with the typed passphrase on B's own
   slot (B no longer holds a key derived from it, UR 5.3);
4. verifies the snapshot under the new key (3.6 steps 5 to 7), and checks that its `sync.vault`
   equals B's and that its epoch chain **extends** B's: B's current epoch occurs in it before its
   last element (with at most 16 kept, the oldest may be gone on either side). Otherwise: "This
   file does not belong to this vault", and step 1's pause ends for that file. These checks keep
   files of other vaults out; against (K) they prove nothing (3.6 step 6); step 3 and the user's
   knowledge of the new master are what does;
   a device whose current epoch is no longer in the peer's chain (more than 16 re-keys behind)
   cannot catch up and must join again (8.2): "This computer missed too many re-keys; add it to
   the synced vault anew.";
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
    An entry the new epoch does not have is carried the same way: as an entry with its own id if
    that id is neither an entry nor a **tombstone** of the new epoch (F7 §13.3: an entry and a
    tombstone with one id never exist together), else as a copy with a derived id.

  No former-epoch version ever wins against a new-epoch version, whatever its vector says: the
  vector of a former-epoch file is self-asserted, and (K) can claim any component, A's included.
* **Tombstones.** A former-epoch tombstone is never applied to an entry the new epoch holds; it is
  listed for review ("Deleted on this computer before it took over the re-key"). The user deletes
  again if it was meant.
* **The rotation list.** Every carried entry is open on it (`ext.sync.rekey`, 4.1): a password made
  or stored while the former key was the vault's key must be assumed known. `rotation.since` is not
  changed.
* `sync.pub` starts anew in the new epoch (6.2), with B's device id; B's own counter there starts
  at 1. Nothing of B's former `seen` is carried, so a number planted under the former key cannot
  make A's new files look old.
* B's former-epoch snapshot in the folder is replaced by B's first snapshot of the new epoch.

Before the commit B shows what it carries: "N entries changed on this computer before it took
over the re-key are added for review and put on the rotation list." The catch-up keeps no backup
under the former key (DESIGN 9.20, the same reason).

**What remains for (K).** Until B sees a file of the new epoch, (K) is indistinguishable from a
peer of B's epoch, and B merges what (K) writes. After the catch-up such content exists only as
review copies on the rotation list, never as a main entry, a slot or a setting.

**As built (the computer that re-keys):** a vault that syncs is re-keyed like any other. Refused are only sync files of this computer that
cannot be read or written (the former masters below could not be kept), and a new master that opens what this computer remembers of former epochs or what waits here, since step
3 would refuse it elsewhere for good. A computer that is marked as removed, or as leaving, may re-key, since whoever has the leaked key can forge both marks; the others hear of it after a new
set-up. A file of a known computer whose header names a former epoch is shown as "seems not to have taken over the re-key yet" (`FORMER_KEY`). The end of the re-key tells whether the
folder has the new epoch. On the command line nothing goes out until `hatch sync now`.

**As built (step 1):** only the user ends the pause. The file's name and header go into the local configuration (3.1, `strangers`, at
most 16), so the pause outlives a lock, a restart, and the file itself: whoever has the former key could take it away or put something
else in its place. Every listed file's header is looked at before any payload is read. A file under the name of a removed device pauses as
well, since the removal mark may be forged too. *Ignore this file* records the SHA-256 (`ignored`, at most 64; files that are together
larger than the hourly budget for wrong files may be asked about again after a restart); if the file is gone by then, the
sync just goes on. Not looked at are files beyond the limits of 3.6, and one that could not be read yet; and the pause cannot help
if the new file is withheld from the start. The way on is the catch-up (below).

**As built (steps 2 to 5, in the web app and as `hatch sync rekeyed`):** `SyncCatchUp` shares the search with a join. It differs from the text above in
these points:

* A file of another vault, or one whose epochs do not continue this vault's, is refused by name. It does not end the pause, which only the
  user does, and the next candidate is tried.
* Step 3 is asked as soon as a slot opens. It fails closed: if this vault's own slot needs a key file, that one must be given too, since
  whoever has the former secrets could make a slot without it. A master that another computer had set under the former key and that
  still waits here (5.8) counts as a former one, for the user may know no newer one. At most 3 of these are tried, within the default
  memory; if one cannot be tried, the file is refused. If the user cannot decide about those, the way on is to join again.
* The master passphrases of former epochs count as former ones too: right before a re-key or a catch-up commits, this computer puts the master
  slot of the epoch that ends, and up to 3 that wait, into the local configuration (`former`, at most 6 slots), sealed under the next
  record key. Otherwise a file made with the former key would pass after a re-key here, when the user types the old passphrase. What is
  missing there or cannot be tried is no refusal but a doubt that the preview tells (`formerUnknown`), and that the user has to have
  seen before anything is done. Only what this computer knows decides that: its own chain and what it remembers, also of epochs that it gave
  up; the file's chain says what its writer likes. Masters that wait
  in the present epoch and cannot be tried stay a refusal.
* Not covered: a passphrase that was changed without a re-key before the present one, which no vault remembers; one that another computer had set and that this one
  never received, since its file was replaced before; a waiting master that someone with the former
  key replaced or marked as removed before the pause. If the sync index is missing at
  that moment, the preview tells the same doubt; the next publish writes a new one, and then it does not.
  So only the passphrase that the user chose at the re-key counts, and the text has to say so.
* The preview also names what was not opened: other unknown epochs (one of them may be later than the one shown), unread files, and
  whether there are too many files. Names and times in it are the file's own claims.

**As built (the catch-up, in the web app and as `hatch sync rekeyed`):** `SyncCatchUp.take` looks for the snapshot again, with every check of the
preview, and writes only if it is the one that the user was shown (epoch, device, number, content). It differs from the text above in these
points:

* It is one transaction **in the vault file** (`SqliteVault.takeOverEpoch`, `VaultRepository.replaceBy`), not a new file that is moved over
  it. Every row is replaced, the result is read back in the transaction and verified as an unlock does, and only then committed. A crash
  is undone by SQLite's journal as in a re-key (DESIGN 9.20), and the file keeps its lock, its owner, and the links to it. Changed pages
  stay in memory until the commit, so that before it the file is byte for byte the former one.
* The device id stays only if the vault then holds exactly the counters that this computer gave out (3.3), so not if an edit of its own is a copy
  now, and not if a file or the snapshot shows that the id is in use in the new epoch already. The former id is not marked as removed, for
  the reason in 3.3; its former-epoch file stays in the folder and is not read.
* Files of this computer that hold more than the vault (after it was restored from a backup) are not read, since they may be forged by
  now, but the preview and the outcome name them.
* A mark `rotationDone` of a former version is dropped, since it would keep the entry off the rotation list (sync-1 13.4).
* If the other computer has closed its rotation list already, there is none that the carried entries could be on. The outcome says so.
* An entry that does not fit (a key that stands for something else there, no room for its key, or no room for what sync adds to it) is
  named, and the catch-up waits until the user has deleted it for good.
* A secret or attachment id that stands for something else there costs a copy, never this computer's value (sync-1 13.4). The ids of
  these copies come from a key of the new epoch, so that nobody could take one before.
* A computer that is marked as removed in the new epoch may catch up, which saves its edits. It stays removed (7.4).
* If this computer re-keyed the vault too, 7.3 applies.

### 7.3 Concurrent re-keys

If two devices re-keyed while apart, both chains extend the common prefix with different last
elements. There is **no automatic choice**: a "later" re-key is exactly what (K) would claim with a
date in the future. A device that re-keyed never leaves its own epoch without the user's explicit
decision. When a device meets another epoch that extends the same prefix (and passes steps 2 to 4
of 7.2 with the other epoch's new master), it shows both, each with its device, its time and its
slots, and the user picks the epoch to keep. The device whose epoch was not picked catches up into
the chosen one as in 7.2, its own re-key discarded (its new recovery code and master no longer
apply, and the message says so). Rare; the cost is one more master passphrase to type.

**As built (in the web app and as `hatch sync rekeyed`):** the preview says `concurrent`, and nothing happens unless the user was shown that.

* *Keep the other one* is the catch-up (`SyncCatchUp.take`). *Keep this one* (`SyncCatchUp.keepOwn`) changes nothing in the vault.
* Nobody in the epoch that is kept knows the other one, and its files stay in the folder. So this computer remembers it as given up (`givenUp`
  in the local configuration, at most 64): its files are not read and pause nothing. After *keep this one* that is the epoch of the file that the
  passphrase opened, not others that it names; after a catch-up, this computer's own ones since the two parted. Any other epoch pauses, also a
  later re-key of the one given up.
* That list is not synced. In the vault it would let whoever has the present key end the pause that a real later re-key causes. So every
  computer that saw both asks once. After a crash right after a catch-up, this computer asks about its own former file as well.
* The master slot of the epoch that is given up joins the former ones (7.2), also after *keep this one*: whoever knows its secrets could otherwise
  offer them again as a later re-key.
* *Keep this one* remembers only the re-key that the passphrase opened. If the other computer re-keyed twice meanwhile, this one never learns the
  passphrase in between, so a file that it opens cannot be told from a re-key.
* The user can change their mind: a file of an epoch that was given up is found when it is named, and the preview says so (`givenUp`). Its
  passphrase is a former one by then, and counts only for that epoch with exactly the slot that this computer remembers: an epoch's id can be copied
  onto a file with another key, and a former slot into an epoch with a new id.
* If the user answers in opposite ways on two computers, they do not sync. Each shows the other as having another key.
* The same new passphrase on both is refused as a former one; changing it on one of them first helps.
* The epoch in a header is a hash of the public token salt, so a made-up file can carry that of a real re-key. Who keeps their own over
  such a file gives up the real one as well. It takes that the user types a passphrase that opens it, which is no former one that this computer knows.
* With more than 6 former masters the oldest is forgotten; for an epoch that was given up, nothing tells that.

### 7.4 Removing a device

*Remove device* (Settings → Sync, with a re-entry) makes it a stub in the registry
(`{"removed": …}`, 4.2), leaves its snapshot in the folder (below), and from then on ignores files of
that publisher. Its device slot, if it has one, is removed on its own (below). It does **not** take `DK` away
from the removed device: a lost or untrusted device still opens every copy it has and can still
write files with the current key, also under another device id. The dialog asks "Could someone
else use this device?" and offers the re-key (UR 13.6); after a re-key the device's files are of a
former epoch and ignored (7.2).

*Decided (2027-01-01):* the removed device's snapshot stays in the folder: it is ignored all the same, and may hold the only copy of
edits that did not get merged. Whoever removes a device syncs first, so that what its file holds by then is taken in; if its file
is absent, unread or refused, its last changes may be missing, so the user is told and decides. Device slots are not linked to a device id, so they are removed on their own (Security, or
`hatch slots remove`).

## 8. Setting up, joining, leaving

### 8.1 Turning sync on

Settings → Sync → *Sync this vault through a folder*: choose the sync folder and the exchange
name; the checks of 3.1; a label for this device. The vault gets `sync.vault`, `sync.epoch`, the
registry with this device. The checks of the folder may hang with it, so the app runs them without holding the vault and gives up
after 10 s (`SwitchableVault.setUpSync`): a lock never waits for them, and ends the set-up. The first cycle, which follows at once, materialises every entry (5.2) and publishes the
first snapshot. A vault that already has the key `sync` (a manual merge made it, 15) keeps it and gets the registry
only. An exchange folder that may hold snapshots is refused ("join instead", 8.2) unless the vault's registry names
devices already: a sync id alone does not say that the files are this vault's, since a manual merge draws another one on
each computer (and takes no registry over from a copy with another sync id). The local configuration is written before the vault, under a new device id: after a crash in
between, a first set-up is dropped at the next unlock, and a move to another folder is completed by the next cycle.
If the vault holds the publisher block of another device id (a joined or copied vault, or one that left before), it is replaced
first, in a commit of its own, by one of this device that has published and **seen nothing**: what the other device had seen may
include slot changes that wait for the user there and are not in its snapshot.
A set-up through the folder that the vault syncs through already changes nothing, unless this computer was removed, began to
leave, or shares its id with another one: every set-up takes a place in the registry for good. The API takes only paths on this computer, no
network addresses, which would send the user's credentials to a host by being opened; a mounted share has such a path.
*Sync now* (9.1) does not wait for the distances of 3.4 nor for an earlier failure, but only 6 times an hour.
The dialog says what the folder will hold (a complete encrypted copy of the vault, as a backup
would), that the sync service's version history will keep copies that open with the master
passphrase of their time (UR 9.4), and that whoever can read the folder can guess the master
offline at one Argon2id run per guess (11); for a vault in a cloud folder it recommends a key file
kept off the cloud, or passkeys only once they exist.

### 8.2 Joining from another device

*Add this computer to a synced vault*: choose the exchange folder, type the master passphrase, name the new vault and this
computer (`SwitchableVault.join`, `SyncJoin`). Nothing in the folder is authenticated yet, so:

1. **Headers only.** The headers of at most 64 files are read, those named `<id>.hlsync` first. They give the master slots to try,
   one candidate per distinct `(epoch, slot id, params)`, canonical file names first, sorted by name; file times are not used
   (anyone with the folder sets them). At most **3** candidates are tried per typed passphrase, each with one Argon2id run, which is
   tried on every distinct wrap that a file carries for that slot: a planted copy of a real slot id with a broken wrap hides
   nothing. A slot that needs a key file that was not given is no candidate. Neither is one that asks for more memory than
   the vaults of this app, since the JVM never gives memory back, unless the user picked its file. The user can always pick a file. If none opened and not all were tried or downloaded, the
   answer says so, and not only that the passphrase is wrong.
2. **The tag, then everything else.** Of the files with the opened slot the first whose tag is right is taken (at most 512 MiB are read
   in all). SQLite sees the payload only then, and it must pass all of 3.6 and an unlock's checks, with the digest of every
   attachment, on a private copy. The other files of its epoch are read as well: a computer that one of them marks as removed (7.4)
   is passed over, or its later edits, which the others ignore, would come in under the new device's id. If no other opens, or a file of the
   epoch cannot be read, the user is asked. The mark that a computer set on itself when it left (8.3) does not count.
3. **A question where there is a choice.** If the folder holds files of another epoch as well, whether they open or not, files whose
   epoch cannot be told (not downloaded yet, cut, damaged), or more files than were looked at, nothing is created. The user
   sees each epoch that opened with its device, time and slots, and what the epochs are to each other by their chains, and the other files, and picks an
   **epoch**, not a file name, which could stand for another file by then. This is on purpose stricter than 7.2: a chain is
   what its writer claims, and the passphrase from before a re-key would otherwise join, and publish under, the
   key that the re-key was made for. A planted header or a stale file costs one question.
4. **The vault.** The payload becomes a new local vault, under a name that never replaces another, and is set up
   through the same folder (8.1): a new device id, new local files, nothing seen yet. If a step fails, the vault is removed again;
   a crash leaves at most a complete vault, which syncs from its next unlock on or can be set up through the folder (8.1).
5. **The first cycle** follows at once, merges the other snapshots and publishes. The vault exists before that merge, as a complete copy of one
   snapshot, so a file that arrives late or a folder that fails holds nobody up. The user is told from which
   device's snapshot, of which time, it started.

If the app is locked meanwhile, the join ends and leaves nothing. While the folder does not answer, its keys stay in memory
until it does.

**Slots when joining.** The new vault takes the **slot set of the snapshot whose master slot the
typed passphrase opened**, as it is in that file (its `removedSlots` included). Every difference in
the slots of the other snapshots, additions and removals alike, becomes a pending change as in 5.8
step 4, confirmed by the user; the `removedSlots` of the other snapshots do not remove a slot of the
new vault without that. A snapshot whose author filled `removedSlots` to remove the user's master
everywhere (12.4, N2) therefore cannot lock a joining device out.

A joining device has no history: if every file in the folder is old (rolled back, 6.1), it starts
from the old state and catches up as soon as another device publishes.

### 8.3 Leaving

*Stop syncing on this computer* publishes a last snapshot in which this device is a removed
stub (4.2), and leaves that file in the folder: the other devices merge the mark from it.
It stays there, as for a removed device (7.4); deleting it at once would delete the mark with it.
The device then forgets its sync configuration: it is written anew, with a new device id and without a folder, and the high-water file
and the sync index are deleted. The live vault stays as it is. Its registry stays too, so it can be set up again through the
same folder and merges what happened meanwhile; a re-key is possible at once. Changes of unlock methods that still wait for
a confirmation (5.8) are dropped, and the vault keeps its own; after a new set-up they are offered again. The data that went through the folder stays in the
service's history.

* **A last cycle** takes in what is there and then publishes, under all rules for the own file (3.4): never over a clone's
  file, nor over one that is not read yet. Earlier failures do not hold it, since the user asks. The mark and the last edits are
  in one snapshot, because the others take nothing more from a marked id. If the vault was changed while the snapshot was copied, another
  one follows, at most three in all.
* **If it does not end** (a crash, a lock, a folder that fails), nobody knows whether the snapshot got out. The vault then says
  "stopping the sync is not finished", told from a removal elsewhere by the instant of the mark, which is that of the publisher
  block. Repeated, an unchanged vault goes out under the same id, a changed one under a new id, which the others do not
  ignore. A snapshot that failed before any marked one can be out takes the mark back, and the sync goes on.
* **Without telling:** for a folder that is gone or hangs, a clone, or a removal elsewhere, the user can leave at once. Nothing is
  published or marked; the others keep a line for this device until someone removes it (7.4).
* A leave, like every cycle, belongs to one set-up and one unlock: one that hung in a dead folder ends nothing that came later,
  and publishes nothing for it.

### 8.4 Vaults that are already in a cloud folder

Users who keep the live vault in a synced folder and have conflict copies get a **manual merge**,
which needs no sync set-up: *Manage vaults* → "Possible sync conflict copies" (DESIGN 9.4) gains
*Merge into <vault>* next to *Restore*; `hatch vaults merge <file> <vault>` does the same.

* The copy is read like a snapshot (3.6 steps 0, 1, 5 to 7: copied to a local temporary file,
  verified with the vault's keys; a copy under another key asks for the copy's master passphrase,
  as a former epoch would, and its records are merged into the current epoch with `why = "rekey"`
  for differing versions). A conflict copy of a live vault has no envelope, so SQLite reads it
  before anything is authenticated, with the bounds and schema checks of today's unlock and
  `hatch vaults restore` (DESIGN 9.4). That is acceptable here because the user picks the file;
  the automatic sync never does it.
* The merge is section 5 with two inputs. Versions without `ext.sync` have different bases
  whenever their content differs, so every differing entry becomes a pair (main entry and
  conflict copy) and nothing is decided by guesswork.
* A file above 128 MiB (3.5) is refused before SQLite reads it, and the merge checks the heap like a
  re-key before every step that allocates much.
* The source file is never changed. After the merge, the app offers to move it to `.trash/`;
  `hatch vaults merge`, which takes a file from anywhere, leaves it where it is and says so.

The sync service that made the copy has usually put the other device's file in the place of this
device's vault, often with a higher generation. The next edit here must then not count on in this
device's old component: its last counters stand in the copy, for other content. The counter record
of 3.3 notices it and gives a new device id, so that the copy's versions stay concurrent with
every edit made in the other device's file.

From the release of phase 1 on, every writer maintains `ext.sync` (with a device id per vault and
device, even without sync), so that copies made after that release merge with real version
vectors.

## 9. What the user sees

### 9.1 Status

* **Settings → Sync:** the folder, this device's label, and per device: label, last change received
  ("iMac: 2 minutes ago"), and state (in sync, waiting for the file, older copy ignored, damaged
  copy, newer files withheld, old master still in use, not taken over the re-key, removed). Pending
  slot changes (5.8) with their confirm actions. *Sync now*. *Remove device*. *Stop syncing on this
  computer*.
* **A small sync indicator** in the header: synced, syncing, paused (with the reason on hover and
  in the settings). Nothing interrupts the user for a successful merge.

As built: the time of a device's newest merged snapshot is kept in the local configuration (3.1, `heard`: epoch, number and
time), since the vault keeps only its number. It is shown only while the vault's `sync.pub.seen` names exactly that snapshot, so a
restored vault or a re-key shows "no state on record" instead of a wrong time. The state of each file is known from the last cycle
since the unlock only. The cross-check of 6.2 (withheld files) is not built yet.

### 9.2 Conflicts

After a merge that made conflict copies: a banner "2 entries were changed on two devices at the
same time. No change was lost." with *Review*. The list filter *Conflicts* shows copies (from
`ext.sync.copy`). The detail view of a copy says "Version from iMac, 14 Dec 10:02. The other version
is in <title>." and offers *Keep this version* (moves it over the main entry: the main entry
becomes this content, `rev` + 1, and the copy is purged at once) and *Delete this version* (purges
the copy; the question says whether the other version stays, is in the trash, or does not exist). For
`why = "purge"`: "This entry was deleted on MacBook while it was changed here."
For `why = "rekey"`: "Changed before this vault was re-keyed; check it and change its password."
A copy that is read-only for this version (F7 §12 rule 3) shows both versions but offers neither
action; a newer Hatchlock resolves it.

### 9.3 Notices

Shown once after the merge that brought them, and kept under Settings → Sync → *Recent changes from
other devices*:

* slot changes from other devices waiting for confirmation (5.8): a new master to type, a new
  recovery code, passkeys and device slots added or removed, each with "Was this you?" and
  "Not you? Re-key now";
* a new device in the registry, with "Not you? Re-key now";
* devices that still use the old master or have not taken over a re-key (7.1, 7.2);
* this computer's new device id after a restore (3.3), or its removal from sync elsewhere;
* files withheld from this computer (6.2, cross-check), implausible sequence numbers;
* a re-key elsewhere (7.2), with the catch-up action;
* an older copy ignored, a damaged copy, a device not heard from for 14 days (6.2, 6.3);
* a merge refused, with the limit and what to do (5.11).

As built: *Recent changes* lists the last 20 merges since the unlock, in memory only, with the devices whose files were merged. A
file holds what its device had taken in from others as well, so it never says who changed something.

### 9.4 Command line

`hatch sync status`, `hatch sync now`, `hatch sync enable <folder>`, `hatch sync join <folder>`,
`hatch sync leave`, `hatch sync devices [remove <label>]`, `hatch sync conflicts`,
`hatch sync rekeyed`, `hatch sync ignore <file>` (7.2, 7.3), and
`hatch vaults merge <file> <vault>` (8.4). Writing subcommands need a terminal (as the re-key).

**As built:** `rekeyed` proves the master passphrase of this vault again before it asks for the other one, for both answers, and has no `--yes`: what the
file is has to be seen. If a take-over gave this computer a new id, its former file stays in the folder (3.7), and later syncs go on telling it, since a copy of this
computer could use that id. So the command says to remove the former id on another computer, but only if nobody uses it in the new epoch and its file holds
nothing that the vault lacks.

## 10. Limits

* **Not real time.** Changes travel as fast as the folder tool, plus the debounce (3.4). Two
  devices editing the same entry within that window produce a conflict copy.
* **Whole-entry conflicts.** A tag added on one device and a password changed on the other, at the
  same time, give two entries, not one with both changes (15, question 2).
* **Clocks.** The main entry of a conflict is the version with the later `updated`; a device with a
  wrong clock wins or loses more often, and nothing is lost either way. Slots and settings are never
  decided by a clock (5.8, 5.9). A received instant more than 24 hours ahead of this device's clock
  is reported ("iMac's clock runs ahead").
* **No fork consistency** (6.2): an attacker in full control of the folder can show each device a
  different, consistent subset of the files. Heartbeat and cross-check make it visible as soon as
  one honest file gets through.
* **Changes that have not arrived protect nothing yet.** A device that has not received a new
  master or a re-key keeps writing under the old secret or key (7.1, 7.2); the status says which
  device.
* **Restores rely on the high-water file staying out of backups** (3.3; the same holds for the
  counters in the configuration: an old vault that comes back *together with* the equally old
  configuration looks unchanged, as does the first use after a computer was cloned). It comes back, and a
  restore or clone can keep the old device id, with: Linux backup tools; a volume that cannot hold the Time
  Machine attribute; a direct
  computer-to-computer migration; Windows system image backups and other whole-disk images (they
  ignore File History's choice of folders); macOS clone tools that copy the disk and ignore Time
  Machine's exclusions. The split detection then needs the folder to show both devices' files.
* **A vault moved outside Hatchlock** (in the Finder) loses its `sync/` files and syncs as a new
  device (3.3).
* **Each device's snapshot is a full copy.** N devices keep N copies in the folder; every publish
  uploads the whole file. Sync clients that transfer changed blocks help little, because
  `VACUUM INTO` lays pages out anew. A later format could keep attachments as separate immutable
  files (16).
* **Memory.** The JVM never frees memory (Epsilon GC, DESIGN 7.2). Authenticating a file streams
  it through one buffer; a pull of a new file then reads every record once to verify the manifest
  (about the size of the file in allocations). Old, duplicate and already-handled files are
  rejected from their header (3.4), so a folder full of valid old copies costs one header read each; a
  per-cycle byte budget bounds the rest. A merge opens only the records whose bytes differ from the
  live vault's (adoption keeps unchanged records byte-identical across devices). A publish checks
  its file against the live vault's manifest without opening every record (3.5), but
  `VACUUM INTO` and the copy still move the file through SQLite's native memory. Each cycle checks
  the heap like an upload (EM2 7.4: estimated cost plus used heap below 80 %) and otherwise pauses
  sync with "Sync paused until Hatchlock is restarted". The budget for pulls, publishes and
  heartbeats is measured in phase 2 (14) and is section 15, question 8.
* **Tombstones written by an older version** without the sync index (a restore, a lost index) are
  compared by the fallback of 5.5, which can delete a concurrent edit in a narrow case.
* **Snapshots above 128 MiB** (a vault with very many entries at the record limit) are not
  published; the device says so (3.5).
* **iCloud Drive and OneDrive may evict files** to save space. The engine does not force a
  download (that needs platform APIs); it reports "waiting for iCloud" and the help recommends
  *Keep Downloaded* for the folder.
* **Up to 32 device ids per vault**, ever, removed ones included (4.2); new ids come from a
  restore (automatic, 3.3) or the user's confirmation. 64 files per cycle (3.4); 64 removed slot
  ids until phase 4 (5.8); 16 epochs remembered (7.2).
* **Visible to the folder's host:** the number of devices, when each published, how often (the
  sequence number), file sizes, the epoch, the exchange name. Not visible: anything inside the
  files (as today for the vault file).
* **Older versions on a synced device.** A 2.x version without sync can open the live vault and
  edit it; its edits are counted to this device at the next materialisation (5.2), slots it removed
  are recorded (5.8), a re-key or forget step it made is noticed (7.2, 5.9). It cannot pull or
  publish.

## 11. Threat model

Attackers as in DESIGN 1, EM2 11 and UR 12, and in particular:

* **(F) the folder:** whoever can read and write the sync folder without `DK`: the sync service or
  its operator, someone with the cloud account, another person sharing the folder, a program with
  access to the folder only, a network share's administrator. Can read, delete, replace, restore,
  rename and plant files, at any time, and withhold or reorder deliveries.
* **(K) a former key:** has `DK` of a former epoch (a leaked key, a lost device before the re-key)
  and (F).
* **(D) the current key:** has the current `DK` and (F): a device in the registry, malware on a
  device while unlocked, or **(F) together with any old slot secret** (an old master passphrase, an
  old recovery code): every snapshot in the service's version history opens with the secrets of
  its time and yields the current `DK`, unless a re-key happened since (7.1).

| Threat | Measure | What remains |
|---|---|---|
| (F) reads the files | every record sealed under `RK`; slot secrets as today | sizes, times, number of devices, sequence numbers, epochs (10) |
| (F) plants a crafted file to attack the SQLite parser (triggers, huge rows, WAL, hot journal, malformed pages) | the envelope's tag is checked before SQLite reads a byte (3.2, 3.6); behind it, `immutable`, read-only, `trusted_schema = OFF`, step 0 bounds, size cap | the user-initiated paths of 7.2 and 8.2 read the bounded `vault` row and master slot of an unauthenticated payload |
| (F) puts back an old snapshot | monotone merge (5.1); sequence numbers per peer and epoch (6.2) | delivery delayed |
| (F) deletes or withholds files | nothing is deleted locally; status per device, heartbeat, cross-check (6.2) | no fork consistency (10) |
| (F) corrupts, truncates, mixes files | tag over the whole file; chunk digests at the pull (3.6) | that file is skipped |
| (F) plants links, FIFOs, temp-name files, replaces the folder by a link | one directory handle, `openat` without following links, checks on the descriptor, bounded reads, `CREATE_NEW`, rename (3.5, 3.6) | a failed publish, retried |
| (F) swaps files between two synced vaults | the tag does not verify (another `RK`); with a shared `RK` (a vault copied before set-up) `sync.vault` differs (3.6) | — |
| (F) moves a file of a former epoch back | its header names a former epoch: never read (3.6, 7.2) | — |
| (F) fakes a re-key (a file with an unknown epoch) to stall sync | B pauses its own epoch's peers until the user resolves; *Ignore this file* per content (7.2) | availability |
| (F) makes many files, huge files, many valid old copies | header pre-check, verdict cache by content, dedupe, canonical names first, 64 files and 512 MiB per cycle, back-off, heap check (3.4, 3.6, 10) | sync slows or pauses |
| (F) guesses a master offline | every snapshot, and every version in the service's history, is a full vault with its master slot: one Argon2id run (1 GiB) per guess, as for any copy of the file (DESIGN 9.8) | a strong master; better a key file or passkeys only (no offline oracle, UR 12); the set-up dialog says so (8.1) |
| (F) reads plain-text metadata | the `vault` row and slot parameters are plain text (F7 §3, §4.2): a new kek salt shows a master change, the flag a key file, the count of passkey and device slots, the recovery code's sequence number, a new `token_salt` a re-key | not hidden; as for a vault file in a cloud folder today |
| (F) + an old slot secret, i.e. (D): opens an old snapshot, publishes a snapshot with its own master, recovery or passkey slot, or removes the user's | slot changes from other devices are held until the user confirms them on each device; no automatic winner between masters or recovery codes; a new device is announced (5.8); a change after a suspected leak is a re-key (4.4, 7.1) | a user who confirms a change they did not make; entries and settings that (D) writes (below) |
| (D) injects or changes entries and settings | out of scope as without sync: whoever has `DK` has the vault until a re-key. Conflict copies keep every concurrent version (5.4) | (D) writes like a device |
| (D) poisons sequence numbers (a huge `seq` for another device, a huge `seen`) | jumps above 2^20 not recorded; own counters never taken from peers; everything per epoch, reset by a re-key (3.3, 6.2) | one device's notices until the next re-key |
| (K) forges snapshots after the re-key | new-epoch devices never read former-epoch files (3.6, 7.2) | a device that has not caught up merges them until it sees the new epoch (12.1, A6) |
| (K) makes a "new epoch" that opens with the former master | refused; the user confirms the re-key and picks between concurrent epochs; no automatic choice by date (7.2, 7.3, 8.2) | a user who types a passphrase (K) knows, and confirms a re-key they did not make |
| (K) suppresses the new epoch's file so an offline device keeps merging forgeries | the catch-up takes slots, keyring, settings, registry and sequence numbers from the new epoch only; former-epoch entries only as review copies on the rotation list; former-epoch tombstones only listed (7.2) | forged content reaches the new epoch as copies the user must review |
| a device that has not received a new master or re-key | status warning on the changing device until every device has taken it over (7.1, 7.2) | what that device writes meanwhile is protected by the old secret or key only |
| a restored or cloned device reuses counters | high-water file outside backups, new device id automatically; split detection (3.3) | Linux and direct migrations (10) |
| a buggy or older writer | materialisation (5.2, 5.5, 5.8, 5.9, 7.2), strict refusal on inconsistent data (5.6, 5.11) | a spurious conflict copy |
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

After this round no high or medium finding was open; the third round (12.3) found new ones.

### 12.3 Second independent adversarial review

A further independent review of revision 1 confirmed that the resolutions of R1 to R20 hold, and
found the points below. All are resolved in revision 2:

| # | Finding | Severity | Resolution |
|---|---|---|---|
| H1 | Sequence numbers and `seen` were unbounded and survived a re-key: a holder of `DK` could publish as device A with `seq` 2^53 − 1, so that every peer ignored A for ever, A saw an identity split, and B carried the poisoned `seen[A]` through the catch-up, where the rollback rule rejected A's new-epoch file. | high | Sequence numbers and `seen` are per epoch and reset at every re-key and catch-up; the rollback rule does not apply to a file of a new epoch; jumps above 2^20 are reported, not recorded; a peer's `seen` never moves a device's own counter (3.3, 4.2, 6.2, 7.2). |
| H2 | A whole-device restore or a clone reused version-vector counters, so `{A:5}` of one history silently dominated `{A:4}` of another, against 6.1. | high | A high-water file kept out of backups; if it is missing, names another id or is ahead of the vault, the device takes a new id automatically (3.3); remaining gaps (Linux, direct migrations) stated in 10. |
| H3 | An old slot secret and any old snapshot from the service's history give `DK`; with it a snapshot with a future-dated master slot or a huge recovery sequence number won on every device by 5.8 and locked the user out everywhere. | high | Slot changes from other devices are held until confirmed on each device (a new master typed once, "Was this you?" for the rest); no automatic winner by `created`, sequence number or clock; a new device is announced; with sync on, a change after a suspected leak is a re-key (DESIGN 9.20 triage amended); (D) redefined to include this case (4.4, 5.8, 7.1, 11); question 4 answered the other way. |
| H4 | Every pull fed attacker-controlled bytes to SQLite before anything was authenticated. | high | Snapshots travel in an envelope whose HMAC under a key from `RK` covers header and payload and is checked before any SQLite call; former epochs are never read; the user-initiated paths read only the bounded `vault` row and master slot before the tag can be checked (3.2, 3.6, 3.8, 7.2, 8.2, 11). |
| M1 | The slot repair was not monotone (it dropped `r` marks from a union, and "of the missing kinds" was ambiguous); dropping acknowledged ids from `removedSlots` in phase 2 could bring slots back. | medium | No repair by rule: a broken slot set is held and the user sets a master or adds a passkey; `removedSlots` is never shortened before phase 4, which uses a floor `{before, live}` with its own review (5.8). |
| M2 | A crash between the rename and recording the published number, and identifying snapshots by file hash, caused false identity splits. | medium | The number and `ident` are recorded with `fsync` before the rename; snapshots are identified by `ident`, the hash of the manifest record that `VACUUM INTO` copies byte for byte, also in `seen` (3.2, 3.5, 4.2). |
| M3 | The verdict cache by name, size and time and the stop at 65 files let junk files stall sync. | medium | Cache by `(dev, epoch, seq, ident)` or content hash, dedupe per cycle, canonical names of registered devices first, excess skipped not stopping, 512 MiB per cycle, back-off per name (3.4). |
| M4 | No fork consistency, and freshness could not be measured. | medium | Daily heartbeat publish, cross-check of `seen` across snapshots with a notice, and a plain statement that fork consistency is not provided (3.4, 6.2, 10). |
| M5 | While the folder withholds a master change or a re-key, the other device keeps writing under the old secret, silently. | medium | Stated in 7.1, 7.2, 10 and 11; the changing device warns until every device has taken the change over; the dialogs say to unlock each device now. |
| M6 | A re-key or forget step by an older writer went unnoticed by the sync. | medium | Materialisation compares the chain's last element with the `token_salt` and treats a mismatch as a local re-key; `epoch.since` lets it notice a removed `rotation` (4.2, 5.9, 7.2). |
| M7 | The size estimate of the state key was wrong (labels up to 192 canonical bytes). | medium | Labels at most 48 canonical bytes, `removedSlots` 64, 16 epochs, a 12 000-byte bound for `sync` with 4 000 reserved for other keys; vector L1 computes the exact maximum (4.2). |
| L1 | The sync index went stale with every publish. | low | Rewritten by every merge and publish; applies if `seq` matches and the generation did not go back (5.5). |
| L2 | A device that found its own id removed went on. | low | It stops and says so; it can join again as a new device (3.3). |
| L3 | *Ignore this file* for a fake re-key was keyed by name; its wording did not warn. | low | Keyed by the file's SHA-256; the wording warns (7.2). |
| L4 | Far-future clock values won settings and slot conflicts. | low | Settings ordered by a counter, slots by the user; received instants far ahead are reported (5.8, 5.9, 10). |
| L5 | The catch-up could carry an entry whose id is a tombstone of the new epoch. | low | Carried as a copy with a derived id (7.2). |
| L6 | A 33rd re-key was undefined. | low | 16 epochs kept; "extends" defined by occurrence, not prefix (4.2, 7.2). |
| L7 | No cleanup of local temporary files after a crash. | low | `sync/tmp/` emptied at every cycle and at start (3.4). |
| L8 | Adopting and copying read-only entries needed an amendment of F7 §12 rule 3. | low | Listed in 4.4. |
| N | Nits: `ext.rekey` for `ext.sync.rekey` in 5.3; `ext.sync` size; member order of `ext.sync` and `vv` unspecified; 6.3 named devices after unverified file names; `K_sync` never rotates. | — | Corrected (5.3, 4.1); 1 210 bytes; canonical order defined (4.1); messages name a device only after the tag verified (6.3); stated with its consequence (4.3). |

No high or medium finding of this round was open after revision 2; the re-review (12.4) found new
ones.

### 12.4 Re-review of revision 2

A re-review of revision 2 confirmed that the resolutions of H1 to H4 and M1 to M7 hold, and found
the points below. All are resolved in revision 3:

| # | Finding | Severity | Resolution |
|---|---|---|---|
| N1 | The H3 attacker (an old slot secret and an old snapshot give `DK`) could fill `removedSlots`, which is merged at once even while slot changes are held, with 64 junk ids: every slot change was then refused, and so was a re-key, which records removed ids, so the user could not evict the attacker. | high | The re-key, and the materialisation of a re-key by an older writer, start the new epoch with `removedSlots` empty; the capacity refusal never applies to a re-key, and its message points to it; a snapshot that would take the union beyond 64 is excluded (5.8 step 7, 7.2). |
| N2 | A joining device took `removedSlots` from every snapshot, so a poisoned one could remove the user's master on a new device. | medium | A joining device takes the slot set of the snapshot whose master slot the typed passphrase opened; every difference in other snapshots is pending as in 5.8 (8.2). |
| N3 | The high-water file could be written before a commit or for a refused merge, leaving it ahead of the vault and burning device ids; moving a vault lost its `sync/` files; image backups and clone tools that ignore Time Machine exclusions restore the file. | medium | Written only after a commit, with the committed generation; `hatch vaults move`, rename and restore carry the `sync/` files; the backup exceptions are listed in 10 (3.3, 10). |
| N4 | The plain, unauthenticated epoch in the header let (F) trigger the "re-keyed, unlock with the new master" prompt and have its planted payload parsed by SQLite. | medium | The envelope carries an `unlock` block (token salt, parameters, master and passkey slots), bounded and covered by the tag, so that 7.2 and joining open the slot, derive `RK` and check the tag without SQLite; `epoch` is checked against the block's salt; the planted prompt yields nothing (3.2, 3.6, 3.8, 7.2, 8.2). |
| N5 | It was not stated that changes of `sync.pub` never trigger a publish, so heartbeats could ping-pong; heartbeat pulls were missing from the budget. | medium | Stated (3.4 step 4); heartbeat pulls and uploads are in question 8. |
| N6 | Smaller points: the pending master could not be used at the unlock screen; pending changes were unbounded; no absolute bound for the first `seq` of an epoch, also before the own-id split prompt; `lww.n` survived a re-key; a device more than 16 re-keys behind was undefined; duplicates were skipped on an unauthenticated header; bad-tag files had no byte bound. | low | Pending master slot kept in the configuration and tried at unlock; pending changes bounded and collapsed per device and kind; absolute bound 2^20 in a fresh epoch, also for own ids; `lww.n` reset at a re-key; such a device joins again; skip only after a verified tag; 1 GiB per hour on bad-tag files (3.4, 5.8, 6.2, 7.2). |
| N7 | Nits: the HMAC hash was unnamed; the tag should cover the bytes as written to the local copy; 3.6 step 6 should check `epoch` against the payload's `token_salt`. | — | HMAC-SHA-512 named; tag computed over the bytes written to `sync/tmp/`; check added (3.2, 3.6). |

No high or medium finding of this round is open.

### 12.5 Final check of revision 3

A final check of revision 3 confirmed N1 to N7 and judged the `unlock` block sound. It found no
high or critical point; the remaining ones are resolved in revision 4:

| # | Finding | Severity | Resolution |
|---|---|---|---|
| F1 | One typed passphrase could cost many Argon2id runs against planted files with invented epochs (up to 63 at the largest parameters). | low | One candidate per distinct epoch and slot, canonical files of registered devices first, stop at the first that opens, at most 3 runs per prompt (7.2 step 2). |
| F2 | Joining opened "the snapshot with the newest file time", which anyone with the folder sets. | low | Canonical snapshots of registered devices first, by name, at most 3 per passphrase; the user can pick a file (8.2). |
| F3 | A pending master confirmed at the unlock screen was applied from the unsealed configuration's copy of the slot. | low | Applied from the sealed sync index's copy, only if it equals the configuration's; the extra Argon2id run per wrong attempt is stated (5.8 step 4). |
| F4 | The `unlock` block's grammar was loose (trailing bytes, unknown kinds, duplicates, order, count). | nit | Strict grammar (3.2); malformed-block vectors (13.1, N5). |

**The attacker review has no open high or critical finding.** Residual risks are in sections 10
and 11.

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
| S3 | two new masters, one with a `created` in the year 9999 | no winner: held, both offered to the user |
| S4 | two new recovery slots, one with sequence number 2^32 − 1 | no winner: held, both offered |
| S5 | 17 passkeys in the union | the snapshot that brings the excess is excluded |
| S6 | `{M,R,P}`: A removes M, B removes P | the candidate `{R}` is held; the live slots unchanged; `removedSlots` holds both ids |
| S7 | a master replaced on a device whose clock runs behind | the replacement's `created` is after the replaced one's |
| S8 | a peer's snapshot with a new master replacing this device's | live slots unchanged, the change pending; applied after the new master opens the pending slot |
| T1 | `cardNumberHint` false with `n` 3 on A, true with `n` 4 on B (B's clock behind) | true; hints filled |
| T5 | equal `n` and `dev` absent, different values | the larger value hash |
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
| E7 | a 17th re-key; a chain that kept 16 | the oldest dropped; "extends" by occurrence |
| E8 | B's `seen[A]` = 2^53 − 1 before the catch-up | `sync.pub` reset; A's first new-epoch file accepted |
| E9 | a carried entry whose id is a tombstone of the new epoch | carried as a copy with a derived id |
| N1 | the envelope: `K_snap`, the header, the tag for a fixed payload; one flipped byte in header, payload and tag | the tag; each flip refused |
| N2 | `ident` of a snapshot and of the live vault it was made from | equal |
| N3 | an envelope whose `unlock` block differs from the payload's slots; an `epoch` that is not the hash of the block's salt | refused (after the tag; before SQLite for the epoch) |
| N4 | the master slot of an `unlock` block opened with a fixed passphrase, `RK` and the tag, with no SQLite call | the tag verifies |
| N5 | malformed `unlock` blocks: a length one byte longer and shorter than the grammar consumes, a slot of kind 3, two masters, two slots with one id, ids out of order, a count that does not match | each refused before any key derivation |
| N6 | four planted files with invented epochs and three distinct slots, and one canonical file of a registered device | the canonical file tried first; at most 3 Argon2id runs per passphrase |
| S9 | a snapshot with 64 junk ids in `removedSlots`; then a re-key | slot changes refused with the re-key message; the re-key succeeds and its epoch starts with `removedSlots` empty |
| S10 | a join where the opened snapshot holds `{M,R}` and another lists `M` in `removedSlots` | the new vault has `{M,R}`; the removal pending |
| Q1 | a peer `seq` 2^20 + 1 above the recorded one; a first `seq` of 2^20 + 1 in a fresh epoch; an own-id file 2^20 + 1 above the last publish | merged, not recorded, reported; the same; reported, no split prompt |
| D1 | `derived("copy", …)`, `derived("copy-secret", …)`, `derived("copy-attachment", …)` for fixed inputs | the UUIDs (version 4, variant 10) |
| L1 | the largest `ext.sync` (32 members, 8 bases, `copy` and `rekey`) and the largest `sync` state key (32 devices with 48-byte labels of the costliest escaping, 34 slots, 64 removed ids, 16 epochs, full `seen`, every `lww`) | their exact byte counts: at most 1 210 and 12 000; the entry still within the record limit |

### 13.2 Other tests

* **Property tests** (jqwik or a seeded generator): three to five simulated devices with their own
  live vaults perform random edits, trashes, restores, purges, attachment changes, master and
  recovery changes and settings, exchange snapshots in random order, with random rollbacks,
  duplicates and deletions of files in between. Assert: after every device has merged every
  other's last snapshot, all live vaults have the same **logical digest** (the plaintexts of all
  records and the slot set, without `sync.pub`, generations and nonces; pending slot changes are
  confirmed by the simulated user, except in runs that check that an unconfirmed change never
  reaches a live vault); no edit was lost (every
  version ever written is a result, a dominated ancestor of a result, or a copy); the slot set rule
  and every format limit hold; the merge of an old file after a newer one changes nothing.
* **Folder tests** with a fake sync client: uploads in the middle of a write (the old file, the
  transient file), renames over an open copy, conflict copies with every tool's naming pattern,
  `.icloud` placeholders, a symbolic link at the snapshot name and at the transient name, a file
  growing during the copy, a FIFO and a link swapped in after the scan, 65 files, a file one byte
  above the cap, a chunk with one changed byte, a crafted file with a trigger, a WAL file, a hot
  journal, a file of another vault, a file of a former epoch, a garbage file with a new salt, a
  file with a valid header and a wrong tag (asserted: SQLite never opened it), 65 junk files
  before the canonical ones, the same snapshot under five names (read once).
* **Identity tests:** a cloned configuration on two devices; a live vault restored from a backup;
  a whole home folder restored without the high-water file (new id, no counter reused); a vault
  copied to a new device; a crash between recording a number and the rename (no split reported);
  this device's id removed elsewhere. For the counters of 3.3: the vault replaced by another device's
  file with a higher and with the same generation, an entry missing from it, a local file ahead of the
  vault (a crash), behind it, damaged and missing, devices taking turns on one file (no new id).
  Lost versions are judged by a recorded history of what the user replaced, not by the vectors.
* **Re-key tests:** A re-keys while B is offline with edits; B catches up (review copies,
  `ext.sync.rekey` on the rotation list, former key back in the keyring when needed); a forged
  former-epoch file is never merged by A, and by B only before it sees the new epoch; a forged
  former-epoch file that claims A's component, removes A's new slots, adds a recovery slot with
  sequence 2^32 − 1, sets settings with a future `at` or tombstones entries changes no slot,
  setting or entry of the new epoch (vectors E4, E5); a "new epoch" that opens with the former
  master is refused (E6); concurrent re-keys wait for the user's choice; a crash at every step of
  the catch-up leaves B's former live vault intact.
* **Format compatibility:** the released 2.x jars open a synced live vault, edit entries, purge
  the trash, change the master, re-key and run the forget step; the next materialisation counts the
  edits, materialises the tombstones from the index, records the removed slot, notices the re-key
  and the removed `rotation`.
* **Slot hold tests:** a snapshot made from an old snapshot with an old master (the (F) + old secret
  case of 11) that adds a master, a recovery slot with sequence 2^32 − 1 and a passkey, and removes
  the user's master: no live vault changes its slots without a confirmation, and the user can still
  unlock with the master they know.
* **Memory:** bytes allocated per pull, merge and publish for 500 and 2 000 entries and 32 MiB of
  attachments, as `RekeyMemoryTest` measures a re-key; and for a folder with 63 valid old copies
  (each rejected from its header).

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
2. **Folder sync.** Exchange folder, the envelope, snapshots, publish and pull (3.2–3.7), the
   high-water file and restore detection, device registry, sequence numbers, heartbeat, cross-check and
   the rollback notices (6.2), slot merge with held changes and their confirmation (5.8, 9.3),
   status UI, `hatch sync …`, the amended *Something leaked?* triage (4.4). A re-key on a vault with
   sync is refused in this phase ("stop syncing on the other devices, re-key, set up sync again").
   *Done when:* the folder, identity and property tests of 13.2 pass with three to five devices; an
   old snapshot put back is reported and changes nothing; a master change on one device opens the
   vault on another after the new master was typed there once, the old master opens it until then
   and no longer afterwards; the slot hold tests pass; no file reaches SQLite before its tag
   verified, and no SQLite file and no `-journal` ever appears in the exchange folder (asserted by
   the fake client); memory per pull and merge is measured and stays within the budget decided under
   15, question 8.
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
   *Decided (2026-12-15): snapshots per device with a local live vault; the merge of a live
   vault's conflict copy stays the manual merge of 8.4.*
2. **Entry-level conflicts with copies** (recommended), or a field-level three-way merge, which
   needs each device to keep the last merged version of every peer (a second local file per peer,
   about the size of the vault)?
   *Decided (2026-12-15): entry-level conflicts with conflict copies.*
3. **Tombstones and removed slot ids:** keep for ever (about 150 bytes and 35 bytes each), or drop
   once every active device has acknowledged them and a device that returns after that must join
   anew (phase 4)?
4. **Slot changes from another device:** hold them until the user confirms on each device (the
   new master typed once, "Was this you?" for the rest; **recommended**, and what 5.8 now says),
   or apply them with a notice? Applying looked harmless because "the other device had `DK`
   anyway", but `DK` is also in the hands of anyone with an old slot secret and an old snapshot
   from the service's history (12.3, H3); holding costs one more step per change and device.
5. **Deleting files in the folder:** is deleting this device's merged conflict copies automatically
   (3.7) acceptable, or should the user confirm?
6. **Limits:** 32 device ids per vault ever (restores take new ids automatically), 64 files and
   512 MiB per cycle, 128 MiB per snapshot, 64 removed slot ids before phase 4, 16 epochs?
7. **Specification:** the merge rules as their own document docs/sync-1.md (recommended), or as a
   section of docs/vault-format-7.md?
   *Decided (2026-12-15): their own document, docs/sync-1.md.*
8. **Memory and transfer budget under the Epsilon GC:** accept a measured allocation per pull
   (about the snapshot's size) with the 80 % heap check and "restart to continue", or move
   verification of snapshots into a short-lived helper process (which would need the keys passed
   to it)? The budget includes heartbeats: N devices each pull N − 1 whole snapshots a day even
   when nothing changed (3.4), and each heartbeat uploads the whole file.
9. **Non-interactive `hatch`:** never sync (recommended), or publish after a scripted write?
   *Decided (2026-12-15): never sync. Its writes still maintain `ext.sync` (phase 1), and
   `hatch vaults merge` needs a terminal.*
10. **Conflict winner:** later `updated` (recommended) or "this device's version stays the main
    entry" (different on every device, so not deterministic; would need the copy to be chosen per
    device in the UI only)?
    *Decided (2026-12-15): the later `updated`, then `rev`, then the content hash (5.2).*

**Phase 1, decided where this text left room** (all on the conservative side: a spurious copy or a
refusal rather than a lost edit or an applied change):

* *Decided (2026-12-28):* the local sync configuration of phase 1 (`sync/<sha256>.json`) holds the
  device id and the counters given out under it (3.3), with a checksum. A missing or damaged file, or
  a vault that does not hold exactly these counters, gives a new device id at the next write. The
  manifest generation is not used: a vault replaced by another device's file may have the same or a
  higher one, and a lower one alone reuses no counter. The separate high-water file (sequence
  numbers), the sync index and the registry come with phase 2.
* *Decided (2026-12-28):* *Keep this version* (9.2) is an edit of the main entry: its vector plus one.
  The copy's vector and bases are not joined into it. They count edits of the copy's own id, where
  the same (device, counter) stands for other content, and the entry would then dominate edits of
  it that nobody saw. Neither old version comes back: the main entry's vector has held the losing
  version's since the merge, and the copy leaves a tombstone. The re-prompt flag is set if either
  version has it, since taking it off asks for the master passphrase.
* *Decided (2026-12-28):* the detail view of a copy (9.2) shows when both versions were changed, but not on
  which device: there are no device labels before the registry of phase 2. "Attachment kept in the
  other version" (5.4) is said once for the copy, if the main entry has attachments, not per attachment:
  a copy does not record which ones it dropped, and doing so would change its content hash.
* *Decided (2026-12-15):* a sync-aware writer of phase 1 writes `ext.sync` on every change of an
  entry's content and into the tombstone of every purge; a new entry carries none (its vector is
  empty, which is what materialisation makes of it). Slot changes record nothing in
  the state key `sync`: a removed slot is recorded by materialisation at the next merge (5.8, once
  the first merge wrote `sync.slots`).
* *Decided (2026-12-30):* a changed setting is recorded in `sync.lww` as docs/sync-1.md 9.2 says, once the vault has
  the key `sync` (from its first merge or the set-up of folder sync on). Switching on what is on by default and was never switched off is no
  change. If the record has no room, the setting changes without it. A re-key by a version without sync does not write the epoch
  chain, so a change after one does it first; and the manual merge counts what is not recorded in the copy as it does in the
  live vault, a setting changed by an older version included.
* *Decided (2026-12-15):* the manual merge (8.4) refuses a copy made under another key with
  "re-keyed since, or another vault" instead of asking for the copy's master passphrase: the
  catch-up of 7.2 comes with phase 3, and the copy can still be taken in as a vault of its own
  (`hatch vaults restore`).
* *Decided (2026-12-15):* the manual merge creates the state key `sync` in the live vault if it
  has none (a new sync id, the current epoch, the live slots, an empty registry, no setting
  recorded, a publisher block with nothing published) and uses the live vault's sync id for
  derived ids, also when the copy names another one: the user picked the file, and its records
  opened with the vault's key. It records no sequence number and leaves `sync.pub` as it was.
* *Decided (2026-12-15):* a copy's versions edited by a writer without sync since their last
  vector are counted to a device id derived from the copy's manifest record (never this
  device's), since the copy does not say who wrote it. Such a version is concurrent with any
  other edit of the entry, which gives a copy, never a lost edit.
* *Decided (2026-12-15):* any snapshot exclusion of 5.2 in the manual merge (damage, a secret
  or attachment id with other content, a capacity limit) refuses the whole merge, since the copy
  is its only peer; the refusal writes nothing.
* *Decided (2026-12-15):* settings that no input recorded in `sync.lww` merge by the value-hash
  tie of docs/sync-1.md 9.2, the same on every device, rather than "the live vault's stays". That
  is a setting last changed before the vault's first merge, until it is changed again: which side changed it
  plays no part, so a merge can undo a change made in the live vault. Another such case: older
  versions, which record nothing, changed it there and back in the vault and once in the copy. With a record, the side with more changes wins,
  and between equal numbers the device id decides, not the time. The outcome of a merge names every setting of
  the live vault that changed (card number hints, browser access), so the user can check it.
* *Decided (2026-12-15):* *Keep this version* (9.2) keeps the attachments of both versions on the
  entry (a copy's list does not show which shared attachment the losing version had dropped),
  and refuses with "too many attachments" if they are more than 10 together.
11. **Re-key across devices:** is the confirmation step of 7.2 (step 5) and the user's choice
    between concurrent epochs (7.3) acceptable, or should a re-key on a synced vault first require
    every other device to be removed (simpler, and the devices join again afterwards)?
12. **Sync index:** a sealed application file beside the configuration (5.5), or accept the
    fallback for tombstones of older versions and do without it?
13. **High-water file on Linux:** accept that Linux backup tools may restore it (10), or keep it
    somewhere backups usually skip (`$XDG_RUNTIME_DIR` is not persistent; the kernel keyring is
    not either), at the price of a new device id after every reboot?
14. **Heartbeat interval:** daily while unlocked, or more often (each heartbeat is a full upload of
    the snapshot)?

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
