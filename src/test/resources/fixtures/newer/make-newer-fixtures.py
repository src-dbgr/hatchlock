#!/usr/bin/env python3
"""Writes the stand-ins for vaults of a format newer than this version: format8.db and format9.db.

Formats 8 and 9 do not exist. These files have the table layout of format 6 (the first four
tables of format 7, docs/vault-format-7.md) and `PRAGMA user_version` 8 or 9, filled with fixed pseudo-random
bytes: they are not real vaults and open with no passphrase. They are what a newer Hatchlock
leaves behind as far as this version can tell, which is all the TOO_NEW tests need: the
version is read, nothing else. (Before format 6 existed, this script wrote stand-ins for 6
and 7, and before format 7 existed for 7 and 8; the real format 7 fixture is ../format7/.)

Run from anywhere: python3 make-newer-fixtures.py   (writes next to this script, replacing
the files). The output is deterministic apart from SQLite's own header fields.
"""
import hashlib
import os
import sqlite3


def blob(label, length):
    out = b""
    counter = 0
    while len(out) < length:
        out += hashlib.sha512(f"{label}/{counter}".encode()).digest()
        counter += 1
    return out[:length]


def make(path, version):
    if os.path.exists(path):
        os.remove(path)
    db = sqlite3.connect(path)
    db.execute("PRAGMA journal_mode = DELETE")
    db.executescript("""
        CREATE TABLE vault (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            token_salt BLOB NOT NULL,
            kdf_memory_kib INTEGER NOT NULL,
            kdf_iterations INTEGER NOT NULL,
            kdf_parallelism INTEGER NOT NULL,
            keyring_record BLOB NOT NULL,
            state_record BLOB NOT NULL,
            manifest_record BLOB NOT NULL,
            created TEXT NOT NULL);
        CREATE TABLE slots (
            id BLOB PRIMARY KEY,
            kind INTEGER NOT NULL,
            params BLOB NOT NULL,
            wrapped BLOB NOT NULL,
            meta BLOB NOT NULL);
        CREATE TABLE entries (id TEXT PRIMARY KEY, record BLOB NOT NULL);
        CREATE TABLE secrets (id TEXT PRIMARY KEY, record BLOB NOT NULL);
    """)
    db.execute("INSERT INTO vault VALUES (1, ?, 1048576, 2, 4, ?, ?, ?, '2027-01-15T10:00:00Z')",
               (blob("token salt", 32), blob("keyring", 120), blob("state", 160), blob("manifest", 180)))
    for kind, name in ((1, "master"), (3, "recovery")):
        db.execute("INSERT INTO slots VALUES (?, ?, ?, ?, ?)",
                   (blob(f"slot id {name}", 16), kind, blob(f"params {name}", 48), blob(f"wrapped {name}", 160),
                    blob(f"meta {name}", 120)))
    db.execute("INSERT INTO entries VALUES ('0b0e7a5c-6f1e-4a8e-9c1b-3f6d2b8e4a11', ?)", (blob("entry", 300),))
    db.execute(f"PRAGMA user_version = {int(version)}")
    db.commit()
    db.close()


here = os.path.dirname(os.path.abspath(__file__))
make(os.path.join(here, "format8.db"), 8)
make(os.path.join(here, "format9.db"), 9)
