package app.hatchlock.vault;

import app.hatchlock.crypto.KdfParameters;

import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Collection;
import java.util.Map;
import java.util.SortedMap;
import java.util.SortedSet;
import java.util.TreeMap;
import java.util.TreeSet;

import static java.nio.charset.StandardCharsets.US_ASCII;

/**
 * Plaintext of the authenticated vault manifest, which binds the exact set of records and the
 * public vault header to a write generation.
 * <p>
 * <b>Format 5</b> (also read for format 4):
 * <pre>
 *   manifest = generation (uint64) || entry count (uint32) || secret count (uint32) || digest (64 bytes)
 *   digest   = SHA-512( "seed-perm-pw-mgr/v1/vault/manifest"
 *                       || headerDigest                                (kek salt, KDF parameters, token salt,
 *                                                                       wrapped data key, key file id)
 *                       || SHA-512(keyring record)
 *                       || for each entry, sorted by id:  id (36 ASCII bytes) || SHA-512(entry record)
 *                       || for each secret, sorted by id: id (36 ASCII bytes) || SHA-512(secret record) )
 * </pre>
 * <b>Format 6</b> (docs/vault-format-6.md, section 13), over every record of the file:
 * <pre>
 *   manifest = generation (uint64) || entry count (uint32) || secret count (uint32) || slot count (uint32) || digest (64)
 *   digest   = SHA-512( "seed-perm-pw-mgr/v1/vault/manifest-slots"
 *                       || SHA-512(token salt (32) || m (4) || t (1) || p (1))
 *                       || SHA-512(keyring record)
 *                       || SHA-512(state record)
 *                       || for each slot, sorted by id (bytes):  id (16) || kind (1) || SHA-512(params)
 *                                                                || SHA-512(wrapped) || SHA-512(meta)
 *                       || for each entry, sorted by id:  id (36 ASCII bytes) || SHA-512(entry record)
 *                       || for each secret, sorted by id: id (36 ASCII bytes) || SHA-512(secret record) )
 * </pre>
 * <b>Format 7</b> (docs/vault-format-7.md, section 18), 96 bytes:
 * <pre>
 *   manifest = generation (uint64) || counts of entries, secrets, slots, tombstones, attachments, chunks (uint32 each)
 *              || digest (64)
 *   digest   = SHA-512( "seed-perm-pw-mgr/v1/vault/manifest-7"
 *                       || the parts of format 6 (token header, keyring, state, slots, entries, secrets)
 *                       || for each tombstone, sorted by id:  id (36) || SHA-512(tombstone record)
 *                       || for each attachment, sorted by id: id (36) || SHA-512(header record)
 *                       || for each chunk, sorted by id:      id (41) )
 * </pre>
 * All of them are sealed with {@link RecordCipher} under the record key with aad {@code "vault-manifest"}.
 * The per-record lists are hashed instead of stored so that the manifest has a fixed size and
 * does not limit the number of entries (RecordCipher accepts at most 16 320 bytes); since
 * the verifier recomputes the lists from the database rows, comparing the digests is as strong
 * as comparing the lists (collision resistance of SHA-512). All parts have a fixed length and
 * the counts are stored, so the digest input is unambiguous.
 * <p>
 * Instances are immutable; the {@code with...} methods keep the generation, {@link #next()}
 * increments it once per write transaction.
 * <p>
 * {@link #verifyLegacy} checks the manifest of vault versions 2 and 3 (generation, entry count
 * and a digest of the entries only), used once during the migration.
 */
final class Manifest {

    static final byte[] AAD = "vault-manifest".getBytes(US_ASCII);
    static final int LENGTH = 8 + 4 + 4 + 64;
    /** Length of a format 6 manifest: with the slot count. */
    static final int SLOTS_LENGTH = 8 + 4 + 4 + 4 + 64;
    /** Length of a format 7 manifest: six counts. */
    static final int LENGTH_7 = 8 + 6 * 4 + 64;
    static final int LEGACY_LENGTH = 8 + 4 + 64;
    // format identifier from the original name; never change
    private static final byte[] LABEL = "seed-perm-pw-mgr/v1/vault/manifest".getBytes(US_ASCII);
    /** Label of the format 6 digest, whose input differs from format 5; never change. */
    static final byte[] SLOTS_LABEL = "seed-perm-pw-mgr/v1/vault/manifest-slots".getBytes(US_ASCII);
    /** Label of the format 7 digest; never change. */
    static final byte[] LABEL_7 = "seed-perm-pw-mgr/v1/vault/manifest-7".getBytes(US_ASCII);

    /** 5 (also for format 4), 6 or 7 */
    private final int format;
    private final long generation;
    /** format 5: the header digest; format 6: SHA-512 of token salt and token parameters */
    private final byte[] headerDigest;
    private final byte[] keyringHash;
    /** format 6 only, else null */
    private final byte[] stateHash;
    /** format 6 only: id || kind || hashes of each slot, by hex id (hex sorts like the bytes); else null */
    private final SortedMap<String, byte[]> slotDigests;
    /** SHA-512 of each record, by id; sorted by id */
    private final SortedMap<String, byte[]> entryHashes;
    private final SortedMap<String, byte[]> secretHashes;
    /** format 7 only (else empty): SHA-512 of each tombstone and attachment header, by id; the chunk ids */
    private final SortedMap<String, byte[]> tombstoneHashes;
    private final SortedMap<String, byte[]> attachmentHashes;
    private final SortedSet<String> chunkIds;

    private Manifest(int format, long generation, byte[] headerDigest, byte[] keyringHash, byte[] stateHash,
                     SortedMap<String, byte[]> slotDigests, SortedMap<String, byte[]> entryHashes,
                     SortedMap<String, byte[]> secretHashes) {
        this(format, generation, headerDigest, keyringHash, stateHash, slotDigests, entryHashes, secretHashes,
                new TreeMap<>(), new TreeMap<>(), new TreeSet<>());
    }

    private Manifest(int format, long generation, byte[] headerDigest, byte[] keyringHash, byte[] stateHash,
                     SortedMap<String, byte[]> slotDigests, SortedMap<String, byte[]> entryHashes,
                     SortedMap<String, byte[]> secretHashes, SortedMap<String, byte[]> tombstoneHashes,
                     SortedMap<String, byte[]> attachmentHashes, SortedSet<String> chunkIds) {
        this.format = format;
        this.generation = generation;
        this.headerDigest = headerDigest;
        this.keyringHash = keyringHash;
        this.stateHash = stateHash;
        this.slotDigests = slotDigests;
        this.entryHashes = entryHashes;
        this.secretHashes = secretHashes;
        this.tombstoneHashes = tombstoneHashes;
        this.attachmentHashes = attachmentHashes;
        this.chunkIds = chunkIds;
    }

    /**
     * The generation and the six counts of a format 7 manifest plaintext (18.1), read before
     * anything else of the vault (18.2, step 0). Counts are unsigned.
     */
    record Counts(long generation, long entries, long secrets, long slots, long tombstones, long attachments,
                  long chunks) {
    }

    /**
     * @throws VaultCorruptedException if the plaintext does not have 96 bytes or the generation is negative
     */
    static Counts counts7(byte[] plaintext) {
        if (plaintext.length != LENGTH_7) {
            throw new VaultCorruptedException("The vault manifest is malformed");
        }
        ByteBuffer in = ByteBuffer.wrap(plaintext);
        long generation = in.getLong();
        if (generation < 0) {
            throw new VaultCorruptedException("The vault manifest is malformed");
        }
        return new Counts(generation, Integer.toUnsignedLong(in.getInt()), Integer.toUnsignedLong(in.getInt()),
                Integer.toUnsignedLong(in.getInt()), Integer.toUnsignedLong(in.getInt()),
                Integer.toUnsignedLong(in.getInt()), Integer.toUnsignedLong(in.getInt()));
    }

    /**
     * The format 7 manifest describing the given rows (docs/vault-format-7.md, 18.1).
     *
     * @throws VaultCorruptedException if two slots have the same id
     */
    static Manifest of7(long generation, byte[] tokenHeaderDigest, byte[] keyringRecord, byte[] stateRecord,
                        Collection<Slot> slots, Map<String, byte[]> entryRecords, Map<String, byte[]> secretRecords,
                        Map<String, byte[]> tombstoneRecords, Map<String, byte[]> attachmentRecords,
                        Collection<String> chunkIds) {
        Manifest six = ofSlots(generation, tokenHeaderDigest, keyringRecord, stateRecord, slots, entryRecords,
                secretRecords);
        return new Manifest(7, generation, six.headerDigest, six.keyringHash, six.stateHash, six.slotDigests,
                six.entryHashes, six.secretHashes, hashes(tombstoneRecords), hashes(attachmentRecords),
                new TreeSet<>(chunkIds));
    }

    /** The format 5 manifest describing the given rows, with the given generation. */
    static Manifest of(long generation, byte[] headerDigest, byte[] keyringRecord,
                       Map<String, byte[]> entryRecords, Map<String, byte[]> secretRecords) {
        return new Manifest(5, generation, headerDigest.clone(), sha512(keyringRecord), null, null,
                hashes(entryRecords), hashes(secretRecords));
    }

    /**
     * The format 6 manifest describing the given rows, with the given generation.
     *
     * @throws VaultCorruptedException if two slots have the same id
     */
    static Manifest ofSlots(long generation, byte[] tokenHeaderDigest, byte[] keyringRecord, byte[] stateRecord,
                            Collection<Slot> slots, Map<String, byte[]> entryRecords, Map<String, byte[]> secretRecords) {
        SortedMap<String, byte[]> digests = new TreeMap<>();
        for (Slot slot : slots) {
            if (digests.put(slot.idHex(), slotDigest(slot)) != null) {
                throw new VaultCorruptedException("The vault has two slots with the same id");
            }
        }
        return new Manifest(6, generation, tokenHeaderDigest.clone(), sha512(keyringRecord), sha512(stateRecord), digests,
                hashes(entryRecords), hashes(secretRecords));
    }

    /** SHA-512(token salt (32) || m (4) || t (1) || p (1)): the plain columns of format 6 that the manifest covers. */
    static byte[] tokenHeaderDigest(byte[] tokenSalt, KdfParameters kdf) {
        return sha512(ByteBuffer.allocate(tokenSalt.length + 6).put(tokenSalt).putInt(kdf.memoryKiB())
                .put((byte) kdf.iterations()).put((byte) kdf.parallelism()).array());
    }

    /** id (16) || kind (1) || SHA-512(params) || SHA-512(wrapped) || SHA-512(meta) */
    static byte[] slotDigest(Slot slot) {
        return ByteBuffer.allocate(Slot.ID_LENGTH + 1 + 3 * 64).put(slot.id()).put((byte) slot.kind())
                .put(sha512(slot.params())).put(sha512(slot.wrapped())).put(sha512(slot.meta())).array();
    }

    int format() {
        return format;
    }

    long generation() {
        return generation;
    }

    private Manifest copy(long newGeneration, byte[] newHeader, byte[] newKeyring, byte[] newState,
                          SortedMap<String, byte[]> slots, SortedMap<String, byte[]> entries,
                          SortedMap<String, byte[]> secrets) {
        return new Manifest(format, newGeneration, newHeader, newKeyring, newState, slots, entries, secrets,
                tombstoneHashes, attachmentHashes, chunkIds);
    }

    private Manifest copy7(SortedMap<String, byte[]> tombstones, SortedMap<String, byte[]> attachments,
                           SortedSet<String> chunks) {
        requireFormat(7);
        return new Manifest(format, generation, headerDigest, keyringHash, stateHash, slotDigests, entryHashes,
                secretHashes, tombstones, attachments, chunks);
    }

    /** Format 7 only: a tombstone added. */
    Manifest withTombstone(String id, byte[] record) {
        SortedMap<String, byte[]> hashes = new TreeMap<>(tombstoneHashes);
        hashes.put(id, sha512(record));
        return copy7(hashes, attachmentHashes, chunkIds);
    }

    /** Format 7 only: an attachment header added. */
    Manifest withAttachment(String id, byte[] record) {
        SortedMap<String, byte[]> hashes = new TreeMap<>(attachmentHashes);
        hashes.put(id, sha512(record));
        return copy7(tombstoneHashes, hashes, chunkIds);
    }

    /** Format 7 only: an attachment header removed. */
    Manifest withoutAttachment(String id) {
        SortedMap<String, byte[]> hashes = new TreeMap<>(attachmentHashes);
        hashes.remove(id);
        return copy7(tombstoneHashes, hashes, chunkIds);
    }

    /** Format 7 only: a chunk added (covered by its id only). */
    Manifest withChunk(String id) {
        SortedSet<String> ids = new TreeSet<>(chunkIds);
        ids.add(id);
        return copy7(tombstoneHashes, attachmentHashes, ids);
    }

    /** Format 7 only: a chunk removed. */
    Manifest withoutChunk(String id) {
        SortedSet<String> ids = new TreeSet<>(chunkIds);
        ids.remove(id);
        return copy7(tombstoneHashes, attachmentHashes, ids);
    }

    /** The same content with the next generation: once per write. */
    Manifest next() {
        return copy(Math.addExact(generation, 1), headerDigest, keyringHash, stateHash, slotDigests, entryHashes,
                secretHashes);
    }

    Manifest withGeneration(long newGeneration) {
        return copy(newGeneration, headerDigest, keyringHash, stateHash, slotDigests, entryHashes, secretHashes);
    }

    Manifest withEntry(String id, byte[] record) {
        SortedMap<String, byte[]> hashes = new TreeMap<>(entryHashes);
        hashes.put(id, sha512(record));
        return copy(generation, headerDigest, keyringHash, stateHash, slotDigests, hashes, secretHashes);
    }

    Manifest withoutEntry(String id) {
        SortedMap<String, byte[]> hashes = new TreeMap<>(entryHashes);
        hashes.remove(id);
        return copy(generation, headerDigest, keyringHash, stateHash, slotDigests, hashes, secretHashes);
    }

    Manifest withSecret(String id, byte[] record) {
        SortedMap<String, byte[]> hashes = new TreeMap<>(secretHashes);
        hashes.put(id, sha512(record));
        return copy(generation, headerDigest, keyringHash, stateHash, slotDigests, entryHashes, hashes);
    }

    Manifest withoutSecret(String id) {
        SortedMap<String, byte[]> hashes = new TreeMap<>(secretHashes);
        hashes.remove(id);
        return copy(generation, headerDigest, keyringHash, stateHash, slotDigests, entryHashes, hashes);
    }

    /**
     * Several entry and secret records at once, each map copied once: a record is added or replaced, a
     * null value removes it. The same as {@link #withEntry}, {@link #withoutEntry}, {@link #withSecret} and
     * {@link #withoutSecret} in a row, without a copy of the maps per record.
     */
    Manifest withRecords(java.util.Map<String, byte[]> entries, java.util.Map<String, byte[]> secrets) {
        SortedMap<String, byte[]> entryCopy = entries.isEmpty() ? entryHashes : new TreeMap<>(entryHashes);
        entries.forEach((id, record) -> {
            if (record == null) {
                entryCopy.remove(id);
            } else {
                entryCopy.put(id, sha512(record));
            }
        });
        SortedMap<String, byte[]> secretCopy = secrets.isEmpty() ? secretHashes : new TreeMap<>(secretHashes);
        secrets.forEach((id, record) -> {
            if (record == null) {
                secretCopy.remove(id);
            } else {
                secretCopy.put(id, sha512(record));
            }
        });
        return copy(generation, headerDigest, keyringHash, stateHash, slotDigests, entryCopy, secretCopy);
    }

    Manifest withKeyring(byte[] keyringRecord) {
        return copy(generation, headerDigest, sha512(keyringRecord), stateHash, slotDigests, entryHashes, secretHashes);
    }

    /** Format 5 only: a new header (kek salt, wrapped data key, key file id). */
    Manifest withHeader(byte[] newHeaderDigest) {
        requireFormat(5);
        return copy(generation, newHeaderDigest.clone(), keyringHash, stateHash, slotDigests, entryHashes, secretHashes);
    }

    /** Formats 6 and 7: a new state record. */
    Manifest withState(byte[] stateRecord) {
        requireSlots();
        return copy(generation, headerDigest, keyringHash, sha512(stateRecord), slotDigests, entryHashes, secretHashes);
    }

    /** Formats 6 and 7: a slot added (or replaced, same id). */
    Manifest withSlot(Slot slot) {
        requireSlots();
        SortedMap<String, byte[]> digests = new TreeMap<>(slotDigests);
        digests.put(slot.idHex(), slotDigest(slot));
        return copy(generation, headerDigest, keyringHash, stateHash, digests, entryHashes, secretHashes);
    }

    /** Formats 6 and 7: a slot removed. */
    Manifest withoutSlot(String idHex) {
        requireSlots();
        SortedMap<String, byte[]> digests = new TreeMap<>(slotDigests);
        digests.remove(idHex);
        return copy(generation, headerDigest, keyringHash, stateHash, digests, entryHashes, secretHashes);
    }

    private void requireSlots() {
        if (format < 6) {
            throw new IllegalStateException("Not a manifest with slots");
        }
    }

    private void requireFormat(int expected) {
        if (format != expected) {
            throw new IllegalStateException("Not a format " + expected + " manifest");
        }
    }

    private int length() {
        return switch (format) {
            case 7 -> LENGTH_7;
            case 6 -> SLOTS_LENGTH;
            default -> LENGTH;
        };
    }

    byte[] encode() {
        ByteBuffer out = ByteBuffer.allocate(length())
                .putLong(generation)
                .putInt(entryHashes.size())
                .putInt(secretHashes.size());
        if (format >= 6) {
            out.putInt(slotDigests.size());
        }
        if (format == 7) {
            out.putInt(tombstoneHashes.size()).putInt(attachmentHashes.size()).putInt(chunkIds.size());
        }
        return out.put(digest()).array();
    }

    /**
     * Checks that the decrypted manifest describes exactly this manifest's rows and header.
     *
     * @return the stored generation
     * @throws VaultCorruptedException if records were added, removed, replaced or rolled back,
     *                                 or the header was changed
     */
    long verify(byte[] storedPlaintext) {
        if (storedPlaintext.length != length()) {
            throw new VaultCorruptedException("The vault manifest is malformed");
        }
        ByteBuffer stored = ByteBuffer.wrap(storedPlaintext);
        long storedGeneration = stored.getLong();
        int storedEntries = stored.getInt();
        int storedSecrets = stored.getInt();
        int storedSlots = format >= 6 ? stored.getInt() : 0;
        boolean countsMatch = storedEntries == entryHashes.size() && storedSecrets == secretHashes.size()
                && (format < 6 || storedSlots == slotDigests.size());
        if (format == 7) {
            countsMatch &= stored.getInt() == tombstoneHashes.size();
            countsMatch &= stored.getInt() == attachmentHashes.size();
            countsMatch &= stored.getInt() == chunkIds.size();
        }
        byte[] storedDigest = new byte[64];
        stored.get(storedDigest);
        if (storedGeneration < 0 || !countsMatch || !MessageDigest.isEqual(storedDigest, digest())) {
            throw new VaultCorruptedException(
                    "The vault does not match its manifest: records were added, removed or rolled back");
        }
        return storedGeneration;
    }

    /**
     * Verifies a manifest of vault versions 2 and 3:
     * {@code generation || count || SHA-512(sorted (id || SHA-512(record)))}.
     *
     * @return the stored generation
     */
    static long verifyLegacy(byte[] storedPlaintext, Map<String, byte[]> entryRecords) {
        if (storedPlaintext.length != LEGACY_LENGTH) {
            throw new VaultCorruptedException("The vault manifest is malformed");
        }
        SortedMap<String, byte[]> hashes = hashes(entryRecords);
        MessageDigest digest = newSha512();
        hashes.forEach((id, hash) -> {
            digest.update(id.getBytes(US_ASCII));
            digest.update(hash);
        });
        ByteBuffer stored = ByteBuffer.wrap(storedPlaintext);
        long storedGeneration = stored.getLong();
        int storedCount = stored.getInt();
        byte[] storedDigest = new byte[64];
        stored.get(storedDigest);
        if (storedGeneration < 0 || storedCount != hashes.size() || !MessageDigest.isEqual(storedDigest, digest.digest())) {
            throw new VaultCorruptedException(
                    "The entries do not match the vault manifest: records were added, removed or rolled back");
        }
        return storedGeneration;
    }

    private byte[] digest() {
        MessageDigest digest = newSha512();
        digest.update(switch (format) {
            case 7 -> LABEL_7;
            case 6 -> SLOTS_LABEL;
            default -> LABEL;
        });
        digest.update(headerDigest);
        digest.update(keyringHash);
        if (format >= 6) {
            digest.update(stateHash);
            slotDigests.values().forEach(digest::update);
        }
        update(digest, entryHashes);
        update(digest, secretHashes);
        if (format == 7) {
            update(digest, tombstoneHashes);
            update(digest, attachmentHashes);
            chunkIds.forEach(id -> digest.update(id.getBytes(US_ASCII)));
        }
        return digest.digest();
    }

    private static void update(MessageDigest digest, SortedMap<String, byte[]> hashes) {
        hashes.forEach((id, hash) -> {
            digest.update(id.getBytes(US_ASCII));
            digest.update(hash);
        });
    }

    private static SortedMap<String, byte[]> hashes(Map<String, byte[]> records) {
        SortedMap<String, byte[]> hashes = new TreeMap<>();
        records.forEach((id, record) -> hashes.put(id, sha512(record)));
        return hashes;
    }

    static byte[] sha512(byte[] data) {
        MessageDigest digest = SHA512.get(); // one instance per thread: a change hashes every record it writes
        digest.reset();
        return digest.digest(data);
    }

    private static final ThreadLocal<MessageDigest> SHA512 = ThreadLocal.withInitial(Manifest::newSha512);

    static MessageDigest newSha512() {
        try {
            return MessageDigest.getInstance("SHA-512");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-512 is not available", e);
        }
    }
}
