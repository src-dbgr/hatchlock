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
 * Format 7 (docs/vault-format-7.md, section 18), 96 bytes:
 * <pre>
 *   manifest = generation (uint64) || counts of entries, secrets, slots, tombstones, attachments, chunks (uint32 each)
 *              || digest (64)
 *   digest   = SHA-512( "seed-perm-pw-mgr/v1/vault/manifest-7"
 *                       || SHA-512(token salt (32) || m (4) || t (1) || p (1))
 *                       || SHA-512(keyring record)
 *                       || SHA-512(state record)
 *                       || for each slot, sorted by id (bytes):  id (16) || kind (1) || SHA-512(params)
 *                                                                || SHA-512(wrapped) || SHA-512(meta)
 *                       || for each entry, sorted by id:  id (36 ASCII bytes) || SHA-512(entry record)
 *                       || for each secret, sorted by id: id (36 ASCII bytes) || SHA-512(secret record)
 *                       || for each tombstone, sorted by id:  id (36) || SHA-512(tombstone record)
 *                       || for each attachment, sorted by id: id (36) || SHA-512(header record)
 *                       || for each chunk, sorted by id:      id (41) )
 * </pre>
 * It is sealed with {@link RecordCipher} under the record key with aad {@code "vault-manifest"}.
 * The per-record lists are hashed instead of stored so that the manifest has a fixed size and
 * does not limit the number of entries (RecordCipher accepts at most 16 320 bytes); since
 * the verifier recomputes the lists from the database rows, comparing the digests is as strong
 * as comparing the lists (collision resistance of SHA-512). All parts have a fixed length and
 * the counts are stored, so the digest input is unambiguous.
 * <p>
 * Instances are immutable; the {@code with...} methods keep the generation, {@link #next()}
 * increments it once per write transaction.
 */
final class Manifest {

    static final byte[] AAD = "vault-manifest".getBytes(US_ASCII);
    /** Length of the manifest: generation, six counts, digest. */
    static final int LENGTH_7 = 8 + 6 * 4 + 64;
    /** Label of the digest; never change. */
    static final byte[] LABEL_7 = "seed-perm-pw-mgr/v1/vault/manifest-7".getBytes(US_ASCII);

    private final long generation;
    /** SHA-512 of token salt and token parameters */
    private final byte[] headerDigest;
    private final byte[] keyringHash;
    private final byte[] stateHash;
    /** id || kind || hashes of each slot, by hex id (hex sorts like the bytes) */
    private final SortedMap<String, byte[]> slotDigests;
    /** SHA-512 of each record, by id; sorted by id */
    private final SortedMap<String, byte[]> entryHashes;
    private final SortedMap<String, byte[]> secretHashes;
    /** SHA-512 of each tombstone and attachment header, by id; the chunk ids */
    private final SortedMap<String, byte[]> tombstoneHashes;
    private final SortedMap<String, byte[]> attachmentHashes;
    private final SortedSet<String> chunkIds;

    private Manifest(long generation, byte[] headerDigest, byte[] keyringHash, byte[] stateHash,
                     SortedMap<String, byte[]> slotDigests, SortedMap<String, byte[]> entryHashes,
                     SortedMap<String, byte[]> secretHashes, SortedMap<String, byte[]> tombstoneHashes,
                     SortedMap<String, byte[]> attachmentHashes, SortedSet<String> chunkIds) {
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
     * The generation and the six counts of a manifest plaintext (18.1), read before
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
     * The manifest describing the given rows (docs/vault-format-7.md, 18.1).
     *
     * @throws VaultCorruptedException if two slots have the same id
     */
    static Manifest of7(long generation, byte[] tokenHeaderDigest, byte[] keyringRecord, byte[] stateRecord,
                        Collection<Slot> slots, Map<String, byte[]> entryRecords, Map<String, byte[]> secretRecords,
                        Map<String, byte[]> tombstoneRecords, Map<String, byte[]> attachmentRecords,
                        Collection<String> chunkIds) {
        SortedMap<String, byte[]> digests = new TreeMap<>();
        for (Slot slot : slots) {
            if (digests.put(slot.idHex(), slotDigest(slot)) != null) {
                throw new VaultCorruptedException("The vault has two slots with the same id");
            }
        }
        return new Manifest(generation, tokenHeaderDigest.clone(), sha512(keyringRecord), sha512(stateRecord), digests,
                hashes(entryRecords), hashes(secretRecords), hashes(tombstoneRecords), hashes(attachmentRecords),
                new TreeSet<>(chunkIds));
    }

    /** SHA-512(token salt (32) || m (4) || t (1) || p (1)): the plain columns that the manifest covers. */
    static byte[] tokenHeaderDigest(byte[] tokenSalt, KdfParameters kdf) {
        return sha512(ByteBuffer.allocate(tokenSalt.length + 6).put(tokenSalt).putInt(kdf.memoryKiB())
                .put((byte) kdf.iterations()).put((byte) kdf.parallelism()).array());
    }

    /** id (16) || kind (1) || SHA-512(params) || SHA-512(wrapped) || SHA-512(meta) */
    static byte[] slotDigest(Slot slot) {
        return ByteBuffer.allocate(Slot.ID_LENGTH + 1 + 3 * 64).put(slot.id()).put((byte) slot.kind())
                .put(sha512(slot.params())).put(sha512(slot.wrapped())).put(sha512(slot.meta())).array();
    }

    long generation() {
        return generation;
    }

    private Manifest copy(long newGeneration, byte[] newHeader, byte[] newKeyring, byte[] newState,
                          SortedMap<String, byte[]> slots, SortedMap<String, byte[]> entries,
                          SortedMap<String, byte[]> secrets) {
        return new Manifest(newGeneration, newHeader, newKeyring, newState, slots, entries, secrets,
                tombstoneHashes, attachmentHashes, chunkIds);
    }

    private Manifest copy7(SortedMap<String, byte[]> tombstones, SortedMap<String, byte[]> attachments,
                           SortedSet<String> chunks) {
        return new Manifest(generation, headerDigest, keyringHash, stateHash, slotDigests, entryHashes,
                secretHashes, tombstones, attachments, chunks);
    }

    /** A tombstone added. */
    Manifest withTombstone(String id, byte[] record) {
        SortedMap<String, byte[]> hashes = new TreeMap<>(tombstoneHashes);
        hashes.put(id, sha512(record));
        return copy7(hashes, attachmentHashes, chunkIds);
    }

    /** An attachment header added. */
    Manifest withAttachment(String id, byte[] record) {
        SortedMap<String, byte[]> hashes = new TreeMap<>(attachmentHashes);
        hashes.put(id, sha512(record));
        return copy7(tombstoneHashes, hashes, chunkIds);
    }

    /** An attachment header removed. */
    Manifest withoutAttachment(String id) {
        SortedMap<String, byte[]> hashes = new TreeMap<>(attachmentHashes);
        hashes.remove(id);
        return copy7(tombstoneHashes, hashes, chunkIds);
    }

    /** A chunk added (covered by its id only). */
    Manifest withChunk(String id) {
        SortedSet<String> ids = new TreeSet<>(chunkIds);
        ids.add(id);
        return copy7(tombstoneHashes, attachmentHashes, ids);
    }

    /**
     * Chunks added, at once: the chunks of one attachment copy the set of chunk ids once, not once per chunk (with
     * thousands of chunks in a vault, a copy per chunk cost about 90 MiB per 32 MiB of attachments imported).
     */
    Manifest withChunks(java.util.Collection<String> added) {
        SortedSet<String> ids = new TreeSet<>(chunkIds);
        ids.addAll(added);
        return copy7(tombstoneHashes, attachmentHashes, ids);
    }

    /** A chunk removed. */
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

    /** A new state record. */
    Manifest withState(byte[] stateRecord) {
        return copy(generation, headerDigest, keyringHash, sha512(stateRecord), slotDigests, entryHashes, secretHashes);
    }

    /** A slot added (or replaced, same id). */
    Manifest withSlot(Slot slot) {
        SortedMap<String, byte[]> digests = new TreeMap<>(slotDigests);
        digests.put(slot.idHex(), slotDigest(slot));
        return copy(generation, headerDigest, keyringHash, stateHash, digests, entryHashes, secretHashes);
    }

    /** A slot removed. */
    Manifest withoutSlot(String idHex) {
        SortedMap<String, byte[]> digests = new TreeMap<>(slotDigests);
        digests.remove(idHex);
        return copy(generation, headerDigest, keyringHash, stateHash, digests, entryHashes, secretHashes);
    }

    byte[] encode() {
        return ByteBuffer.allocate(LENGTH_7)
                .putLong(generation)
                .putInt(entryHashes.size())
                .putInt(secretHashes.size())
                .putInt(slotDigests.size())
                .putInt(tombstoneHashes.size()).putInt(attachmentHashes.size()).putInt(chunkIds.size())
                .put(digest()).array();
    }

    /**
     * Checks that the decrypted manifest describes exactly this manifest's rows and header.
     *
     * @return the stored generation
     * @throws VaultCorruptedException if records were added, removed, replaced or rolled back,
     *                                 or the header was changed
     */
    long verify(byte[] storedPlaintext) {
        if (storedPlaintext.length != LENGTH_7) {
            throw new VaultCorruptedException("The vault manifest is malformed");
        }
        ByteBuffer stored = ByteBuffer.wrap(storedPlaintext);
        long storedGeneration = stored.getLong();
        int storedEntries = stored.getInt();
        int storedSecrets = stored.getInt();
        int storedSlots = stored.getInt();
        boolean countsMatch = storedEntries == entryHashes.size() && storedSecrets == secretHashes.size()
                && storedSlots == slotDigests.size();
        countsMatch &= stored.getInt() == tombstoneHashes.size();
        countsMatch &= stored.getInt() == attachmentHashes.size();
        countsMatch &= stored.getInt() == chunkIds.size();
        byte[] storedDigest = new byte[64];
        stored.get(storedDigest);
        if (storedGeneration < 0 || !countsMatch || !MessageDigest.isEqual(storedDigest, digest())) {
            throw new VaultCorruptedException(
                    "The vault does not match its manifest: records were added, removed or rolled back");
        }
        return storedGeneration;
    }

    private byte[] digest() {
        MessageDigest digest = newSha512();
        digest.update(LABEL_7);
        digest.update(headerDigest);
        digest.update(keyringHash);
        digest.update(stateHash);
        slotDigests.values().forEach(digest::update);
        update(digest, entryHashes);
        update(digest, secretHashes);
        update(digest, tombstoneHashes);
        update(digest, attachmentHashes);
        chunkIds.forEach(id -> digest.update(id.getBytes(US_ASCII)));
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
