package com.sam.key.vault;

import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Map;
import java.util.SortedMap;
import java.util.TreeMap;

import static java.nio.charset.StandardCharsets.US_ASCII;

/**
 * Plaintext of the authenticated vault manifest, which binds the exact set of entry
 * records to a write generation:
 * <pre>
 *   manifest = generation (uint64) || count (uint32) || entriesDigest (64 bytes)
 *   entriesDigest = SHA-512( for each entry, sorted by id: id (36 ASCII bytes) || SHA-512(record) )
 * </pre>
 * It is sealed with {@link RecordCipher} under the vault key with aad {@code "vault-manifest"}.
 * The per-entry list is hashed instead of stored so that the manifest has a fixed size and
 * does not limit the number of entries (RecordCipher accepts at most 16 320 bytes); since
 * the verifier recomputes the list from the database rows, comparing the digests is as strong
 * as comparing the lists (collision resistance of SHA-512).
 */
final class Manifest {

    static final byte[] AAD = "vault-manifest".getBytes(US_ASCII);
    static final int LENGTH = 8 + 4 + 64;

    private final long generation;
    /** SHA-512 of each record, by id; sorted by id */
    private final SortedMap<String, byte[]> recordHashes;

    private Manifest(long generation, SortedMap<String, byte[]> recordHashes) {
        this.generation = generation;
        this.recordHashes = recordHashes;
    }

    static Manifest empty() {
        return new Manifest(0, new TreeMap<>());
    }

    /** The manifest describing the given rows, with the given generation. */
    static Manifest of(long generation, Map<String, byte[]> records) {
        SortedMap<String, byte[]> hashes = new TreeMap<>();
        records.forEach((id, record) -> hashes.put(id, sha512(record)));
        return new Manifest(generation, hashes);
    }

    long generation() {
        return generation;
    }

    /** The successor after inserting or replacing one record. */
    Manifest with(String id, byte[] record) {
        SortedMap<String, byte[]> hashes = new TreeMap<>(recordHashes);
        hashes.put(id, sha512(record));
        return new Manifest(Math.addExact(generation, 1), hashes);
    }

    /** The successor after deleting one record. */
    Manifest without(String id) {
        SortedMap<String, byte[]> hashes = new TreeMap<>(recordHashes);
        hashes.remove(id);
        return new Manifest(Math.addExact(generation, 1), hashes);
    }

    byte[] encode() {
        return ByteBuffer.allocate(LENGTH)
                .putLong(generation)
                .putInt(recordHashes.size())
                .put(entriesDigest())
                .array();
    }

    /**
     * Checks that the decrypted manifest describes exactly this manifest's rows.
     *
     * @return the stored generation
     * @throws VaultCorruptedException if entries were added, removed, replaced or rolled back
     */
    long verify(byte[] storedPlaintext) {
        if (storedPlaintext.length != LENGTH) {
            throw new VaultCorruptedException("The vault manifest is malformed");
        }
        ByteBuffer stored = ByteBuffer.wrap(storedPlaintext);
        long storedGeneration = stored.getLong();
        int storedCount = stored.getInt();
        byte[] storedDigest = new byte[64];
        stored.get(storedDigest);
        if (storedGeneration < 0 || storedCount != recordHashes.size()
                || !MessageDigest.isEqual(storedDigest, entriesDigest())) {
            throw new VaultCorruptedException(
                    "The entries do not match the vault manifest: records were added, removed or rolled back");
        }
        return storedGeneration;
    }

    Manifest withGeneration(long newGeneration) {
        return new Manifest(newGeneration, recordHashes);
    }

    private byte[] entriesDigest() {
        MessageDigest digest = newSha512();
        for (Map.Entry<String, byte[]> entry : recordHashes.entrySet()) {
            digest.update(entry.getKey().getBytes(US_ASCII));
            digest.update(entry.getValue());
        }
        return digest.digest();
    }

    static byte[] sha512(byte[] data) {
        return newSha512().digest(data);
    }

    private static MessageDigest newSha512() {
        try {
            return MessageDigest.getInstance("SHA-512");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-512 is not available", e);
        }
    }
}
