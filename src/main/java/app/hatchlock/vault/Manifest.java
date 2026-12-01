package app.hatchlock.vault;

import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Map;
import java.util.SortedMap;
import java.util.TreeMap;

import static java.nio.charset.StandardCharsets.US_ASCII;

/**
 * Plaintext of the authenticated vault manifest (format 4), which binds the exact set of
 * records and the public vault header to a write generation:
 * <pre>
 *   manifest = generation (uint64) || entry count (uint32) || secret count (uint32) || digest (64 bytes)
 *   digest   = SHA-512( "seed-perm-pw-mgr/v1/vault/manifest"
 *                       || headerDigest                                (kek salt, KDF parameters, token salt,
 *                                                                       wrapped data key, key file id)
 *                       || SHA-512(keyring record)
 *                       || for each entry, sorted by id:  id (36 ASCII bytes) || SHA-512(entry record)
 *                       || for each secret, sorted by id: id (36 ASCII bytes) || SHA-512(secret record) )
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
 * <p>
 * {@link #verifyLegacy} checks the manifest of vault versions 2 and 3 (generation, entry count
 * and a digest of the entries only), used once during the migration.
 */
final class Manifest {

    static final byte[] AAD = "vault-manifest".getBytes(US_ASCII);
    static final int LENGTH = 8 + 4 + 4 + 64;
    static final int LEGACY_LENGTH = 8 + 4 + 64;
    // format identifier from the original name; never change
    private static final byte[] LABEL = "seed-perm-pw-mgr/v1/vault/manifest".getBytes(US_ASCII);

    private final long generation;
    private final byte[] headerDigest;
    private final byte[] keyringHash;
    /** SHA-512 of each record, by id; sorted by id */
    private final SortedMap<String, byte[]> entryHashes;
    private final SortedMap<String, byte[]> secretHashes;

    private Manifest(long generation, byte[] headerDigest, byte[] keyringHash,
                     SortedMap<String, byte[]> entryHashes, SortedMap<String, byte[]> secretHashes) {
        this.generation = generation;
        this.headerDigest = headerDigest;
        this.keyringHash = keyringHash;
        this.entryHashes = entryHashes;
        this.secretHashes = secretHashes;
    }

    /** The manifest describing the given rows, with the given generation. */
    static Manifest of(long generation, byte[] headerDigest, byte[] keyringRecord,
                       Map<String, byte[]> entryRecords, Map<String, byte[]> secretRecords) {
        return new Manifest(generation, headerDigest.clone(), sha512(keyringRecord), hashes(entryRecords), hashes(secretRecords));
    }

    long generation() {
        return generation;
    }

    /** The same content with the next generation: once per write. */
    Manifest next() {
        return new Manifest(Math.addExact(generation, 1), headerDigest, keyringHash, entryHashes, secretHashes);
    }

    Manifest withGeneration(long newGeneration) {
        return new Manifest(newGeneration, headerDigest, keyringHash, entryHashes, secretHashes);
    }

    Manifest withEntry(String id, byte[] record) {
        SortedMap<String, byte[]> hashes = new TreeMap<>(entryHashes);
        hashes.put(id, sha512(record));
        return new Manifest(generation, headerDigest, keyringHash, hashes, secretHashes);
    }

    Manifest withoutEntry(String id) {
        SortedMap<String, byte[]> hashes = new TreeMap<>(entryHashes);
        hashes.remove(id);
        return new Manifest(generation, headerDigest, keyringHash, hashes, secretHashes);
    }

    Manifest withSecret(String id, byte[] record) {
        SortedMap<String, byte[]> hashes = new TreeMap<>(secretHashes);
        hashes.put(id, sha512(record));
        return new Manifest(generation, headerDigest, keyringHash, entryHashes, hashes);
    }

    Manifest withoutSecret(String id) {
        SortedMap<String, byte[]> hashes = new TreeMap<>(secretHashes);
        hashes.remove(id);
        return new Manifest(generation, headerDigest, keyringHash, entryHashes, hashes);
    }

    Manifest withKeyring(byte[] keyringRecord) {
        return new Manifest(generation, headerDigest, sha512(keyringRecord), entryHashes, secretHashes);
    }

    Manifest withHeader(byte[] newHeaderDigest) {
        return new Manifest(generation, newHeaderDigest.clone(), keyringHash, entryHashes, secretHashes);
    }

    byte[] encode() {
        return ByteBuffer.allocate(LENGTH)
                .putLong(generation)
                .putInt(entryHashes.size())
                .putInt(secretHashes.size())
                .put(digest())
                .array();
    }

    /**
     * Checks that the decrypted manifest describes exactly this manifest's rows and header.
     *
     * @return the stored generation
     * @throws VaultCorruptedException if records were added, removed, replaced or rolled back,
     *                                 or the header was changed
     */
    long verify(byte[] storedPlaintext) {
        if (storedPlaintext.length != LENGTH) {
            throw new VaultCorruptedException("The vault manifest is malformed");
        }
        ByteBuffer stored = ByteBuffer.wrap(storedPlaintext);
        long storedGeneration = stored.getLong();
        int storedEntries = stored.getInt();
        int storedSecrets = stored.getInt();
        byte[] storedDigest = new byte[64];
        stored.get(storedDigest);
        if (storedGeneration < 0 || storedEntries != entryHashes.size() || storedSecrets != secretHashes.size()
                || !MessageDigest.isEqual(storedDigest, digest())) {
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
        digest.update(LABEL);
        digest.update(headerDigest);
        digest.update(keyringHash);
        entryHashes.forEach((id, hash) -> {
            digest.update(id.getBytes(US_ASCII));
            digest.update(hash);
        });
        secretHashes.forEach((id, hash) -> {
            digest.update(id.getBytes(US_ASCII));
            digest.update(hash);
        });
        return digest.digest();
    }

    private static SortedMap<String, byte[]> hashes(Map<String, byte[]> records) {
        SortedMap<String, byte[]> hashes = new TreeMap<>();
        records.forEach((id, record) -> hashes.put(id, sha512(record)));
        return hashes;
    }

    static byte[] sha512(byte[] data) {
        return newSha512().digest(data);
    }

    static MessageDigest newSha512() {
        try {
            return MessageDigest.getInstance("SHA-512");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-512 is not available", e);
        }
    }
}
