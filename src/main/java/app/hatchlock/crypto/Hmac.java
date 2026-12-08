package app.hatchlock.crypto;

import org.bouncycastle.crypto.ExtendedDigest;

import java.util.Arrays;

/**
 * HMAC (RFC 2104) whose key material can be wiped.
 * <pre>
 *   HMAC(K, m) = H((K' xor opad) || H((K' xor ipad) || m))
 * </pre>
 * The JCE {@code Mac} copies its key into objects that cannot be cleared. Here the
 * key exists only in the two padded key blocks owned by this class; {@link #close()}
 * overwrites them. The hash function's own state is cleared by its {@code reset()},
 * which BouncyCastle digests also perform after every {@code doFinal}.
 */
public final class Hmac implements AutoCloseable {

    private static final byte IPAD = 0x36;
    private static final byte OPAD = 0x5c;

    private final ExtendedDigest digest;
    private final byte[] innerKeyBlock;
    private final byte[] outerKeyBlock;
    private final byte[] innerHash;

    /**
     * @param digest the hash function, e.g. {@code new SHA512Digest()}; owned by this instance
     * @param key    the key; it is copied, the caller remains responsible for wiping its array
     */
    public Hmac(ExtendedDigest digest, byte[] key) {
        this.digest = digest;
        int blockSize = digest.getByteLength();
        this.innerKeyBlock = new byte[blockSize];
        this.outerKeyBlock = new byte[blockSize];
        this.innerHash = new byte[digest.getDigestSize()];
        rekey(key);
    }

    /**
     * Continues with another key, as a new instance would, reusing this one's arrays and digest: the previous key
     * blocks and any MAC in progress are discarded and wiped. Lets a caller that needs several keys in a row (a
     * record's subkeys) allocate one HMAC, not one per key.
     *
     * @param key the key; it is copied, the caller remains responsible for wiping its array
     */
    public void rekey(byte[] key) {
        digest.reset();
        Arrays.fill(innerKeyBlock, (byte) 0);
        Arrays.fill(outerKeyBlock, (byte) 0);
        Arrays.fill(innerHash, (byte) 0);
        int blockSize = innerKeyBlock.length;
        // K' = H(K) if K is longer than one block, otherwise K padded with zeros
        if (key.length > blockSize) {
            digest.update(key, 0, key.length);
            digest.doFinal(innerKeyBlock, 0);
        } else {
            System.arraycopy(key, 0, innerKeyBlock, 0, key.length);
        }
        for (int i = 0; i < blockSize; i++) {
            outerKeyBlock[i] = (byte) (innerKeyBlock[i] ^ OPAD);
            innerKeyBlock[i] ^= IPAD;
        }
        startInnerHash();
    }

    public int macLength() {
        return digest.getDigestSize();
    }

    public void update(byte[] data) {
        update(data, 0, data.length);
    }

    public void update(byte[] data, int offset, int length) {
        digest.update(data, offset, length);
    }

    public void update(byte b) {
        digest.update(b);
    }

    /**
     * Writes the MAC of everything passed to {@code update} since the last call into
     * {@code out} and starts the next MAC with the same key.
     */
    public void doFinal(byte[] out) {
        digest.doFinal(innerHash, 0);
        digest.update(outerKeyBlock, 0, outerKeyBlock.length);
        digest.update(innerHash, 0, innerHash.length);
        digest.doFinal(out, 0);
        Arrays.fill(innerHash, (byte) 0);
        startInnerHash();
    }

    public byte[] doFinal() {
        byte[] out = new byte[macLength()];
        doFinal(out);
        return out;
    }

    private void startInnerHash() {
        digest.update(innerKeyBlock, 0, innerKeyBlock.length);
    }

    @Override
    public void close() {
        digest.reset();
        Arrays.fill(innerKeyBlock, (byte) 0);
        Arrays.fill(outerKeyBlock, (byte) 0);
        Arrays.fill(innerHash, (byte) 0);
    }
}
