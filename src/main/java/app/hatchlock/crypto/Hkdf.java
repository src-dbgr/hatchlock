package app.hatchlock.crypto;

import org.bouncycastle.crypto.ExtendedDigest;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.digests.SHA512Digest;

import java.util.Arrays;
import java.util.function.Supplier;

/**
 * HKDF (RFC 5869): HMAC-based extract-and-expand key derivation.
 * <p>
 * {@link #expandStream} exposes HKDF-Expand as a lazy byte stream:
 * <pre>
 *   T(0) = empty
 *   T(i) = HMAC(PRK, T(i-1) || info || i)      for i = 1..255
 *   OKM  = T(1) || T(2) || ...
 * </pre>
 * The stream is byte-for-byte identical to {@link #expand} with the same
 * arguments, so its output is exactly as strong as HKDF itself: a PRF whose
 * output is indistinguishable from random to anyone without the PRK.
 */
public final class Hkdf {

    /** RFC 5869 limits the output to 255 blocks. */
    static final int MAX_BLOCKS = 255;

    private final Supplier<ExtendedDigest> digest;

    Hkdf(Supplier<ExtendedDigest> digest) {
        this.digest = digest;
    }

    /** HKDF with HMAC-SHA-512: 512-bit blocks, 256-bit security even against Grover's algorithm. */
    public static Hkdf sha512() {
        return SHA512; // immutable: one instance for every record a vault seals
    }

    private static final Hkdf SHA512 = new Hkdf(SHA512Digest::new);

    /** HKDF with HMAC-SHA-256, as the age file format uses it (export, see {@code app.hatchlock.age}). */
    public static Hkdf sha256() {
        return new Hkdf(SHA256Digest::new);
    }

    /** HKDF-Extract: PRK = HMAC(salt, IKM). */
    public byte[] extract(byte[] salt, byte[] inputKeyMaterial) {
        ExtendedDigest hash = digest.get();
        byte[] key = salt.length == 0 ? new byte[hash.getDigestSize()] : salt;
        try (Hmac hmac = new Hmac(hash, key)) {
            hmac.update(inputKeyMaterial);
            return hmac.doFinal();
        }
    }

    /** HKDF-Expand with a fixed output length. */
    public byte[] expand(byte[] prk, byte[] info, int length) {
        if (length > MAX_BLOCKS * digest.get().getDigestSize()) {
            throw new IllegalArgumentException("HKDF output too long: " + length);
        }
        byte[] output = new byte[length];
        try (ExpandStream stream = expandStream(prk, info)) {
            for (int i = 0; i < length; i++) {
                output[i] = (byte) stream.nextByte();
            }
        }
        return output;
    }

    /**
     * HKDF-Expand as a lazily computed stream of up to 255 blocks. The PRK is copied;
     * close the stream to wipe the copy and the current output block.
     */
    public ExpandStream expandStream(byte[] prk, byte[] info) {
        return new ExpandStream(new Hmac(digest.get(), prk), info.clone(), true);
    }

    /**
     * HKDF-Expand with an HMAC that the caller has keyed with the PRK and keeps: closing the stream wipes its
     * output block, not the HMAC. {@code info} is not copied and must not change while the stream is used.
     */
    public static ExpandStream expandWith(Hmac keyed, byte[] info) {
        return new ExpandStream(keyed, info, false);
    }

    public static final class ExpandStream implements ByteSource, AutoCloseable {
        private final Hmac hmac;
        private final byte[] info;
        private final byte[] block;
        private int blockLength = 0;
        private int position = 0;
        private int counter = 0;
        private final boolean ownsHmac;

        private ExpandStream(Hmac hmac, byte[] info, boolean ownsHmac) {
            this.hmac = hmac;
            this.info = info;
            this.block = new byte[hmac.macLength()];
            this.ownsHmac = ownsHmac;
        }

        @Override
        public int nextByte() {
            if (position == blockLength) {
                nextBlock();
            }
            return block[position++] & 0xFF;
        }

        private void nextBlock() {
            if (counter == MAX_BLOCKS) {
                throw new IllegalStateException("HKDF output exhausted (255 blocks)");
            }
            counter++;
            hmac.update(block, 0, blockLength); // T(i-1), empty for i = 1
            hmac.update(info);
            hmac.update((byte) counter);
            hmac.doFinal(block);
            blockLength = block.length;
            position = 0;
        }

        @Override
        public void close() {
            if (ownsHmac) {
                hmac.close();
            }
            Arrays.fill(block, (byte) 0);
        }
    }
}
