package app.hatchlock.crypto;

import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.engines.Salsa20Engine;

import java.util.Arrays;

/**
 * scrypt (RFC 7914) with {@code r = 8} and {@code p = 1}, the parameters of the age file format
 * (see {@code app.hatchlock.age}).
 * <pre>
 *   B  = PBKDF2-HMAC-SHA-256(P, S, 1, 128 r)
 *   B' = ROMix(B, N)                 N blocks of 128 r bytes = 1 KiB each, Salsa20/8 BlockMix
 *   DK = PBKDF2-HMAC-SHA-256(P, B', 1, dkLen)
 * </pre>
 * Why not BouncyCastle's {@code SCrypt.generate}: it allocates the {@code N} KiB of ROMix memory
 * anew on every call. Under the non-collecting Epsilon GC (see {@code HardenedJvm}) every call
 * would leave up to 1 GiB behind for good, so the second export would exhaust the heap. Here
 * the ROMix memory is borrowed from {@link KdfMemory}, the pool that Argon2id uses as well: with
 * {@code r = 8} a scrypt block is 1 KiB, the size of an Argon2 block. The Salsa20/8 core is
 * BouncyCastle's; HMAC is the wipeable {@link Hmac}. Verified against the test vectors of RFC 7914
 * and against BouncyCastle.
 * <p>
 * Every intermediate buffer, the ROMix memory included, is wiped after each run. A run holds the
 * pool's lock, so it never overlaps with another scrypt or Argon2id run.
 */
public final class Scrypt {

    /** r: the block size parameter; a block is 128 r bytes = 32 r ints. */
    static final int R = 8;
    private static final int BLOCK_INTS = 32 * R;
    /** Largest supported work factor: 2^20 blocks of 1 KiB = 1 GiB. */
    public static final int MAX_LOG_N = 20;
    /** Smallest supported work factor. */
    public static final int MIN_LOG_N = 10;
    /** Share of the maximum heap that the pool may bring the used heap up to (see {@code WebServer}'s budget). */
    static final double HEAP_LIMIT = 0.80;

    private Scrypt() {
    }

    /** Memory one run with this work factor needs, in bytes: 128 r N. */
    public static long memoryBytes(int logN) {
        return 128L * R << logN;
    }

    /**
     * Derives {@code length} bytes with N = 2^{@code logN}, r = 8, p = 1. The inputs are not
     * modified; the caller wipes them and the result.
     *
     * @throws IllegalArgumentException if {@code logN} is outside {@link #MIN_LOG_N}..{@link #MAX_LOG_N}
     * @throws IllegalStateException    if the heap has no room for the ROMix memory
     */
    public static byte[] derive(byte[] passphrase, byte[] salt, int logN, int length) {
        if (logN < MIN_LOG_N || logN > MAX_LOG_N) {
            throw new IllegalArgumentException("scrypt work factor 2^" + logN + " is outside 2^" + MIN_LOG_N
                    + " to 2^" + MAX_LOG_N);
        }
        if (length < 1 || length > 32 * 1024) {
            throw new IllegalArgumentException("scrypt output length " + length);
        }
        byte[] b = pbkdf2(passphrase, salt, 128 * R);
        int[] x = new int[BLOCK_INTS];
        try {
            for (int i = 0; i < BLOCK_INTS; i++) {
                x[i] = littleEndian(b, 4 * i);
            }
            KdfMemory memory = KdfMemory.SHARED;
            memory.lock();
            try {
                KdfMemory.Lease lease = memory.borrow(1 << logN, HEAP_LIMIT, memoryBytes(logN));
                try {
                    romix(x, logN, lease.arrays);
                } finally {
                    memory.giveBack(lease); // wiped
                }
            } finally {
                memory.unlock();
            }
            for (int i = 0; i < BLOCK_INTS; i++) {
                writeLittleEndian(x[i], b, 4 * i);
            }
            return pbkdf2(passphrase, b, length);
        } finally {
            Arrays.fill(b, (byte) 0);
            Arrays.fill(x, 0);
        }
    }

    /**
     * ROMix of RFC 7914, section 5, on the block {@code x} (in place). Block {@code i} of the
     * ROMix memory is {@code memory[i]}, 256 ints packed into 128 longs (little-endian pairs).
     */
    private static void romix(int[] x, int logN, long[][] memory) {
        int n = 1 << logN;
        int[] y = new int[BLOCK_INTS];
        int[] t = new int[16];
        try {
            for (int i = 0; i < n; i++) {
                long[] block = memory[i];
                for (int k = 0; k < BLOCK_INTS / 2; k++) {
                    block[k] = (x[2 * k] & 0xFFFFFFFFL) | ((long) x[2 * k + 1] << 32);
                }
                blockMix(x, y, t);
            }
            for (int i = 0; i < n; i++) {
                int j = x[BLOCK_INTS - 16] & (n - 1); // Integerify: first word of the last 64-byte block, mod N
                long[] block = memory[j];
                for (int k = 0; k < BLOCK_INTS / 2; k++) {
                    long v = block[k];
                    x[2 * k] ^= (int) v;
                    x[2 * k + 1] ^= (int) (v >>> 32);
                }
                blockMix(x, y, t);
            }
        } finally {
            Arrays.fill(y, 0);
            Arrays.fill(t, 0);
        }
    }

    /**
     * BlockMix with Salsa20/8 (RFC 7914, section 4) on {@code b} in place; {@code y} and
     * {@code t} are scratch space.
     */
    private static void blockMix(int[] b, int[] y, int[] t) {
        System.arraycopy(b, BLOCK_INTS - 16, t, 0, 16); // X = B[2r - 1]
        for (int i = 0; i < 2 * R; i++) {
            int offset = 16 * i;
            for (int k = 0; k < 16; k++) {
                t[k] ^= b[offset + k];
            }
            Salsa20Engine.salsaCore(8, t, t);
            // Y_i goes to the even half for even i, the odd half for odd i
            int target = ((i & 1) == 0 ? i / 2 : R + i / 2) * 16;
            System.arraycopy(t, 0, y, target, 16);
        }
        System.arraycopy(y, 0, b, 0, BLOCK_INTS);
    }

    /** PBKDF2-HMAC-SHA-256 with one iteration (all that scrypt uses). */
    static byte[] pbkdf2(byte[] passphrase, byte[] salt, int length) {
        byte[] out = new byte[length];
        byte[] block = new byte[32];
        try (Hmac hmac = new Hmac(new SHA256Digest(), passphrase)) {
            for (int i = 1, offset = 0; offset < length; i++, offset += 32) {
                hmac.update(salt);
                hmac.update((byte) (i >>> 24));
                hmac.update((byte) (i >>> 16));
                hmac.update((byte) (i >>> 8));
                hmac.update((byte) i);
                hmac.doFinal(block);
                System.arraycopy(block, 0, out, offset, Math.min(32, length - offset));
            }
            return out;
        } finally {
            Arrays.fill(block, (byte) 0);
        }
    }

    private static int littleEndian(byte[] b, int offset) {
        return (b[offset] & 0xFF) | (b[offset + 1] & 0xFF) << 8 | (b[offset + 2] & 0xFF) << 16 | (b[offset + 3] & 0xFF) << 24;
    }

    private static void writeLittleEndian(int value, byte[] b, int offset) {
        b[offset] = (byte) value;
        b[offset + 1] = (byte) (value >>> 8);
        b[offset + 2] = (byte) (value >>> 16);
        b[offset + 3] = (byte) (value >>> 24);
    }
}
