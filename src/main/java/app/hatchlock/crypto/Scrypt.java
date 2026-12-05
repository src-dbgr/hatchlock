package app.hatchlock.crypto;

import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.engines.Salsa20Engine;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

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
 * the memory is a process-wide pool of 1 MiB chunks that grows to the largest {@code N} used so
 * far and is reused (and wiped) by every run, like the Argon2id block pool. The Salsa20/8 core is
 * BouncyCastle's; HMAC is the wipeable {@link Hmac}. Verified against the test vectors of RFC 7914
 * and against BouncyCastle.
 * <p>
 * Every intermediate buffer, the ROMix memory included, is wiped after each run. Runs are
 * serialised (one pool).
 */
public final class Scrypt {

    /** r: the block size parameter; a block is 128 r bytes = 32 r ints. */
    static final int R = 8;
    private static final int BLOCK_INTS = 32 * R;
    /** 1 MiB chunks: 1024 blocks of 1 KiB. */
    private static final int BLOCKS_PER_CHUNK_LOG = 10;
    private static final int BLOCKS_PER_CHUNK = 1 << BLOCKS_PER_CHUNK_LOG;
    private static final int CHUNK_INTS = BLOCKS_PER_CHUNK * BLOCK_INTS;
    /** Largest supported work factor: 2^20 blocks of 1 KiB = 1 GiB. */
    public static final int MAX_LOG_N = 20;
    /** Smallest supported work factor (one chunk). */
    public static final int MIN_LOG_N = BLOCKS_PER_CHUNK_LOG;
    /** Share of the maximum heap that the pool may bring the used heap up to (see {@code WebServer}'s budget). */
    static final double HEAP_LIMIT = 0.80;

    /** The ROMix memory, grown on demand and never released (Epsilon GC could not reclaim it anyway). */
    private static final List<int[]> POOL = new ArrayList<>();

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
            synchronized (POOL) {
                List<int[]> memory = reserve(logN);
                try {
                    romix(x, logN, memory);
                } finally {
                    int chunks = chunksFor(logN);
                    for (int i = 0; i < chunks; i++) {
                        Arrays.fill(memory.get(i), 0);
                    }
                }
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

    private static int chunksFor(int logN) {
        return 1 << (logN - BLOCKS_PER_CHUNK_LOG);
    }

    /** The pool, grown to {@code 2^logN} blocks if necessary, after checking that the heap has room. */
    private static List<int[]> reserve(int logN) {
        int missing = chunksFor(logN) - POOL.size();
        if (missing > 0) {
            Runtime runtime = Runtime.getRuntime();
            long used = runtime.totalMemory() - runtime.freeMemory();
            long additional = (long) missing * CHUNK_INTS * Integer.BYTES;
            if (used + additional > HEAP_LIMIT * runtime.maxMemory()) {
                throw new IllegalStateException("Not enough memory for scrypt: it needs " + (memoryBytes(logN) >> 20)
                        + " MiB; the app has " + (runtime.maxMemory() >> 20) + " MiB in total and uses "
                        + (used >> 20) + " MiB. Use the hatch command line, or restart the app first.");
            }
            for (int i = 0; i < missing; i++) {
                POOL.add(new int[CHUNK_INTS]);
            }
        }
        return POOL;
    }

    /** ROMix of RFC 7914, section 5, on the block {@code x} (in place). */
    private static void romix(int[] x, int logN, List<int[]> memory) {
        int n = 1 << logN;
        int[] y = new int[BLOCK_INTS];
        int[] t = new int[16];
        try {
            for (int i = 0; i < n; i++) {
                System.arraycopy(x, 0, memory.get(i >>> BLOCKS_PER_CHUNK_LOG), (i & (BLOCKS_PER_CHUNK - 1)) * BLOCK_INTS,
                        BLOCK_INTS);
                blockMix(x, y, t);
            }
            for (int i = 0; i < n; i++) {
                int j = x[BLOCK_INTS - 16] & (n - 1); // Integerify: first word of the last 64-byte block, mod N
                int[] chunk = memory.get(j >>> BLOCKS_PER_CHUNK_LOG);
                int offset = (j & (BLOCKS_PER_CHUNK - 1)) * BLOCK_INTS;
                for (int k = 0; k < BLOCK_INTS; k++) {
                    x[k] ^= chunk[offset + k];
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
