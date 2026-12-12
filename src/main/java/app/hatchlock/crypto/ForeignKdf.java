package app.hatchlock.crypto;

import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;

import java.util.Arrays;

/**
 * The key derivations of files that other programs encrypted (a password-protected Bitwarden export,
 * DESIGN.md 9.10): PBKDF2-HMAC-SHA-256 and plain Argon2id (no associated data, unlike the vault's
 * {@link Argon2idKdf}). The caller bounds every parameter before it calls these (concept entry-model-2,
 * section 11: a malicious import file must not make the app run an unbounded KDF); the methods check the
 * bounds again and refuse anything outside them before any work.
 * <p>
 * Argon2id takes its memory from the one pool of the process ({@link KdfMemory}) under its lock, so it
 * never runs at the same time as an unlock or an scrypt run, and checks first that the blocks the pool
 * would have to create keep the heap below 80 % (Epsilon GC: nothing is ever freed).
 */
public final class ForeignKdf {

    /** Least and most PBKDF2 iterations accepted (Bitwarden's import minimum and its maximum setting). */
    public static final int MIN_PBKDF2_ITERATIONS = 5_000;
    public static final int MAX_PBKDF2_ITERATIONS = 2_000_000;
    /** Argon2id memory in MiB: Bitwarden's minimum, and at most 1 GiB (the vault's own default). */
    public static final int MIN_ARGON2_MEMORY_MIB = 16;
    public static final int MAX_ARGON2_MEMORY_MIB = 1024;
    public static final int MIN_ARGON2_ITERATIONS = 2;
    public static final int MAX_ARGON2_ITERATIONS = 10;
    public static final int MIN_ARGON2_PARALLELISM = 1;
    public static final int MAX_ARGON2_PARALLELISM = 16;

    private static final double HEAP_LIMIT = 0.80;

    private ForeignKdf() {
    }

    /**
     * PBKDF2-HMAC-SHA-256 (RFC 8018) with an output of 32 bytes. The inputs are not modified; the caller
     * wipes them and the result.
     *
     * @throws IllegalArgumentException if {@code iterations} is outside the bounds
     */
    public static byte[] pbkdf2Sha256(byte[] password, byte[] salt, int iterations) {
        if (iterations < MIN_PBKDF2_ITERATIONS || iterations > MAX_PBKDF2_ITERATIONS) {
            throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.KDF_PARAMETER, "PBKDF2 iterations must be between " + MIN_PBKDF2_ITERATIONS + " and "
                    + MAX_PBKDF2_ITERATIONS + ", the file has " + iterations,
                    java.util.Map.of("parameter", "pbkdf2Iterations", "value", iterations, "min", MIN_PBKDF2_ITERATIONS, "max", MAX_PBKDF2_ITERATIONS));
        }
        return pbkdf2(password, salt, iterations);
    }

    /** Without the bounds: for tests of the construction with few iterations (RFC 7914 vectors). */
    static byte[] pbkdf2(byte[] password, byte[] salt, int iterations) {
        byte[] key = password;
        byte[] hashedKey = null;
        if (password.length > 64) {
            hashedKey = new byte[32];
            SHA256Digest d = new SHA256Digest();
            d.update(password, 0, password.length);
            d.doFinal(hashedKey, 0);
            key = hashedKey;
        }
        byte[] pad = new byte[64];
        byte[] u = new byte[32];
        byte[] out = new byte[32];
        SHA256Digest inner = new SHA256Digest();
        SHA256Digest outer = new SHA256Digest();
        SHA256Digest work = new SHA256Digest();
        try {
            // keyed start states, so that one iteration costs two compressions
            for (int i = 0; i < 64; i++) {
                pad[i] = (byte) ((i < key.length ? key[i] : 0) ^ 0x36);
            }
            inner.update(pad, 0, 64);
            for (int i = 0; i < 64; i++) {
                pad[i] = (byte) ((i < key.length ? key[i] : 0) ^ 0x5c);
            }
            outer.update(pad, 0, 64);
            // U1 = HMAC(P, S || INT(1))
            work.reset(inner);
            work.update(salt, 0, salt.length);
            work.update((byte) 0);
            work.update((byte) 0);
            work.update((byte) 0);
            work.update((byte) 1);
            work.doFinal(u, 0);
            work.reset(outer);
            work.update(u, 0, 32);
            work.doFinal(u, 0);
            System.arraycopy(u, 0, out, 0, 32);
            for (int n = 1; n < iterations; n++) {
                work.reset(inner);
                work.update(u, 0, 32);
                work.doFinal(u, 0);
                work.reset(outer);
                work.update(u, 0, 32);
                work.doFinal(u, 0);
                for (int i = 0; i < 32; i++) {
                    out[i] ^= u[i];
                }
            }
            return out;
        } finally {
            Arrays.fill(pad, (byte) 0);
            Arrays.fill(u, (byte) 0);
            if (hashedKey != null) {
                Arrays.fill(hashedKey, (byte) 0);
            }
            inner.reset();
            outer.reset();
            work.reset();
        }
    }

    /**
     * Argon2id version 1.3 (RFC 9106) without secret or associated data, with an output of 32 bytes, on the
     * memory of the shared pool. The inputs are not modified; the caller wipes them and the result.
     *
     * @throws IllegalArgumentException if a parameter is outside the bounds
     * @throws IllegalStateException    if the heap has no room for the memory
     */
    public static byte[] argon2id(byte[] password, byte[] salt, int memoryMiB, int iterations, int parallelism) {
        return argon2id(password, salt, memoryMiB, iterations, parallelism, 32);
    }

    /**
     * Argon2id as {@link #argon2id(byte[], byte[], int, int, int)}, with an output of {@code length} bytes (16 to
     * 64; Argon2's output depends on its length, so a shorter key is not a prefix of a longer one).
     */
    public static byte[] argon2id(byte[] password, byte[] salt, int memoryMiB, int iterations, int parallelism,
                                  int length) {
        if (length < 16 || length > 64) {
            throw new IllegalArgumentException("Argon2id output length must be between 16 and 64 bytes");
        }
        if (memoryMiB < MIN_ARGON2_MEMORY_MIB || memoryMiB > MAX_ARGON2_MEMORY_MIB) {
            throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.KDF_PARAMETER, "Argon2id memory must be between " + MIN_ARGON2_MEMORY_MIB + " and "
                    + MAX_ARGON2_MEMORY_MIB + " MiB, the file has " + memoryMiB,
                    java.util.Map.of("parameter", "argon2Memory", "value", memoryMiB, "min", MIN_ARGON2_MEMORY_MIB, "max", MAX_ARGON2_MEMORY_MIB));
        }
        if (iterations < MIN_ARGON2_ITERATIONS || iterations > MAX_ARGON2_ITERATIONS) {
            throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.KDF_PARAMETER, "Argon2id iterations must be between " + MIN_ARGON2_ITERATIONS + " and "
                    + MAX_ARGON2_ITERATIONS + ", the file has " + iterations,
                    java.util.Map.of("parameter", "argon2Iterations", "value", iterations, "min", MIN_ARGON2_ITERATIONS, "max", MAX_ARGON2_ITERATIONS));
        }
        if (parallelism < MIN_ARGON2_PARALLELISM || parallelism > MAX_ARGON2_PARALLELISM) {
            throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.KDF_PARAMETER, "Argon2id parallelism must be between " + MIN_ARGON2_PARALLELISM
                    + " and " + MAX_ARGON2_PARALLELISM + ", the file has " + parallelism,
                    java.util.Map.of("parameter", "argon2Parallelism", "value", parallelism, "min", MIN_ARGON2_PARALLELISM, "max", MAX_ARGON2_PARALLELISM));
        }
        KdfMemory pool = KdfMemory.SHARED;
        pool.lock();
        try {
            pool.requireRoomFor((long) memoryMiB * 1024, HEAP_LIMIT, "Argon2id");
            Argon2Parameters parameters = new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                    .withVersion(Argon2Parameters.ARGON2_VERSION_13)
                    .withSalt(salt)
                    .withMemoryAsKB(memoryMiB * 1024)
                    .withIterations(iterations)
                    .withParallelism(parallelism)
                    .withBlockPool(pool)
                    .build();
            Argon2BytesGenerator generator = new Argon2BytesGenerator();
            generator.init(parameters);
            byte[] key = new byte[length];
            generator.generateBytes(password, key);
            return key;
        } finally {
            pool.unlock();
        }
    }
}
