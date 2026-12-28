package app.hatchlock.crypto;

import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;

import java.util.Arrays;
import java.util.Map;
import java.util.function.BooleanSupplier;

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

    // ---- KeePass (KDBX 4, docs/concepts/kdbx-import.md 7.2): a file chooses its own cost, so these bounds are the
    // only protection before the header HMAC can say whether the key is right

    /** Argon2d and Argon2id of a KeePass file: memory 1 MiB to 1 GiB (the shared pool), in bytes. */
    public static final long MIN_KDBX_ARGON2_MEMORY = 1L << 20;
    public static final long MAX_KDBX_ARGON2_MEMORY = 1L << 30;
    public static final int MAX_KDBX_ARGON2_PARALLELISM = 64;
    /**
     * The work budget of Argon2 in a KeePass file: memory in MiB times passes, at most 20 480 (about 10 s here, 5 to
     * 20 times KeePassXC's default of 1 s; its 5 s maximum still fits).
     */
    public static final long KDBX_ARGON2_BUDGET = 20_480;
    /** AES-KDF rounds of a KeePass file: at most 650 million, about 10 s on the JCE's AES. */
    public static final long MAX_AES_KDF_ROUNDS = 650_000_000L;
    /** How often the AES-KDF loop looks at the cancel flag, in rounds. */
    static final long AES_KDF_CANCEL_INTERVAL = 1L << 20;

    /** Measured speeds, for the progress estimate of the next run (the first run uses the numbers of the concept). */
    private static volatile double argon2NanosPerKiBPass = 31e6 / (64 * 1024);
    private static volatile double aesNanosPerRound = 1e9 / 65e6;

    /** Argon2 runs of KeePass files that started (for tests: a cancelled run must not start). */
    static final java.util.concurrent.atomic.AtomicInteger KDBX_ARGON2_RUNS = new java.util.concurrent.atomic.AtomicInteger();

    /** The key derivation of a KeePass file was cancelled ({@link #aesKdf}): nothing of it is kept. */
    public static final class Cancelled extends RuntimeException {
        public Cancelled() {
            super("Cancelled", null, false, false);
        }
    }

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

    /**
     * Checks the Argon2 parameters of a KeePass file against the bounds of {@code docs/concepts/kdbx-import.md} 7.2,
     * before anything is allocated.
     *
     * @param memory      bytes ({@code M})
     * @param passes      {@code I}
     * @param parallelism {@code P}
     * @param version     {@code V}: 0x10 or 0x13
     * @param saltLength  bytes of {@code S}
     * @throws app.hatchlock.message.InvalidInputException {@code KDF_PARAMETER} (with {@code app: keepass}) naming
     *                                                     the parameter
     */
    public static void checkKdbxArgon2(long memory, long passes, long parallelism, long version, int saltLength) {
        long mib = memory >> 20;
        if (memory < MIN_KDBX_ARGON2_MEMORY || memory > MAX_KDBX_ARGON2_MEMORY || memory % 1024 != 0) {
            throw keepassParameter("argon2Memory", memory < 0 ? 0 : (memory + (1 << 20) - 1) >> 20, 1,
                    MAX_KDBX_ARGON2_MEMORY >> 20, "Argon2 memory must be between 1 and 1024 MiB (whole KiB)");
        }
        if (passes < 1 || passes > KDBX_ARGON2_BUDGET) {
            throw keepassParameter("argon2Iterations", Math.max(0, passes), 1, KDBX_ARGON2_BUDGET,
                    "Argon2 iterations must be between 1 and " + KDBX_ARGON2_BUDGET);
        }
        if (parallelism < 1 || parallelism > MAX_KDBX_ARGON2_PARALLELISM) {
            throw keepassParameter("argon2Parallelism", Math.max(0, parallelism), 1, MAX_KDBX_ARGON2_PARALLELISM,
                    "Argon2 parallelism must be between 1 and " + MAX_KDBX_ARGON2_PARALLELISM);
        }
        if (version != 0x10 && version != 0x13) {
            throw keepassParameter("argon2Version", Math.max(0, version), 0x10, 0x13, "Argon2 version must be 0x10 or 0x13");
        }
        if (saltLength < 8 || saltLength > 64) {
            throw keepassParameter("argon2Salt", saltLength, 8, 64, "The Argon2 salt must have 8 to 64 bytes");
        }
        long work = ((memory + (1 << 20) - 1) >> 20) * passes;
        if (work > KDBX_ARGON2_BUDGET) {
            throw keepassParameter("argon2Work", work, 1, KDBX_ARGON2_BUDGET, "Argon2 memory in MiB times iterations"
                    + " must be at most " + KDBX_ARGON2_BUDGET + " (the file asks for " + mib + " MiB and " + passes
                    + " iterations)");
        }
    }

    /**
     * Checks the AES-KDF parameters of a KeePass file before anything is allocated.
     *
     * @throws app.hatchlock.message.InvalidInputException {@code KDF_PARAMETER} naming the parameter
     */
    public static void checkAesKdf(long rounds, int seedLength) {
        if (rounds < 1 || rounds > MAX_AES_KDF_ROUNDS) {
            throw keepassParameter("aesRounds", Math.max(0, rounds), 1, MAX_AES_KDF_ROUNDS,
                    "AES-KDF rounds must be between 1 and " + MAX_AES_KDF_ROUNDS);
        }
        if (seedLength != 32) {
            throw keepassParameter("aesSeed", seedLength, 32, 32, "The AES-KDF seed must have 32 bytes");
        }
    }

    private static app.hatchlock.message.InvalidInputException keepassParameter(String parameter, long value, long min,
                                                                               long max, String message) {
        return new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.KDF_PARAMETER,
                message + ". Lower it in KeePassXC or KeePass (Database settings, Encryption), save, and import again.",
                Map.of("parameter", parameter, "value", value, "min", min, "max", max, "app", "keepass"));
    }

    /** The estimated time of an Argon2 run of a KeePass file, in milliseconds (from the last run measured). */
    public static long estimateArgon2Millis(long memory, long passes) {
        return Math.max(1, Math.round((memory >> 10) * (double) passes * argon2NanosPerKiBPass / 1e6));
    }

    /** The estimated time of an AES-KDF run, in milliseconds (from the last run measured). */
    public static long estimateAesKdfMillis(long rounds) {
        return Math.max(1, Math.round(rounds * aesNanosPerRound / 1e6));
    }

    /**
     * Argon2d or Argon2id of a KeePass file (RFC 9106; no secret, no associated data: KeePass and KeePassXC write
     * neither) with an output of 32 bytes, on the memory of the shared pool under its lock. The parameters are
     * checked again ({@link #checkKdbxArgon2}). Bouncy Castle's Argon2 cannot be stopped from outside: a cancelled
     * run finishes; the caller wipes its result.
     *
     * @param id true for Argon2id, false for Argon2d
     * @return the key; the caller wipes it
     */
    public static byte[] kdbxArgon2(boolean id, byte[] password, byte[] salt, long memory, long passes,
                                    long parallelism, long version) {
        return kdbxArgon2(id, password, salt, memory, passes, parallelism, version, () -> false);
    }

    /**
     * As {@link #kdbxArgon2(boolean, byte[], byte[], long, long, long, long)}; {@code cancelled} is looked at once the
     * pool's lock is held, before the run: a run cancelled while it waited never starts (one that started finishes).
     *
     * @throws Cancelled if it was cancelled before it started
     */
    public static byte[] kdbxArgon2(boolean id, byte[] password, byte[] salt, long memory, long passes,
                                    long parallelism, long version, BooleanSupplier cancelled) {
        checkKdbxArgon2(memory, passes, parallelism, version, salt.length);
        KdfMemory pool = KdfMemory.SHARED;
        pool.lock();
        try {
            if (cancelled.getAsBoolean()) {
                throw new Cancelled();
            }
            KDBX_ARGON2_RUNS.incrementAndGet();
            pool.requireRoomFor(memory >> 10, HEAP_LIMIT, id ? "Argon2id" : "Argon2d");
            Argon2Parameters parameters = new Argon2Parameters.Builder(id ? Argon2Parameters.ARGON2_id
                    : Argon2Parameters.ARGON2_d)
                    .withVersion(version == 0x10 ? Argon2Parameters.ARGON2_VERSION_10 : Argon2Parameters.ARGON2_VERSION_13)
                    .withSalt(salt)
                    .withMemoryAsKB((int) (memory >> 10))
                    .withIterations((int) passes)
                    .withParallelism((int) parallelism)
                    .withBlockPool(pool)
                    .build();
            Argon2BytesGenerator generator = new Argon2BytesGenerator();
            generator.init(parameters);
            byte[] key = new byte[32];
            long start = System.nanoTime();
            generator.generateBytes(password, key);
            double work = (double) (memory >> 10) * passes;
            if (work >= 64 * 1024) { // runs long enough to measure
                argon2NanosPerKiBPass = (System.nanoTime() - start) / work;
            }
            return key;
        } finally {
            pool.unlock();
        }
    }

    /** Argon2 runs of KeePass files that started so far in this process (tests). */
    public static int kdbxArgon2Runs() {
        return KDBX_ARGON2_RUNS.get();
    }

    /**
     * AES-KDF of KeePass: the 32-byte key encrypted {@code rounds} times with AES-256 in ECB mode under the seed
     * (two independent blocks), then hashed with SHA-256. The seed is no secret (it is in the file's header); the key
     * passes only through two arrays of this method, which are wiped. Runs on the JCE's AES (hardware instructions),
     * from one array into the other in turn: with the same array for input and output the JDK copies the input at
     * every call, and under the Epsilon GC those copies, key material, would fill the heap round by round.
     *
     * @param cancelled looked at every 2^20 rounds
     * @return the transformed key (32 bytes); the caller wipes it
     * @throws Cancelled if {@code cancelled} said so; nothing is returned
     */
    public static byte[] aesKdf(byte[] key, byte[] seed, long rounds, BooleanSupplier cancelled) {
        checkAesKdf(rounds, seed.length);
        if (key.length != 32) {
            throw new IllegalArgumentException("The AES-KDF key must have 32 bytes");
        }
        byte[] block = key.clone();
        byte[] next = new byte[32];
        try {
            javax.crypto.Cipher aes = javax.crypto.Cipher.getInstance("AES/ECB/NoPadding");
            aes.init(javax.crypto.Cipher.ENCRYPT_MODE, new javax.crypto.spec.SecretKeySpec(seed, "AES"));
            long start = System.nanoTime();
            for (long done = 0; done < rounds; ) {
                long step = Math.min(AES_KDF_CANCEL_INTERVAL, rounds - done);
                for (long i = 0; i < step; i++) {
                    aes.update(block, 0, 32, next, 0);
                    byte[] previous = block;
                    block = next;
                    next = previous;
                }
                done += step;
                if (done < rounds && cancelled.getAsBoolean()) {
                    throw new Cancelled();
                }
            }
            if (rounds >= 1_000_000) {
                aesNanosPerRound = (double) (System.nanoTime() - start) / rounds;
            }
            SHA256Digest sha = new SHA256Digest();
            byte[] out = new byte[32];
            sha.update(block, 0, 32);
            sha.doFinal(out, 0);
            return out;
        } catch (java.security.GeneralSecurityException e) {
            throw new IllegalStateException("AES is not available", e);
        } finally {
            Arrays.fill(block, (byte) 0);
            Arrays.fill(next, (byte) 0);
        }
    }
}
