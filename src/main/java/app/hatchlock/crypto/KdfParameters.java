package app.hatchlock.crypto;

/**
 * Cost parameters of Argon2id (RFC 9106).
 * <p>
 * The parameters are stored in every token, so they can be raised later without
 * breaking existing tokens. The bounds are enforced on decoding as well:
 * <ul>
 *   <li>the <b>floor</b> stops a manipulated token from tricking the user into a cheap
 *       key derivation whose output (the site password) would be easier to attack;</li>
 *   <li>the <b>ceiling</b> stops it from making the program run for hours or exhaust memory.</li>
 * </ul>
 *
 * @param memoryKiB   memory cost m in KiB
 * @param iterations  time cost t (passes over memory)
 * @param parallelism number of lanes p
 */
public record KdfParameters(int memoryKiB, int iterations, int parallelism) {

    static final int MIN_MEMORY_KIB = 64 * 1024;
    static final int MAX_MEMORY_KIB = 2 * 1024 * 1024;
    static final int MAX_ITERATIONS = 16;
    static final int MAX_PARALLELISM = 16;

    /** Floor for the total work m * t: RFC 9106, section 4, second recommended option (64 MiB, 3 passes). */
    static final long MIN_COST = (long) MIN_MEMORY_KIB * 3;
    /** Ceiling for the total work m * t: four times the default (1 GiB x 2 passes), roughly 6 s on a current laptop. */
    static final long MAX_COST = 4 * (1024L * 1024 * 2);

    /** RFC 9106, section 4, second recommended option - the weakest accepted setting. */
    public static final KdfParameters MINIMUM = new KdfParameters(MIN_MEMORY_KIB, 3, 4);

    /** ~1.5 s on a current laptop; 16 times the memory of the floor. */
    public static final KdfParameters DEFAULT = new KdfParameters(1024 * 1024, 2, 4);

    public KdfParameters {
        if (memoryKiB < MIN_MEMORY_KIB || memoryKiB > MAX_MEMORY_KIB) {
            throw new IllegalArgumentException("Argon2 memory must be between 64 MiB and 2 GiB, was " + memoryKiB + " KiB");
        }
        if (iterations < 1 || iterations > MAX_ITERATIONS) {
            throw new IllegalArgumentException("Argon2 iterations must be between 1 and " + MAX_ITERATIONS + ", was " + iterations);
        }
        if (parallelism < 1 || parallelism > MAX_PARALLELISM) {
            throw new IllegalArgumentException("Argon2 parallelism must be between 1 and " + MAX_PARALLELISM + ", was " + parallelism);
        }
        long cost = (long) memoryKiB * iterations;
        if (cost < MIN_COST) {
            throw new IllegalArgumentException("Argon2 cost (memory x iterations) is below the recommended minimum");
        }
        if (cost > MAX_COST) {
            throw new IllegalArgumentException("Argon2 cost (memory x iterations) is unreasonably high");
        }
    }

    /** Total work m * t relative to {@link #DEFAULT}. */
    public double costRelativeToDefault() {
        return (double) memoryKiB * iterations / ((double) DEFAULT.memoryKiB * DEFAULT.iterations);
    }

    /** Java heap needed for one derivation: the Argon2 memory plus a safety margin. */
    public long requiredHeapBytes() {
        return (memoryKiB + 256L * 1024) * 1024;
    }
}
