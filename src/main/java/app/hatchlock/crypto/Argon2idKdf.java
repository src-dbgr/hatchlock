package app.hatchlock.crypto;

import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;

import static java.nio.charset.StandardCharsets.US_ASCII;

/**
 * Argon2id (RFC 9106, version 0x13), the memory-hard winner of the Password
 * Hashing Competition.
 * <p>
 * Memory hardness is what makes guessing expensive on GPUs and ASICs: each guess
 * needs {@code m} KiB of memory for its whole run time. Argon2id combines the
 * side-channel resistance of Argon2i (first pass) with the tradeoff resistance
 * of Argon2d (remaining passes).
 */
public final class Argon2idKdf implements KeyDerivationFunction {

    /**
     * Argon2 "associated data" (X in RFC 9106). Binds every derived key to this
     * application and format version, so keys can never collide with keys that
     * another program derives from the same passphrase and salt.
     */
    // format identifier from the original name; never change
    static final byte[] ASSOCIATED_DATA = "seed-perm-pw-mgr/v1/argon2id".getBytes(US_ASCII);

    /**
     * Recycles the 1 KiB memory blocks across runs, so repeated derivations (e.g. unlocking
     * the vault several times) reuse the same memory instead of allocating it again. This
     * matters with the non-moving, non-collecting Epsilon GC (see {@code HardenedJvm}).
     * BouncyCastle zeroises every block before returning it to the pool. The pool is the one
     * of the process, shared with scrypt ({@link KdfMemory}); a run holds its lock throughout,
     * so no two runs of either function use the memory at the same time.
     */
    private final KdfMemory blockPool;
    private static final double HEAP_LIMIT = 0.80;

    public Argon2idKdf() {
        this(KdfMemory.SHARED);
    }

    Argon2idKdf(KdfMemory blockPool) {
        this.blockPool = blockPool;
    }

    @Override
    public Secret deriveKey(Secret passphrase, byte[] salt, KdfParameters parameters) {
        blockPool.lock();
        try {
            return derive(passphrase, salt, parameters);
        } finally {
            blockPool.unlock();
        }
    }

    @Override
    public void requireMemory(KdfParameters parameters) {
        blockPool.lock();
        try {
            blockPool.requireRoomFor(parameters.memoryKiB(), HEAP_LIMIT, "Argon2id");
        } finally {
            blockPool.unlock();
        }
    }

    private Secret derive(Secret passphrase, byte[] salt, KdfParameters parameters) {
        Argon2Parameters argon2 = new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                .withVersion(Argon2Parameters.ARGON2_VERSION_13)
                .withSalt(salt)
                .withAdditional(ASSOCIATED_DATA)
                .withMemoryAsKB(parameters.memoryKiB())
                .withIterations(parameters.iterations())
                .withParallelism(parameters.parallelism())
                .withBlockPool(blockPool)
                .build();

        Argon2BytesGenerator generator = new Argon2BytesGenerator();
        generator.init(argon2);
        byte[] key = new byte[KEY_LENGTH];
        generator.generateBytes(passphrase.bytes(), key);
        return Secret.wrap(key);
    }
}
