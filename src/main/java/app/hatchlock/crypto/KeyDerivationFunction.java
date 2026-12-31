package app.hatchlock.crypto;

/**
 * Stretches a low-entropy master passphrase into a uniformly random key.
 * <p>
 * The interface exists so that tests can substitute a fast implementation; in
 * production it is always {@link Argon2idKdf}.
 */
public interface KeyDerivationFunction {

    /** Length of every derived key in bytes (512 bit). */
    int KEY_LENGTH = 64;

    /**
     * @return a fresh secret of {@link #KEY_LENGTH} bytes; the caller closes it
     */
    Secret deriveKey(Secret passphrase, byte[] salt, KdfParameters parameters);

    /**
     * Refuses parameters that come from a file nobody vouches for, before a run, if the memory has no room for them.
     *
     * @throws app.hatchlock.message.RefusedException if a run would take too much of the heap
     */
    default void requireMemory(KdfParameters parameters) {
    }
}
