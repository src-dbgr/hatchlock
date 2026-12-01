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
}
