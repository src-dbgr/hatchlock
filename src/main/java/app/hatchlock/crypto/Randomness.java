package app.hatchlock.crypto;

import java.security.DrbgParameters;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static java.security.DrbgParameters.Capability.PR_AND_RESEED;

/**
 * The random number generator for salts, seeds, nonces and session tokens.
 */
public final class Randomness {

    private Randomness() {
    }

    /**
     * A NIST SP 800-90A DRBG with 256-bit security strength that reseeds from the
     * operating system before every request (prediction resistance).
     */
    public static SecureRandom drbg() {
        try {
            // personalization string: format identifier from the original name; never change
            return SecureRandom.getInstance("DRBG",
                    DrbgParameters.instantiation(256, PR_AND_RESEED, "seed-perm-pw-mgr".getBytes(US_ASCII)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("No 256-bit DRBG available", e);
        }
    }
}
