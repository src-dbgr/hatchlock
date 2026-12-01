package app.hatchlock.token;

import app.hatchlock.crypto.KdfParameters;
import app.hatchlock.password.PasswordPolicy;

import java.util.Arrays;

/**
 * Everything needed - besides the master passphrase - to derive one password.
 * A token contains <b>no secret</b>: only random values and parameters.
 *
 * @param kdf    Argon2id cost parameters
 * @param salt   random salt for Argon2id; shared by all tokens generated in one batch
 * @param seed   random value that makes this token's password unique
 * @param policy length and character classes of the password
 */
public record Token(KdfParameters kdf, byte[] salt, byte[] seed, PasswordPolicy policy) {

    public static final int SALT_LENGTH = 32;
    public static final int SEED_LENGTH = 32;

    public Token {
        if (kdf == null || policy == null) {
            throw new IllegalArgumentException("KDF parameters and policy are required");
        }
        if (salt == null || salt.length != SALT_LENGTH) {
            throw new IllegalArgumentException("Salt must have " + SALT_LENGTH + " bytes");
        }
        if (seed == null || seed.length != SEED_LENGTH) {
            throw new IllegalArgumentException("Seed must have " + SEED_LENGTH + " bytes");
        }
        salt = salt.clone();
        seed = seed.clone();
    }

    @Override
    public byte[] salt() {
        return salt.clone();
    }

    @Override
    public byte[] seed() {
        return seed.clone();
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof Token token
                && kdf.equals(token.kdf)
                && Arrays.equals(salt, token.salt)
                && Arrays.equals(seed, token.seed)
                && policy.equals(token.policy);
    }

    @Override
    public int hashCode() {
        return 31 * (31 * (31 * kdf.hashCode() + Arrays.hashCode(salt)) + Arrays.hashCode(seed)) + policy.hashCode();
    }

    @Override
    public String toString() {
        return TokenCodec.encode(this);
    }
}
