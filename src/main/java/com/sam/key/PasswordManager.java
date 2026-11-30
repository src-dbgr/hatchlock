package com.sam.key;

import com.sam.key.crypto.Argon2idKdf;
import com.sam.key.crypto.Hkdf;
import com.sam.key.crypto.KdfParameters;
import com.sam.key.crypto.KeyDerivationFunction;
import com.sam.key.crypto.Secret;
import com.sam.key.password.Password;
import com.sam.key.password.PasswordEncoder;
import com.sam.key.password.PasswordPolicy;
import com.sam.key.token.Token;
import com.sam.key.token.TokenCodec;

import java.nio.ByteBuffer;
import java.security.DrbgParameters;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static java.security.DrbgParameters.Capability.PR_AND_RESEED;

/**
 * Generates tokens and derives passwords from master passphrase + token.
 * <pre>
 *   K        = Argon2id(master, salt, m, t, p)                     512-bit key
 *   password = Encode(HKDF-Expand-SHA512(K, LABEL || body(token)), policy)
 * </pre>
 * Nothing secret is stored anywhere: the token only holds random values and
 * parameters. Because no ciphertext and no check value exists, a stolen token
 * cannot be used to test guesses of the master passphrase offline - every guess
 * yields an equally plausible password. An attacker needs an online oracle (the
 * login of the website), which rate limits apply to.
 */
public final class PasswordManager {

    /** HKDF context label: separates password derivation from any future use of K. */
    static final byte[] PASSWORD_LABEL = "seed-perm-pw-mgr/v1/password\0".getBytes(US_ASCII);

    private final KeyDerivationFunction kdf;
    private final SecureRandom random;

    public PasswordManager(KeyDerivationFunction kdf, SecureRandom random) {
        this.kdf = kdf;
        this.random = random;
    }

    /**
     * Argon2id and a NIST SP 800-90A DRBG with 256-bit security strength that reseeds
     * from the operating system before every request (prediction resistance).
     */
    public static PasswordManager createDefault() {
        try {
            SecureRandom drbg = SecureRandom.getInstance("DRBG",
                    DrbgParameters.instantiation(256, PR_AND_RESEED, "seed-perm-pw-mgr".getBytes(US_ASCII)));
            return new PasswordManager(new Argon2idKdf(), drbg);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("No 256-bit DRBG available", e);
        }
    }

    /**
     * Generates {@code count} new tokens and their passwords. The caller closes every
     * {@link GeneratedPassword} once it has been shown.
     * <p>
     * All tokens of one call share the salt, so Argon2id runs only once. This is safe:
     * the seed alone already makes every password independent.
     */
    public List<GeneratedPassword> generate(Secret master, PasswordPolicy policy, KdfParameters kdfParameters, int count) {
        if (count < 1) {
            throw new IllegalArgumentException("At least one password must be generated");
        }
        byte[] salt = randomBytes(Token.SALT_LENGTH);
        List<GeneratedPassword> result = new ArrayList<>(count);
        try (Secret key = kdf.deriveKey(master, salt, kdfParameters)) {
            for (int i = 0; i < count; i++) {
                Token token = new Token(kdfParameters, salt, randomBytes(Token.SEED_LENGTH), policy);
                result.add(new GeneratedPassword(token, passwordFor(key, token)));
            }
        }
        return result;
    }

    /**
     * Derives the password of a token. A wrong master passphrase yields a different,
     * equally random-looking password - by design, see the class comment.
     */
    public Password derive(Secret master, Token token) {
        try (Secret key = kdf.deriveKey(master, token.salt(), token.kdf())) {
            return passwordFor(key, token);
        }
    }

    private static Password passwordFor(Secret key, Token token) {
        byte[] body = TokenCodec.body(token);
        byte[] info = ByteBuffer.allocate(PASSWORD_LABEL.length + body.length).put(PASSWORD_LABEL).put(body).array();
        // K is already uniformly random, so HKDF-Extract is not needed (RFC 5869, section 3.3)
        try (Hkdf.ExpandStream stream = Hkdf.sha512().expandStream(key.bytes(), info)) {
            return PasswordEncoder.encode(stream, token.policy());
        }
    }

    private byte[] randomBytes(int length) {
        byte[] bytes = new byte[length];
        random.nextBytes(bytes);
        return bytes;
    }

    public record GeneratedPassword(Token token, Password password) implements AutoCloseable {

        @Override
        public void close() {
            password.close();
        }
    }
}
