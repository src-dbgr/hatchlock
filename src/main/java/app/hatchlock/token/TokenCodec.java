package app.hatchlock.token;

import app.hatchlock.crypto.KdfParameters;
import app.hatchlock.password.CharacterClass;
import app.hatchlock.password.PasswordPolicy;

import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.Base64;
import java.util.EnumSet;
import java.util.Set;

/**
 * Text format of a {@link Token}: {@code "spm1:" + base64url(body || checksum)}.
 * <pre>
 *   body (73 bytes, big endian)
 *     1  version            = 1
 *     4  Argon2 memory KiB
 *     1  Argon2 iterations
 *     1  Argon2 parallelism
 *    32  salt
 *    32  seed
 *     1  password length
 *     1  character classes (bit set, see CharacterClass)
 *   checksum (4 bytes)
 *     first 4 bytes of SHA-256(body)
 * </pre>
 * The checksum only detects typos and truncation when a token is copied by hand
 * (a wrong token is rejected with probability 1 - 2^-32 instead of silently
 * yielding a wrong password). It covers public data only and therefore tells an
 * attacker nothing about the master passphrase.
 */
public final class TokenCodec {

    // format identifier from the original name; never change
    public static final String PREFIX = "spm1:";
    static final int VERSION = 1;
    static final int BODY_LENGTH = 1 + 4 + 1 + 1 + Token.SALT_LENGTH + Token.SEED_LENGTH + 1 + 1;
    static final int CHECKSUM_LENGTH = 4;

    private TokenCodec() {
    }

    public static String encode(Token token) {
        byte[] body = body(token);
        byte[] encoded = ByteBuffer.allocate(BODY_LENGTH + CHECKSUM_LENGTH)
                .put(body)
                .put(checksum(body))
                .array();
        return PREFIX + Base64.getUrlEncoder().withoutPadding().encodeToString(encoded);
    }

    /**
     * Whitespace and line breaks inside the text are ignored, so tokens survive
     * being wrapped by editors or e-mail clients.
     */
    public static Token decode(String text) throws InvalidTokenException {
        String compact = text == null ? "" : text.replaceAll("\\s+", "");
        if (!compact.startsWith(PREFIX)) {
            throw new InvalidTokenException("prefix", "Token must start with \"" + PREFIX + "\"");
        }
        byte[] bytes;
        try {
            bytes = Base64.getUrlDecoder().decode(compact.substring(PREFIX.length()));
        } catch (IllegalArgumentException e) {
            throw new InvalidTokenException("characters", "Token contains invalid characters", e);
        }
        if (bytes.length != BODY_LENGTH + CHECKSUM_LENGTH) {
            throw new InvalidTokenException("length", "Token has the wrong length - incomplete copy?");
        }
        byte[] body = Arrays.copyOf(bytes, BODY_LENGTH);
        byte[] checksum = Arrays.copyOfRange(bytes, BODY_LENGTH, bytes.length);
        if (!MessageDigest.isEqual(checksum, checksum(body))) {
            throw new InvalidTokenException("checksum", "Token checksum does not match - typo in the token?");
        }
        return parseBody(body);
    }

    /**
     * The canonical binary form. It is also the HKDF context of the password, so every
     * single bit of the token influences the result.
     */
    public static byte[] body(Token token) {
        KdfParameters kdf = token.kdf();
        return ByteBuffer.allocate(BODY_LENGTH)
                .put((byte) VERSION)
                .putInt(kdf.memoryKiB())
                .put((byte) kdf.iterations())
                .put((byte) kdf.parallelism())
                .put(token.salt())
                .put(token.seed())
                .put((byte) token.policy().length())
                .put((byte) classesToBits(token.policy().classes()))
                .array();
    }

    private static Token parseBody(byte[] body) throws InvalidTokenException {
        ByteBuffer buffer = ByteBuffer.wrap(body);
        int version = Byte.toUnsignedInt(buffer.get());
        if (version != VERSION) {
            throw new InvalidTokenException("version", "Unsupported token version " + version);
        }
        int memoryKiB = buffer.getInt();
        int iterations = Byte.toUnsignedInt(buffer.get());
        int parallelism = Byte.toUnsignedInt(buffer.get());
        byte[] salt = new byte[Token.SALT_LENGTH];
        buffer.get(salt);
        byte[] seed = new byte[Token.SEED_LENGTH];
        buffer.get(seed);
        int length = Byte.toUnsignedInt(buffer.get());
        int classBits = Byte.toUnsignedInt(buffer.get());
        try {
            KdfParameters kdf = new KdfParameters(memoryKiB, iterations, parallelism);
            PasswordPolicy policy = new PasswordPolicy(length, bitsToClasses(classBits));
            return new Token(kdf, salt, seed, policy);
        } catch (IllegalArgumentException e) {
            throw new InvalidTokenException("parameters", "Token contains unsupported parameters: " + e.getMessage(), e);
        }
    }

    static int classesToBits(Set<CharacterClass> classes) {
        int bits = 0;
        for (CharacterClass characterClass : classes) {
            bits |= characterClass.bit();
        }
        return bits;
    }

    static Set<CharacterClass> bitsToClasses(int bits) {
        Set<CharacterClass> classes = EnumSet.noneOf(CharacterClass.class);
        int known = 0;
        for (CharacterClass characterClass : CharacterClass.values()) {
            known |= characterClass.bit();
            if ((bits & characterClass.bit()) != 0) {
                classes.add(characterClass);
            }
        }
        if ((bits & ~known) != 0) {
            throw new IllegalArgumentException("unknown character class bits " + Integer.toBinaryString(bits));
        }
        return classes;
    }

    private static byte[] checksum(byte[] body) {
        try {
            return Arrays.copyOf(MessageDigest.getInstance("SHA-256").digest(body), CHECKSUM_LENGTH);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is not available", e);
        }
    }
}
