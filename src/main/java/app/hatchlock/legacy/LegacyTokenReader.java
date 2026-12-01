package app.hatchlock.legacy;

import app.hatchlock.crypto.Secret;
import app.hatchlock.password.Password;
import org.apache.commons.math3.random.MersenneTwister;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Base64;

/**
 * Reads tokens of the old format (before v1) so their passwords can be migrated.
 * <p>
 * <b>Read-only and frozen.</b> This reproduces the previous algorithm bit for bit,
 * including its quirks (duplicate '=' in the alphabet, lossy PIN-to-seed
 * conversion). It must not be "improved", otherwise old tokens stop working.
 * New passwords are always generated in the v1 format.
 */
public final class LegacyTokenReader {

    private static final char[] ALPHABET = {'i', 'g', 'r', '.', 'u', '$', '&', 'G', '+', 'W', '9', 'C', 'Q', ':', 'w', 'o', 'j', 'L', 'y', 'A', 'O', 'v', 'U', 'Y', 'S', 'z', 'E', 'f', '*', '2', '=', '4', '%', 'B', 'K', 'T', 'm', '@', '!', 'h', 'V', '/', '1', 'l', 'X', '(', '_', 'J', ')', '5', 'a', 'q', 'k', '[', '?', '=', '-', 'n', 'P', 's', '3', 'Z', 'N', 'M', '#', 'R', 'p', ']', '0', '7', 'D', 'x', '8', 't', '6', 'e', 'H', ';', 'I', 'F', 'd', 'b', 'c'};

    private static final int OBFUSCATION_ARRAY_SIZE = 100;
    private static final int RESERVED_ARRAY_INDEXES = 2;

    private static final int GCM_TAG_BITS = 128;
    private static final int GCM_IV_BYTES = 96;
    private static final int PBKDF2_SALT_BYTES = 16;
    private static final int PBKDF2_ITERATIONS = 210_000;

    /**
     * @param password the legacy password; not modified
     * @throws IllegalArgumentException if password, PIN or token do not match
     */
    public Password read(char[] password, long pin, String token) {
        byte[] plaintext = decrypt(token.strip(), password);
        int[] indexes = null;
        char[] reference = null;
        char[] alphabet = null;
        try {
            indexes = clearIndexes(parseIndexes(plaintext), pin, password);
            reference = shuffle(ALPHABET, convertPinToSeed(Long.toString(pin).toCharArray()));
            alphabet = shuffle(reference, pin);
            char[] result = new char[indexes.length];
            for (int i = 0; i < indexes.length; i++) {
                if (indexes[i] < 0 || indexes[i] >= alphabet.length) {
                    Arrays.fill(result, '\0');
                    throw new IllegalArgumentException("Token does not match PIN / password");
                }
                result[i] = alphabet[indexes[i]];
            }
            return new Password(result);
        } finally {
            Arrays.fill(plaintext, (byte) 0);
            if (indexes != null) {
                Arrays.fill(indexes, 0);
            }
            if (reference != null) {
                Arrays.fill(reference, '\0');
            }
            if (alphabet != null) {
                Arrays.fill(alphabet, '\0');
            }
        }
    }

    /**
     * AES-256-GCM, key = PBKDF2-HMAC-SHA256(password, salt). Layout: iv(96) || salt(16) || ciphertext.
     * The JCE keeps internal copies of the AES key that cannot be wiped; acceptable for a
     * migration path whose key protects only the obfuscated legacy indexes.
     */
    private static byte[] decrypt(String token, char[] password) {
        byte[] keyBytes = null;
        PBEKeySpec spec = null;
        try {
            ByteBuffer buffer = ByteBuffer.wrap(Base64.getDecoder().decode(token));
            byte[] iv = new byte[GCM_IV_BYTES];
            buffer.get(iv);
            byte[] salt = new byte[PBKDF2_SALT_BYTES];
            buffer.get(salt);
            byte[] cipherText = new byte[buffer.remaining()];
            buffer.get(cipherText);

            spec = new PBEKeySpec(password, salt, PBKDF2_ITERATIONS, 256);
            keyBytes = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
            SecretKey key = new SecretKeySpec(keyBytes, "AES");

            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(GCM_TAG_BITS, iv));
            return cipher.doFinal(cipherText);
        } catch (GeneralSecurityException | RuntimeException e) {
            throw new IllegalArgumentException("Token could not be decrypted: wrong password or corrupted token", e);
        } finally {
            if (spec != null) {
                spec.clearPassword();
            }
            if (keyBytes != null) {
                Arrays.fill(keyBytes, (byte) 0);
            }
        }
    }

    /** The plaintext is base64 of the ASCII text "[a, b, c, ...]"; parsed without creating Strings. */
    private static int[] parseIndexes(byte[] base64) {
        byte[] text = Base64.getDecoder().decode(base64);
        try {
            int count = 0;
            boolean inNumber = false;
            for (byte b : text) {
                boolean digit = b >= '0' && b <= '9';
                if (digit && !inNumber) {
                    count++;
                }
                inNumber = digit;
            }
            int[] values = new int[count];
            int index = -1;
            inNumber = false;
            for (byte b : text) {
                boolean digit = b >= '0' && b <= '9';
                if (digit) {
                    if (!inNumber) {
                        index++;
                    }
                    values[index] = values[index] * 10 + (b - '0');
                } else if (b != '[' && b != ']' && b != ',' && b != ' ') {
                    throw new IllegalArgumentException("Token has an unexpected format");
                }
                inNumber = digit;
            }
            return values;
        } finally {
            Arrays.fill(text, (byte) 0);
        }
    }

    private static int[] clearIndexes(int[] obfuscated, long pin, char[] password) {
        if (obfuscated.length != OBFUSCATION_ARRAY_SIZE) {
            throw new IllegalArgumentException("Token has an unexpected format");
        }
        int shift = shiftValue(pin + passwordToLong(password));
        int lengthIndex = unshift(obfuscated[0], shift);
        int length = unshift(obfuscated[lengthIndex], shift);
        int start = unshift(obfuscated[1], shift);
        if (start < RESERVED_ARRAY_INDEXES || length == 0 || start + length > OBFUSCATION_ARRAY_SIZE) {
            throw new IllegalArgumentException("Token does not match PIN / password");
        }
        int[] indexes = new int[length];
        for (int i = 0; i < length; i++) {
            indexes[i] = unshift(obfuscated[start + i], shift);
        }
        return indexes;
    }

    private static int unshift(int value, int shift) {
        int index = (value - shift) % OBFUSCATION_ARRAY_SIZE;
        return index < 0 ? index + OBFUSCATION_ARRAY_SIZE : index;
    }

    private static int shiftValue(long seed) {
        long mask = sumDigits(seed) > 0 ? Math.abs(new MersenneTwister(seed).nextLong()) : -1;
        double fraction = (double) mask / (double) Long.MAX_VALUE;
        return (int) Math.ceil(OBFUSCATION_ARRAY_SIZE * fraction);
    }

    private static int sumDigits(long number) {
        long n = Math.abs(number);
        long sum = 0;
        while (n > 0) {
            sum += n % 10;
            n /= 10;
        }
        return (int) sum;
    }

    /** First 8 bytes of SHA3-512(UTF-8(password)), big endian. */
    private static long passwordToLong(char[] password) {
        byte[] utf8 = Secret.encodeUtf8(password);
        byte[] hash = null;
        try {
            hash = MessageDigest.getInstance("SHA3-512").digest(utf8);
            return ByteBuffer.wrap(hash).getLong();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("SHA3-512 is not available", e);
        } finally {
            Arrays.fill(utf8, (byte) 0);
            if (hash != null) {
                Arrays.fill(hash, (byte) 0);
            }
        }
    }

    private static long convertPinToSeed(char[] pin) {
        long seed = 0;
        for (char c : pin) {
            seed += Character.getNumericValue(c);
            seed *= seed;
        }
        return seed;
    }

    /** Fisher-Yates shuffle driven by Mersenne Twister, as java.util.Collections.shuffle does it. */
    private static char[] shuffle(char[] alphabet, long seed) {
        char[] result = alphabet.clone();
        MersenneTwister random = new MersenneTwister(seed);
        for (int i = result.length; i > 1; i--) {
            int j = random.nextInt(i);
            char tmp = result[i - 1];
            result[i - 1] = result[j];
            result[j] = tmp;
        }
        return result;
    }
}
