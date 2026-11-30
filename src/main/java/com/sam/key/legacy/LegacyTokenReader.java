package com.sam.key.legacy;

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
import java.util.Base64;

import static java.nio.charset.StandardCharsets.UTF_8;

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
     * @throws IllegalArgumentException if password, PIN or token do not match
     */
    public String read(String password, long pin, String token) {
        String obfuscated = decrypt(token.strip(), password);
        int[] indexes = clearIndexes(parseIndexes(obfuscated), pin, password);

        char[] reference = shuffle(ALPHABET, convertPinToSeed(Long.toString(pin).toCharArray()));
        char[] alphabet = shuffle(reference, pin);
        StringBuilder result = new StringBuilder();
        for (int index : indexes) {
            if (index < 0 || index >= alphabet.length) {
                throw new IllegalArgumentException("Token does not match PIN / password");
            }
            result.append(alphabet[index]);
        }
        return result.toString();
    }

    /** AES-256-GCM, key = PBKDF2-HMAC-SHA256(password, salt). Layout: iv(96) || salt(16) || ciphertext. */
    private static String decrypt(String token, String password) {
        try {
            ByteBuffer buffer = ByteBuffer.wrap(Base64.getDecoder().decode(token));
            byte[] iv = new byte[GCM_IV_BYTES];
            buffer.get(iv);
            byte[] salt = new byte[PBKDF2_SALT_BYTES];
            buffer.get(salt);
            byte[] cipherText = new byte[buffer.remaining()];
            buffer.get(cipherText);

            PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), salt, PBKDF2_ITERATIONS, 256);
            byte[] keyBytes = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
            spec.clearPassword();
            SecretKey key = new SecretKeySpec(keyBytes, "AES");

            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(GCM_TAG_BITS, iv));
            return new String(cipher.doFinal(cipherText), UTF_8);
        } catch (GeneralSecurityException | RuntimeException e) {
            throw new IllegalArgumentException("Token could not be decrypted: wrong password or corrupted token", e);
        }
    }

    /** The plaintext is base64 of the text "[a, b, c, ...]". */
    private static int[] parseIndexes(String base64) {
        String text = new String(Base64.getDecoder().decode(base64), UTF_8);
        String[] parts = text.replaceAll("[\\[\\]\\s]", "").split(",");
        int[] values = new int[parts.length];
        for (int i = 0; i < parts.length; i++) {
            values[i] = Integer.parseInt(parts[i]);
        }
        return values;
    }

    private static int[] clearIndexes(int[] obfuscated, long pin, String password) {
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

    /** First 8 bytes of SHA3-512(password), big endian. */
    private static long passwordToLong(String password) {
        try {
            byte[] hash = MessageDigest.getInstance("SHA3-512").digest(password.getBytes(UTF_8));
            return ByteBuffer.wrap(hash).getLong();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("SHA3-512 is not available", e);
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
