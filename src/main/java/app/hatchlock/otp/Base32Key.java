package app.hatchlock.otp;

import java.util.Arrays;

/**
 * The key of a one-time code field (docs/vault-format-7.md, 11.2): {@code n} characters of the
 * base32 alphabet of RFC 4648 (upper case, no padding), 16 &le; n &le; 128. Each character is 5
 * bits, most significant first; the key is the first {@code floor(5n / 8)} bytes of these bits,
 * and the remaining {@code 5n mod 8} bits must be zero. Every {@code n} in the range is allowed,
 * also those that padding would never produce, as long as the trailing bits are zero.
 * <p>
 * Works on bytes and returns the key in an owned array, so that the key never becomes a String.
 */
public final class Base32Key {

    public static final int MIN_CHARS = 16;
    public static final int MAX_CHARS = 128;

    private Base32Key() {
    }

    /** The value of a base32 character, or -1 if it is not one (upper case only). */
    static int value(byte c) {
        if (c >= 'A' && c <= 'Z') {
            return c - 'A';
        }
        if (c >= '2' && c <= '7') {
            return c - '2' + 26;
        }
        return -1;
    }

    /**
     * Decodes {@code length} characters from {@code offset}. The input is not modified.
     *
     * @return the key, an owned array the caller wipes
     * @throws InvalidOtpException if the length is out of range, a character is not in the
     *                             alphabet, or the trailing bits are not zero
     */
    public static byte[] decode(byte[] text, int offset, int length) {
        if (length < MIN_CHARS || length > MAX_CHARS) {
            throw new InvalidOtpException(app.hatchlock.message.Code.OTP_KEY_LENGTH, "The key must have " + MIN_CHARS
                    + " to " + MAX_CHARS + " base32 characters (A-Z, 2-7), not " + length,
                    java.util.Map.of("min", MIN_CHARS, "max", MAX_CHARS, "length", length));
        }
        byte[] key = new byte[length * 5 / 8];
        boolean done = false;
        try {
            int buffer = 0;
            int bits = 0;
            int index = 0;
            for (int i = 0; i < length; i++) {
                int v = value(text[offset + i]);
                if (v < 0) {
                    throw new InvalidOtpException(app.hatchlock.message.Code.OTP_KEY_CHARACTERS,
                            "The key may contain only the base32 characters A-Z and 2-7");
                }
                buffer = (buffer << 5) | v;
                bits += 5;
                if (bits >= 8) {
                    bits -= 8;
                    key[index++] = (byte) (buffer >>> bits);
                    buffer &= (1 << bits) - 1;
                }
            }
            if (buffer != 0) { // the remaining 5n mod 8 bits
                throw new InvalidOtpException(app.hatchlock.message.Code.OTP_KEY_CHARACTERS, "The key is not valid base32: its last character has bits set that"
                        + " belong to no byte");
            }
            done = true;
            return key;
        } finally {
            if (!done) {
                Arrays.fill(key, (byte) 0);
            }
        }
    }

    /** Whether the characters form a key32: the alphabet, the length and zero trailing bits. */
    static void check(byte[] text, int offset, int length) {
        Arrays.fill(decode(text, offset, length), (byte) 0);
    }
}
