package app.hatchlock.otp;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.Random;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static org.junit.jupiter.api.Assertions.*;

/** The key rule of docs/vault-format-7.md, 11.2: every length 16 to 128, trailing bits zero. */
class Base32KeyTest {

    private static final String ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    /** RFC 4648 base32 without padding. */
    static String encode(byte[] bytes) {
        StringBuilder out = new StringBuilder();
        int buffer = 0;
        int bits = 0;
        for (byte b : bytes) {
            buffer = buffer << 8 | (b & 0xff);
            bits += 8;
            while (bits >= 5) {
                bits -= 5;
                out.append(ALPHABET.charAt((buffer >>> bits) & 31));
            }
        }
        if (bits > 0) {
            out.append(ALPHABET.charAt((buffer << (5 - bits)) & 31));
        }
        return out.toString();
    }

    @Test
    void sixteenCharactersAreTenBytesAndTheTableOfTrailingBitsHolds() {
        int[] trailing = {0, 5, 2, 7, 4, 1, 6, 3}; // by n mod 8 (11.2)
        for (int n = Base32Key.MIN_CHARS; n <= Base32Key.MAX_CHARS; n++) {
            assertEquals(trailing[n % 8], 5 * n % 8, "n = " + n);
        }
        byte[] key = Base32Key.decode("GEZDGNBVGY3TQOJQ".getBytes(US_ASCII), 0, 16);
        assertArrayEquals("1234567890".getBytes(US_ASCII), key);
    }

    @Test
    void everyLengthWithZeroTrailingBitsIsAcceptedAndOneSetBitRefused() {
        Random random = new Random(7);
        for (int length = Base32Key.MIN_CHARS; length <= Base32Key.MAX_CHARS; length++) {
            int n = length;
            int bytes = 5 * n / 8;
            int trailing = 5 * n % 8;
            byte[] key = new byte[bytes];
            random.nextBytes(key);
            // encode() pads the last character with zero bits; for n mod 8 in {1, 3, 6} add whole zero characters
            String encoded = encode(key);
            String text = encoded + "A".repeat(n - encoded.length());
            assertEquals(n, text.length(), "n = " + n);
            assertArrayEquals(key, Base32Key.decode(text.getBytes(US_ASCII), 0, n), "n = " + n);
            if (trailing > 0) {
                // set the lowest trailing bit: the last character's least significant bit
                char last = text.charAt(n - 1);
                String bad = text.substring(0, n - 1) + ALPHABET.charAt(ALPHABET.indexOf(last) | 1);
                assertThrows(InvalidOtpException.class, () -> Base32Key.decode(bad.getBytes(US_ASCII), 0, n),
                        "n = " + n + " with a trailing bit set");
                // and the highest trailing bit
                int highest = 1 << (trailing - 1);
                String high = highest < 32 && trailing <= 5
                        ? text.substring(0, n - 1) + ALPHABET.charAt(ALPHABET.indexOf(last) | highest)
                        : text.substring(0, n - 2) + ALPHABET.charAt(ALPHABET.indexOf(text.charAt(n - 2))
                        | 1 << (trailing - 6)) + last;
                assertThrows(InvalidOtpException.class, () -> Base32Key.decode(high.getBytes(US_ASCII), 0, n),
                        "n = " + n + " with the highest trailing bit set");
            }
        }
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 1, 15, 129, 200})
    void lengthsOutsideTheRangeAreRefused(int n) {
        byte[] text = "A".repeat(n).getBytes(US_ASCII);
        assertThrows(InvalidOtpException.class, () -> Base32Key.decode(text, 0, n));
    }

    @ParameterizedTest
    @ValueSource(strings = {"AAAAAAAAAAAAAAA1", "AAAAAAAAAAAAAAA8", "aAAAAAAAAAAAAAAA", "AAAAAAAAAAAAAAA=",
            "AAAAAAAA AAAAAAA"})
    void charactersOutsideTheAlphabetAreRefused(String text) {
        assertThrows(InvalidOtpException.class, () -> Base32Key.decode(text.getBytes(US_ASCII), 0, text.length()));
    }
}
