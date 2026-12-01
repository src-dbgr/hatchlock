package app.hatchlock.password;

import app.hatchlock.crypto.ByteSource;
import org.junit.jupiter.api.Test;

import java.security.SecureRandom;
import java.util.EnumSet;
import java.util.Iterator;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class PasswordEncoderTest {

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final ByteSource RANDOM_BYTES = () -> RANDOM.nextInt(256);

    @Test
    void bytesAboveTheLargestMultipleAreRejected() {
        // n = 90: limit = 256 - 256 % 90 = 180, so 255 and 200 are skipped, 7 is used
        Iterator<Integer> bytes = List.of(255, 200, 7).iterator();
        assertEquals(7, PasswordEncoder.uniformIndex(bytes::next, 90));

        Iterator<Integer> boundary = List.of(180, 179).iterator();
        assertEquals(179 % 90, PasswordEncoder.uniformIndex(boundary::next, 90));
    }

    @Test
    void indexesAreUniform() {
        // Pearson chi-square test, 89 degrees of freedom. P(chi2 > 160) < 1e-5 for a uniform source.
        int n = 90;
        int samples = 900_000;
        long[] counts = new long[n];
        for (int i = 0; i < samples; i++) {
            counts[PasswordEncoder.uniformIndex(RANDOM_BYTES, n)]++;
        }
        double expected = (double) samples / n;
        double chiSquare = 0;
        for (long count : counts) {
            chiSquare += (count - expected) * (count - expected) / expected;
        }
        assertTrue(chiSquare < 160, "chi-square too large: " + chiSquare);
    }

    @Test
    void naiveModuloWouldBeBiased() {
        // Sanity check of the test above: plain "b % 90" favours indexes 0..75 (3 of 256 vs 2 of 256)
        int n = 90;
        long[] counts = new long[n];
        for (int i = 0; i < 900_000; i++) {
            counts[RANDOM_BYTES.nextByte() % n]++;
        }
        assertTrue(counts[0] > counts[89] * 1.3);
    }

    @Test
    void everyPasswordSatisfiesThePolicy() {
        PasswordPolicy policy = new PasswordPolicy(12, EnumSet.allOf(CharacterClass.class));
        for (int i = 0; i < 2_000; i++) {
            assertTrue(policy.isSatisfiedBy(PasswordEncoder.encode(RANDOM_BYTES, policy).characters()));
        }
    }

    @Test
    void sameStreamGivesSamePassword() {
        PasswordPolicy policy = PasswordPolicy.DEFAULT;
        int[] counter = {0};
        int[] counter2 = {0};
        Password a = PasswordEncoder.encode(() -> (counter[0]++ * 37) & 0xFF, policy);
        Password b = PasswordEncoder.encode(() -> (counter2[0]++ * 37) & 0xFF, policy);
        assertTrue(a.matches(b.characters()));
        assertEquals(policy.length(), a.length());
    }

    @Test
    void passwordIsWipedAndNeverPrinted() {
        Password password = PasswordEncoder.encode(RANDOM_BYTES, PasswordPolicy.DEFAULT);
        char[] characters = password.characters();
        assertFalse(password.toString().contains(new String(characters)));
        password.close();
        assertArrayEquals(new char[PasswordPolicy.DEFAULT.length()], characters);
    }
}
