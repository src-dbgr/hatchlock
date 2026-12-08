package app.hatchlock.health;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class StrengthEstimateTest {

    private static double bits(String password) {
        return StrengthEstimate.bits(password.toCharArray());
    }

    @Test
    void commonPasswordsAndTheirVariationsAreWeak() {
        assertTrue(bits("123456") < 3, "the most common password");
        assertTrue(bits("password") < 4);
        assertTrue(bits("Password") < 5, "a capital costs a bit");
        assertTrue(bits("p@ssw0rd") < 6, "substitutions cost a bit");
        assertTrue(bits("Summer2024!") < 40, "a common word with digits and a symbol after it");
        assertTrue(bits("dragon1234") < 30);
        for (String weak : new String[]{"123456", "password", "qwerty", "Summer2024!", "P@ssw0rd123"}) {
            assertTrue(StrengthEstimate.weak(bits(weak)), weak);
        }
    }

    @Test
    void repetitionsAndSequencesAreWeak() {
        assertTrue(bits("aaaaaaaaaaaaaaaaaaaa") < 10, "one character, repeated");
        assertTrue(bits("xK9#xK9#xK9#xK9#") < 30, "a period of four");
        assertTrue(bits("abcdefghijklmnop") < 12);
        assertTrue(bits("9876543210") < 12);
    }

    @Test
    void randomPasswordsAreRatedByTheirCharacterSet() {
        assertEquals(12 * StrengthEstimate.log2(26), bits("qhzvbmxkjwtr"), 1e-9, "lower case only");
        assertEquals(16 * StrengthEstimate.log2(95), bits("t7#Kq9!zR2@mW4$x"), 1e-9, "all four classes");
        assertFalse(StrengthEstimate.weak(bits("t7#Kq9!zR2@mW4$x")));
        assertTrue(StrengthEstimate.weak(bits("t7#Kq9!z")), "8 random characters are below 60 bits");
        assertEquals(4 * StrengthEstimate.log2(100), bits("äöüé"), 1e-9, "letters outside ASCII");
        assertEquals(0, bits(""));
    }
}
