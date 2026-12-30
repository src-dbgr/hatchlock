package app.hatchlock.password;

import org.junit.jupiter.api.Test;

import java.math.BigInteger;
import java.util.EnumSet;
import java.util.Set;

import static app.hatchlock.password.CharacterClass.*;
import static org.junit.jupiter.api.Assertions.*;

class PasswordPolicyTest {

    /** Policies that were found strong enough are remembered: a weak one stays refused, whatever was made before it. */
    @Test
    void aWeakPolicyIsRefusedAlsoAfterAStrongOne() {
        for (int i = 0; i < 2; i++) {
            new PasswordPolicy(20, java.util.EnumSet.of(CharacterClass.DIGITS));
            new PasswordPolicy(19, java.util.EnumSet.of(CharacterClass.LOWERCASE));
            org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
                    () -> new PasswordPolicy(19, java.util.EnumSet.of(CharacterClass.DIGITS)));
        }
    }

    @Test
    void inclusionExclusionMatchesHandCalculation() {
        // 36^2 strings, minus those without digits (26^2), minus those without letters (10^2)
        assertEquals(BigInteger.valueOf(520), PasswordPolicy.countValidPasswords(2, EnumSet.of(LOWERCASE, DIGITS)));
    }

    @Test
    void inclusionExclusionMatchesBruteForce() {
        Set<CharacterClass> classes = EnumSet.of(DIGITS, SYMBOLS, UPPERCASE);
        String alphabet = DIGITS.characters() + SYMBOLS.characters() + UPPERCASE.characters();
        int length = 3;
        long valid = 0;
        for (char a : alphabet.toCharArray()) {
            for (char b : alphabet.toCharArray()) {
                for (char c : alphabet.toCharArray()) {
                    String s = "" + a + b + c;
                    if (classes.stream().allMatch(cc -> s.chars().anyMatch(ch -> cc.contains((char) ch)))) {
                        valid++;
                    }
                }
            }
        }
        assertEquals(BigInteger.valueOf(valid), PasswordPolicy.countValidPasswords(length, classes));
    }

    @Test
    void defaultPolicyHas207Point7Bits() {
        assertEquals(207.7056, PasswordPolicy.DEFAULT.entropyBits(), 1e-4);
    }

    @Test
    void log2IsAccurateForHugeNumbers() {
        assertEquals(200.0, PasswordPolicy.log2(BigInteger.TWO.pow(200)), 1e-12);
        assertEquals(Math.log(1000) / Math.log(2), PasswordPolicy.log2(BigInteger.valueOf(1000)), 1e-12);
    }

    @Test
    void alphabetFollowsEnumOrder() {
        PasswordPolicy policy = new PasswordPolicy(20, EnumSet.of(SYMBOLS, LOWERCASE));
        assertEquals(LOWERCASE.characters() + SYMBOLS.characters(), new String(policy.alphabet()));
    }

    @Test
    void satisfiedOnlyIfAllClassesOccurAndNoForeignCharacters() {
        PasswordPolicy policy = new PasswordPolicy(14, EnumSet.of(LOWERCASE, DIGITS));
        assertTrue(policy.isSatisfiedBy("abcdefghijklm1".toCharArray()));
        assertFalse(policy.isSatisfiedBy("abcdefghijklmn".toCharArray()), "digit missing");
        assertFalse(policy.isSatisfiedBy("abcdefghijklM1".toCharArray()), "uppercase not allowed");
        assertFalse(policy.isSatisfiedBy("abc1".toCharArray()), "wrong length");
    }

    @Test
    void weakOrInvalidPoliciesAreRejected() {
        assertThrows(IllegalArgumentException.class, () -> new PasswordPolicy(12, EnumSet.of(DIGITS)), "~40 bits");
        assertThrows(IllegalArgumentException.class, () -> new PasswordPolicy(7, EnumSet.allOf(CharacterClass.class)));
        assertThrows(IllegalArgumentException.class, () -> new PasswordPolicy(129, EnumSet.allOf(CharacterClass.class)));
        assertThrows(IllegalArgumentException.class, () -> new PasswordPolicy(32, EnumSet.noneOf(CharacterClass.class)));
        assertDoesNotThrow(() -> new PasswordPolicy(20, EnumSet.of(DIGITS)), "~66 bits");
    }

    @Test
    void characterClassesAreDisjointAndPrintable() {
        for (CharacterClass a : CharacterClass.values()) {
            for (char c : a.characters().toCharArray()) {
                assertTrue(c > 32 && c < 127, "printable ASCII: " + c);
                for (CharacterClass b : CharacterClass.values()) {
                    assertEquals(a == b, b.contains(c), "disjoint classes: " + c);
                }
            }
        }
    }
}
