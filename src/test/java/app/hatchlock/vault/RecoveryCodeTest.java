package app.hatchlock.vault;

import org.junit.jupiter.api.Test;

import java.security.SecureRandom;
import java.util.Arrays;
import java.util.OptionalInt;
import java.util.Random;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The recovery code's encoding (concept 3.3): Crockford base32 of 256 random bits and a 19-bit
 * checksum, 55 characters in 11 groups, read with Crockford's aliases, and the typo localisation.
 * The known answers are in {@code format6-vectors.json} ({@link Format6VectorsTest}).
 */
class RecoveryCodeTest {

    private static final Pattern CANONICAL = Pattern.compile("spmr1:([0-9A-HJKMNP-TV-Z]{5}-){10}[0-9A-HJKMNP-TV-Z]{5}");

    private static String text(RecoveryCode code) {
        return new String(code.text());
    }

    private static byte[] secretOf(String typed) {
        try (RecoveryCode code = RecoveryCode.parse(typed.toCharArray())) {
            return code.secret().clone();
        }
    }

    @Test
    void aGeneratedCodeHas55CharactersIn11GroupsAndReadsBack() {
        SecureRandom random = new SecureRandom();
        for (int i = 0; i < 200; i++) {
            try (RecoveryCode code = RecoveryCode.generate(random)) {
                String text = text(code);
                assertTrue(CANONICAL.matcher(text).matches(), text);
                assertEquals(6 + 55 + 10, text.length());
                assertArrayEquals(code.secret(), secretOf(text));
            }
        }
    }

    @Test
    void readsWithoutPrefixInAnyCaseWithSpacesHyphensAndAliases() {
        byte[] secret = Format6VectorsTest.bytes("recovery secret 1", 32);
        String canonical;
        try (RecoveryCode code = RecoveryCode.ofSecret(secret)) {
            canonical = text(code);
        }
        String digits = canonical.substring(6).replace("-", "");
        assertArrayEquals(secret, secretOf(digits));
        assertArrayEquals(secret, secretOf(digits.toLowerCase()));
        assertArrayEquals(secret, secretOf("SPMR1:" + digits));
        assertArrayEquals(secret, secretOf("  Spmr1: " + canonical.substring(6).replace("-", " ") + "\n"));
        assertArrayEquals(secret, secretOf(canonical.substring(6)));
        // Crockford's aliases: O is 0, I and L are 1, in either case
        String aliased = digits.replace('0', 'O').replaceFirst("1", "I").replace('1', 'l');
        assertArrayEquals(secret, secretOf(aliased));
        assertArrayEquals(secret, secretOf(aliased.toLowerCase()));
    }

    @Test
    void whiteSpaceIsExactlySpaceTabAndLineBreaks() {
        byte[] secret = Format6VectorsTest.bytes("recovery secret 1", 32);
        String canonical;
        try (RecoveryCode code = RecoveryCode.ofSecret(secret)) {
            canonical = text(code);
        }
        String groups = canonical.substring(6);
        assertArrayEquals(secret, secretOf("\t \r\n" + groups.replace("-", "\r\n\t ") + "\n"));
        for (char other : new char[] {' ', ' ', ' ', ' ', '\u000B', '\u000C', '　'}) {
            InvalidRecoveryCodeException e = assertThrows(InvalidRecoveryCodeException.class,
                    () -> RecoveryCode.parse((groups.substring(0, 5) + other + groups.substring(5)).toCharArray()), "U+" + (int) other);
            assertEquals(InvalidRecoveryCodeException.Problem.CHARACTER, e.problem());
            assertEquals(OptionalInt.of(2), e.group());
        }
    }

    @Test
    void refusesUOtherCharactersAndWrongLengthsBeforeAnyKeyDerivation() {
        byte[] secret = Format6VectorsTest.bytes("recovery secret 1", 32);
        String digits;
        try (RecoveryCode code = RecoveryCode.ofSecret(secret)) {
            digits = new String(code.characters());
        }
        InvalidRecoveryCodeException u = assertThrows(InvalidRecoveryCodeException.class,
                () -> RecoveryCode.parse(("U" + digits.substring(1)).toCharArray()));
        assertEquals(InvalidRecoveryCodeException.Problem.CHARACTER, u.problem());
        assertEquals(OptionalInt.of(1), u.group());
        assertTrue(u.getMessage().contains("U is not used"), u.getMessage());
        InvalidRecoveryCodeException star = assertThrows(InvalidRecoveryCodeException.class,
                () -> RecoveryCode.parse((digits.substring(0, 30) + "*" + digits.substring(31)).toCharArray()));
        assertEquals(OptionalInt.of(7), star.group());
        for (String wrong : new String[] {"", digits.substring(1), digits + "0", "spmr1:"}) {
            InvalidRecoveryCodeException e = assertThrows(InvalidRecoveryCodeException.class, () -> RecoveryCode.parse(wrong.toCharArray()));
            assertEquals(InvalidRecoveryCodeException.Problem.LENGTH, e.problem(), wrong);
        }
        // the prefix needs its colon; without it the letters count as the code
        assertEquals(InvalidRecoveryCodeException.Problem.LENGTH, assertThrows(InvalidRecoveryCodeException.class,
                () -> RecoveryCode.parse(("spmr1" + digits).toCharArray())).problem());
    }

    /**
     * A random string of 55 characters passes the checksum with probability 2⁻¹⁹. Every string of
     * 55 characters is exactly one string of 275 bits, i.e. a 256-bit secret and a 19-bit check
     * value, so drawing those two at random samples all strings uniformly.
     */
    @Test
    void theChecksumAcceptsARandomStringWithProbability2ToTheMinus19() {
        Random random = new Random(20261206L);
        byte[] secret = new byte[32];
        int samples = 1 << 23;
        int accepted = 0;
        for (int i = 0; i < samples; i++) {
            random.nextBytes(secret);
            if (RecoveryCode.check(secret) == random.nextInt(1 << RecoveryCode.CHECK_BITS)) {
                accepted++;
            }
        }
        // expected 2^23 / 2^19 = 16; a Poisson count of 16 leaves [4, 36] with probability < 1e-4
        assertTrue(accepted >= 4 && accepted <= 36, "accepted " + accepted + " of " + samples);
    }

    @Test
    void theChecksumCoversEveryBitOfTheSecret() {
        byte[] secret = Format6VectorsTest.bytes("recovery secret 1", 32);
        int check = RecoveryCode.check(secret);
        assertTrue(check >= 0 && check < (1 << 19));
        int changed = 0;
        for (int bit = 0; bit < 256; bit++) {
            byte[] flipped = secret.clone();
            flipped[bit / 8] ^= (byte) (1 << (bit % 8));
            changed += RecoveryCode.check(flipped) != check ? 1 : 0;
        }
        assertEquals(256, changed);
    }

    /**
     * Every single substitution (55 positions × 31 other characters) of a code is either reported
     * as a typo in its own group, or (rarely) without a group, or, with probability 2⁻¹⁹, it is
     * another valid code. A group is never named wrongly: the original character always passes, so
     * the group with the typo always has a candidate.
     */
    @Test
    void pointsToTheGroupOfEverySingleSubstitution() {
        for (String label : new String[] {"recovery secret 1", "recovery secret 2"}) {
            char[] digits;
            try (RecoveryCode code = RecoveryCode.ofSecret(Format6VectorsTest.bytes(label, 32))) {
                digits = code.characters();
            }
            int pointed = 0;
            int unpointed = 0;
            int accepted = 0;
            for (int position = 0; position < 55; position++) {
                for (char c : RecoveryCode.ALPHABET.toCharArray()) {
                    if (c == digits[position]) {
                        continue;
                    }
                    char[] typo = digits.clone();
                    typo[position] = c;
                    try (RecoveryCode other = RecoveryCode.parse(typo)) {
                        accepted++;
                        assertFalse(Arrays.equals(other.characters(), digits));
                        continue;
                    } catch (InvalidRecoveryCodeException e) {
                        assertEquals(InvalidRecoveryCodeException.Problem.CHECKSUM, e.problem());
                        if (e.group().isPresent()) {
                            assertEquals(position / 5 + 1, e.group().getAsInt(), "never the wrong group");
                            assertTrue(e.getMessage().contains("Check group " + (position / 5 + 1) + "."), e.getMessage());
                            pointed++;
                        } else {
                            unpointed++;
                        }
                    }
                }
            }
            assertEquals(55 * 31, pointed + unpointed + accepted);
            // about 1 705 · 2^-19 ≈ 0.3 % of the typos have a second candidate elsewhere
            assertTrue(pointed >= 1680, label + ": pointed " + pointed + ", unpointed " + unpointed + ", accepted " + accepted);
        }
    }

    @Test
    void aliasesCountAsTheirDigitAlsoInATypo() {
        char[] digits;
        try (RecoveryCode code = RecoveryCode.ofSecret(Format6VectorsTest.bytes("recovery secret 2", 32))) {
            digits = code.characters();
        }
        for (int position = 0; position < 55; position++) {
            char original = digits[position];
            char alias = switch (original) {
                case '0' -> 'o';
                case '1' -> 'L';
                default -> Character.toLowerCase(original);
            };
            char[] typed = digits.clone();
            typed[position] = alias;
            RecoveryCode.parse(typed).close(); // the same code
        }
    }

    @Test
    void confirmsGroupsAsTypedWithAliasesAndNothingElse() {
        try (RecoveryCode code = RecoveryCode.ofSecret(Format6VectorsTest.bytes("recovery secret 1", 32))) {
            char[] digits = code.characters();
            for (int group = 1; group <= 11; group++) {
                String exact = new String(digits, (group - 1) * 5, 5);
                assertTrue(code.groupMatches(group, exact.toCharArray()));
                assertTrue(code.groupMatches(group, (" " + exact.toLowerCase().replace('0', 'o') + " ").toCharArray()));
                assertFalse(code.groupMatches(group, exact.substring(1).toCharArray()));
                assertFalse(code.groupMatches(group, (exact + "0").toCharArray()));
                assertFalse(code.groupMatches(group == 11 ? 1 : group + 1, exact.toCharArray())
                        && !exact.equals(new String(digits, (group == 11 ? 0 : group) * 5, 5)));
                assertFalse(code.groupMatches(group, "U****".toCharArray()));
            }
            assertThrows(IllegalArgumentException.class, () -> code.groupMatches(0, "00000".toCharArray()));
            assertThrows(IllegalArgumentException.class, () -> code.groupMatches(12, "00000".toCharArray()));
        }
    }

    @Test
    void aClosedCodeHoldsNoSecret() {
        RecoveryCode code = RecoveryCode.ofSecret(Format6VectorsTest.bytes("recovery secret 1", 32));
        byte[] held = code.secret();
        code.close();
        assertArrayEquals(new byte[32], held);
        assertThrows(IllegalStateException.class, code::text);
    }
}
