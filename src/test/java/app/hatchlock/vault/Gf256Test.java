package app.hatchlock.vault;

import org.junit.jupiter.api.Test;

import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * GF(2^8) of the recovery shares ({@link Gf256}): the constant-time multiplication equals a
 * table-based reference on all 65 536 pairs, {@code a · a^254 = 1} for every {@code a ≠ 0}, and the
 * implementation holds no table, branch or conditional expression an operand could steer (concept
 * recovery-shares 4.6 and 17).
 */
class Gf256Test {

    /** Log and exponent tables over the generator 3, built by the textbook branching multiplication. */
    private static final int[] EXP = new int[510];
    private static final int[] LOG = new int[256];

    static {
        int x = 1;
        for (int i = 0; i < 255; i++) {
            EXP[i] = x;
            EXP[i + 255] = x;
            LOG[x] = i;
            int doubled = (x & 0x80) != 0 ? ((x << 1) ^ 0x1B) & 0xFF : x << 1;
            x ^= doubled;
        }
    }

    private static int reference(int a, int b) {
        return a == 0 || b == 0 ? 0 : EXP[LOG[a] + LOG[b]];
    }

    @Test
    void everyProductEqualsTheTableReference() {
        for (int a = 0; a < 256; a++) {
            for (int b = 0; b < 256; b++) {
                assertEquals(reference(a, b), Gf256.mul(a, b), a + " * " + b);
            }
        }
    }

    @Test
    void fips197Examples() {
        assertEquals(0xC1, Gf256.mul(0x57, 0x83));
        assertEquals(0x01, Gf256.mul(0x53, 0xCA));
        assertEquals(0xFE, Gf256.mul(0x57, 0x13)); // FIPS 197, 4.2.1
    }

    @Test
    void everyNonZeroElementHasItsInverse() {
        assertEquals(0, Gf256.inverse(0), "the inverse of 0 is defined as 0");
        for (int a = 1; a < 256; a++) {
            assertEquals(1, Gf256.mul(a, Gf256.inverse(a)), "a * a^254 for " + a);
            assertEquals(EXP[(255 - LOG[a]) % 255], Gf256.inverse(a), "inverse of " + a);
        }
    }

    @Test
    void holdsNoTables() {
        for (Field field : Gf256.class.getDeclaredFields()) {
            assertFalse(field.getType().isArray() && Modifier.isStatic(field.getModifiers()), field.toString());
        }
    }

    /**
     * Review aid made executable: outside comments, the source has no array access, no {@code if},
     * no {@code ?:}, no {@code switch} and no {@code while}; the only loops have constant bounds.
     */
    @Test
    void sourceHasNoTableLookupOrDataDependentBranch() throws Exception {
        String source = Files.readString(Path.of("src/main/java/app/hatchlock/vault/Gf256.java"));
        String code = source.replaceAll("(?s)/\\*.*?\\*/", "").replaceAll("//[^\\n]*", "");
        assertFalse(code.contains("["), "array access");
        assertFalse(code.matches("(?s).*\\bif\\b.*"), "if");
        assertFalse(code.contains("?"), "conditional expression");
        assertFalse(code.matches("(?s).*\\b(switch|while)\\b.*"), "switch or while");
        assertTrue(code.contains("round < 8") && code.contains("power < 8"), "fixed loop bounds");
    }
}
