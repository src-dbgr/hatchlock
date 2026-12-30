package app.hatchlock.password;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;

/**
 * Length and character classes of a password. A valid password consists only of
 * characters from the selected classes and contains at least one of each.
 *
 * @param length  number of characters
 * @param classes selected character classes (at least one)
 */
public record PasswordPolicy(int length, Set<CharacterClass> classes) {

    public static final int MIN_LENGTH = 8;
    public static final int MAX_LENGTH = 128;

    /** Below this, a password is guessable with today's resources and is rejected. */
    public static final double MIN_ENTROPY_BITS = 64;

    /** Above this, a password withstands even Grover search (half the bits) with a large margin. */
    public static final double RECOMMENDED_ENTROPY_BITS = 128;

    /**
     * Policies already found strong enough, by class bits and length. Every token of a vault is read with its policy, again
     * and again, and the exact count allocates about 15 KiB of large integers, which the app's JVM never frees. A race
     * between threads only computes it once more.
     */
    private static final boolean[][] STRONG_ENOUGH = new boolean[1 << CharacterClass.values().length][MAX_LENGTH + 1];

    /** 32 characters from all classes: ~208 bits. */
    public static final PasswordPolicy DEFAULT = new PasswordPolicy(32, EnumSet.allOf(CharacterClass.class));

    public PasswordPolicy {
        if (classes == null || classes.isEmpty()) {
            throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.CHARACTER_CLASS_REQUIRED, "At least one character class is required");
        }
        classes = Collections.unmodifiableSet(EnumSet.copyOf(classes));
        if (length < MIN_LENGTH || length > MAX_LENGTH) {
            throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.POLICY_LENGTH, "Length must be between " + MIN_LENGTH + " and "
                    + MAX_LENGTH + ", was " + length, java.util.Map.of("min", MIN_LENGTH, "max", MAX_LENGTH, "length", length));
        }
        int bits = classes.stream().mapToInt(CharacterClass::bit).reduce(0, (x, y) -> x | y);
        if (!STRONG_ENOUGH[bits][length] && entropyBits(length, classes) < MIN_ENTROPY_BITS) {
            throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.POLICY_TOO_WEAK, "Policy is too weak (< " + (int) MIN_ENTROPY_BITS
                    + " bits), use more characters or classes", java.util.Map.of("bits", (int) MIN_ENTROPY_BITS));
        }
        STRONG_ENOUGH[bits][length] = true;
    }

    /**
     * The alphabet: all characters of the selected classes, in enum order.
     */
    public char[] alphabet() {
        StringBuilder alphabet = new StringBuilder();
        for (CharacterClass characterClass : classes) { // EnumSet iterates in declaration order
            alphabet.append(characterClass.characters());
        }
        return alphabet.toString().toCharArray();
    }

    /**
     * @return true if every character is allowed and every class occurs at least once
     */
    public boolean isSatisfiedBy(char[] password) {
        if (password.length != length) {
            return false;
        }
        Set<CharacterClass> seen = EnumSet.noneOf(CharacterClass.class);
        for (char c : password) {
            CharacterClass owner = classOf(c);
            if (owner == null) {
                return false;
            }
            seen.add(owner);
        }
        return seen.equals(classes);
    }

    /**
     * Exact entropy in bits: log2 of the number of valid passwords.
     * <p>
     * Since passwords are drawn uniformly from the set of valid passwords, this is
     * exactly the Shannon entropy. By inclusion-exclusion over the classes that are
     * missing, with n = alphabet size and |S| = number of characters in the classes S:
     * <pre>
     *   N = sum over all subsets S of classes:  (-1)^|S| * (n - |S|)^length
     * </pre>
     */
    public double entropyBits() {
        return entropyBits(length, classes);
    }

    private static double entropyBits(int length, Set<CharacterClass> classes) {
        return log2(countValidPasswords(length, classes));
    }

    static BigInteger countValidPasswords(int length, Set<CharacterClass> classes) {
        List<CharacterClass> list = new ArrayList<>(classes);
        int alphabetSize = list.stream().mapToInt(CharacterClass::size).sum();
        BigInteger count = BigInteger.ZERO;
        for (int subset = 0; subset < (1 << list.size()); subset++) {
            int excluded = 0;
            for (int i = 0; i < list.size(); i++) {
                if ((subset & (1 << i)) != 0) {
                    excluded += list.get(i).size();
                }
            }
            BigInteger term = BigInteger.valueOf(alphabetSize - excluded).pow(length);
            count = Integer.bitCount(subset) % 2 == 0 ? count.add(term) : count.subtract(term);
        }
        return count;
    }

    /** log2 for arbitrarily large integers, accurate to double precision. */
    static double log2(BigInteger value) {
        int shift = Math.max(0, value.bitLength() - 63);
        return shift + Math.log(value.shiftRight(shift).doubleValue()) / Math.log(2);
    }

    private CharacterClass classOf(char c) {
        for (CharacterClass characterClass : classes) {
            if (characterClass.contains(c)) {
                return characterClass;
            }
        }
        return null;
    }
}
