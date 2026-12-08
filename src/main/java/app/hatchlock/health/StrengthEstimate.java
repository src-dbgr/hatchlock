package app.hatchlock.health;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.UncheckedIOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static java.nio.charset.StandardCharsets.US_ASCII;

/**
 * A rough estimate of how many guesses (as bits, log2) a password chosen by a person needs, for the password
 * report (DESIGN.md 9.16). It works on the {@code char[]} only: no {@code String}, no copy that is not wiped
 * (section 7). The estimate is the smallest of:
 * <ul>
 *   <li><b>brute force</b>: length × log2 of the character set the password draws from (lower and upper case
 *       letters, digits, ASCII symbols, anything else);</li>
 *   <li><b>a common password</b>: the password, or its letters before trailing digits and symbols
 *       ({@code Summer2024!}), in any case and with common letter substitutions ({@code p@ssw0rd}), is one of
 *       the 10 000 most common passwords: log2 of its rank, plus a bit for each variation and the guesses for
 *       the trailing part;</li>
 *   <li><b>a repetition</b> ({@code abcabc}, {@code aaaa}): the guesses for one period and the count;</li>
 *   <li><b>a sequence</b> of consecutive characters ({@code abcdef}, {@code 987654}).</li>
 * </ul>
 * Like every estimate it can only see patterns it knows: it never calls a password strong that one of these
 * patterns makes weak, but a password made of words it does not know may be weaker than it says. A generated
 * password is never estimated: its strength is exact ({@code PasswordPolicy#entropyBits}).
 */
public final class StrengthEstimate {

    /** Below this many bits a password is reported as weak: about 10^18 guesses. */
    public static final double WEAK_BELOW_BITS = 60;

    private static final double LOG2_10 = Math.log(10) / Math.log(2);

    private StrengthEstimate() {
    }

    /** The estimate in bits; 0 for an empty password. */
    public static double bits(char[] password) {
        int length = password.length;
        if (length == 0) {
            return 0;
        }
        double best = bruteForce(password, 0, length);
        best = Math.min(best, repetition(password));
        best = Math.min(best, sequence(password));
        best = Math.min(best, CommonPasswords.INSTANCE.bits(password));
        return best;
    }

    /** Whether {@link #bits} is below {@link #WEAK_BELOW_BITS}. */
    public static boolean weak(double bits) {
        return bits < WEAK_BELOW_BITS;
    }

    static double bruteForce(char[] chars, int from, int to) {
        boolean lower = false;
        boolean upper = false;
        boolean digit = false;
        boolean symbol = false;
        boolean other = false;
        for (int i = from; i < to; i++) {
            char c = chars[i];
            if (c >= 'a' && c <= 'z') {
                lower = true;
            } else if (c >= 'A' && c <= 'Z') {
                upper = true;
            } else if (c >= '0' && c <= '9') {
                digit = true;
            } else if (c >= 0x20 && c < 0x7f) {
                symbol = true;
            } else {
                other = true;
            }
        }
        int set = (lower ? 26 : 0) + (upper ? 26 : 0) + (digit ? 10 : 0) + (symbol ? 33 : 0) + (other ? 100 : 0);
        return (to - from) * log2(Math.max(set, 2));
    }

    /** The smallest period that repeats over the whole password: guesses for one period and for the count. */
    static double repetition(char[] chars) {
        int length = chars.length;
        for (int period = 1; period <= length / 2; period++) {
            boolean repeats = true;
            for (int i = period; i < length && repeats; i++) {
                repeats = chars[i] == chars[i - period];
            }
            if (repeats) {
                return bruteForce(chars, 0, period) + log2((double) length / period);
            }
        }
        return Double.MAX_VALUE;
    }

    /** Characters that each differ from the one before by +1 or each by -1 ({@code abcd}, {@code 4321}). */
    static double sequence(char[] chars) {
        int length = chars.length;
        if (length < 3) {
            return Double.MAX_VALUE;
        }
        int step = chars[1] - chars[0];
        if (step != 1 && step != -1) {
            return Double.MAX_VALUE;
        }
        for (int i = 2; i < length; i++) {
            if (chars[i] - chars[i - 1] != step) {
                return Double.MAX_VALUE;
            }
        }
        return log2(95) + 1 + log2(length); // where it starts, its direction, its length
    }

    static double log2(double x) {
        return Math.log(x) / Math.log(2);
    }

    /**
     * The 10 000 most common passwords (lower case), from the list zxcvbn uses: Mark Burnett's ten million
     * passwords, released into the public domain. Kept as 64-bit FNV-1a hashes with their ranks, so that a
     * password is looked up from its {@code char[]} without a {@code String}; a collision could only call a
     * password weak, never strong.
     */
    static final class CommonPasswords {

        static final CommonPasswords INSTANCE = load();

        /** Sorted hashes; {@link #ranks} at the same index, 1 for the most common. */
        private final long[] hashes;
        private final int[] ranks;

        private CommonPasswords(long[] hashes, int[] ranks) {
            this.hashes = hashes;
            this.ranks = ranks;
        }

        private static CommonPasswords load() {
            List<String> words = new ArrayList<>();
            try (InputStream in = StrengthEstimate.class.getResourceAsStream("common-passwords.txt")) {
                if (in == null) {
                    throw new IllegalStateException("common-passwords.txt is missing");
                }
                BufferedReader reader = new BufferedReader(new InputStreamReader(in, US_ASCII));
                for (String line = reader.readLine(); line != null; line = reader.readLine()) {
                    if (!line.isEmpty()) {
                        words.add(line);
                    }
                }
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
            long[][] pairs = new long[words.size()][];
            for (int i = 0; i < words.size(); i++) {
                char[] word = words.get(i).toCharArray();
                pairs[i] = new long[]{hash(word, 0, word.length), i + 1};
            }
            Arrays.sort(pairs, (a, b) -> Long.compare(a[0], b[0]));
            long[] hashes = new long[pairs.length];
            int[] ranks = new int[pairs.length];
            for (int i = 0; i < pairs.length; i++) {
                hashes[i] = pairs[i][0];
                ranks[i] = (int) pairs[i][1];
            }
            return new CommonPasswords(hashes, ranks);
        }

        /** The rank of chars[0..to) (already lower case), or 0. */
        private int rank(char[] chars, int to) {
            int index = Arrays.binarySearch(hashes, hash(chars, 0, to));
            return index < 0 ? 0 : ranks[index];
        }

        /** The guesses for a common password the password is made of, or {@code Double.MAX_VALUE}. */
        double bits(char[] password) {
            int length = password.length;
            char[] lower = new char[length];
            char[] unleet = new char[length];
            try {
                boolean upper = false;
                boolean substituted = false;
                for (int i = 0; i < length; i++) {
                    char c = password[i];
                    char l = Character.toLowerCase(c);
                    upper |= l != c;
                    lower[i] = l;
                    char u = unleet(l);
                    substituted |= u != l;
                    unleet[i] = u;
                }
                // the letters before a trailing run of digits and symbols
                int base = length;
                while (base > 0 && !Character.isLetter(lower[base - 1])) {
                    base--;
                }
                double best = Double.MAX_VALUE;
                double variations = (upper ? 1 : 0);
                best = Math.min(best, match(lower, length, variations));
                if (substituted) {
                    best = Math.min(best, match(unleet, length, variations + 1));
                }
                if (base > 0 && base < length) {
                    double suffix = suffixBits(password, base);
                    best = Math.min(best, match(lower, base, variations) + suffix);
                    best = Math.min(best, match(unleet, base, variations + 1) + suffix);
                }
                return best;
            } finally {
                Arrays.fill(lower, '\0');
                Arrays.fill(unleet, '\0');
            }
        }

        private double match(char[] chars, int to, double variations) {
            int rank = rank(chars, to);
            return rank == 0 ? Double.MAX_VALUE : log2(rank) + 1 + variations;
        }

        private static double suffixBits(char[] password, int from) {
            boolean digits = true;
            for (int i = from; i < password.length; i++) {
                digits &= password[i] >= '0' && password[i] <= '9';
            }
            return (password.length - from) * (digits ? LOG2_10 : log2(10 + 33));
        }

        private static char unleet(char c) {
            return switch (c) {
                case '4', '@' -> 'a';
                case '3' -> 'e';
                case '1', '!' -> 'i';
                case '0' -> 'o';
                case '5', '$' -> 's';
                case '7' -> 't';
                default -> c;
            };
        }

        /** 64-bit FNV-1a over the UTF-16 code units. */
        static long hash(char[] chars, int from, int to) {
            long h = 0xcbf29ce484222325L;
            for (int i = from; i < to; i++) {
                char c = chars[i];
                h ^= c & 0xff;
                h *= 0x100000001b3L;
                h ^= c >>> 8;
                h *= 0x100000001b3L;
            }
            return h;
        }
    }
}
