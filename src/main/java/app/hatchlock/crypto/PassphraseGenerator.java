package app.hatchlock.crypto;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.UncheckedIOException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;

import static java.nio.charset.StandardCharsets.UTF_8;

/**
 * Suggests a master passphrase: words picked uniformly at random from the EFF Large Wordlist
 * (7776 words, by the Electronic Frontier Foundation, CC BY 3.0 US; see NOTICE), joined with
 * {@code -}, e.g. {@code cradle-unpaved-sulfur-thimble-reborn-glider}.
 * <p>
 * Every word is an independent, unbiased choice ({@link SecureRandom#nextInt(int)} rejects
 * the values that would favour some words), so the strength is exact and needs no estimate:
 * {@code words * log2(7776)}, about 12.925 bits per word, 77.5 bits for the default of six.
 * <p>
 * The passphrase is built straight into a {@code char[]} that the caller owns and wipes; it
 * never becomes a {@link String}. The words themselves are public, only the choice is secret.
 */
public final class PassphraseGenerator {

    /** Words in the EFF Large Wordlist (6^5: five dice per word). */
    public static final int WORDLIST_SIZE = 7776;
    public static final int MIN_WORDS = 5;
    public static final int DEFAULT_WORDS = 6;
    public static final int MAX_WORDS = 10;
    public static final char SEPARATOR = '-';
    /** log2(7776) ≈ 12.925 */
    public static final double BITS_PER_WORD = Math.log(WORDLIST_SIZE) / Math.log(2);

    static final String WORDLIST_RESOURCE = "eff_large_wordlist.txt";

    private final SecureRandom random;

    /** @param random the source of randomness, {@link Randomness#drbg()} outside of tests */
    public PassphraseGenerator(SecureRandom random) {
        this.random = random;
    }

    /** Exact strength of a passphrase of {@code words} randomly chosen words, in bits. */
    public static double entropyBits(int words) {
        return words * BITS_PER_WORD;
    }

    /**
     * @throws IllegalArgumentException unless {@code MIN_WORDS <= words <= MAX_WORDS}
     */
    public static void requireWordCount(int words) {
        if (words < MIN_WORDS || words > MAX_WORDS) {
            throw new IllegalArgumentException("The number of words must be " + MIN_WORDS + " to " + MAX_WORDS + ".");
        }
    }

    /**
     * A new passphrase of {@code words} words; the caller wipes the returned array.
     *
     * @throws IllegalArgumentException unless {@code MIN_WORDS <= words <= MAX_WORDS}
     */
    public char[] generate(int words) {
        requireWordCount(words);
        List<String> list = Wordlist.WORDS;
        int[] chosen = new int[words];
        try {
            int length = words - 1; // separators
            for (int i = 0; i < words; i++) {
                chosen[i] = random.nextInt(WORDLIST_SIZE);
                length += list.get(chosen[i]).length();
            }
            char[] passphrase = new char[length];
            int offset = 0;
            for (int i = 0; i < words; i++) {
                if (i > 0) {
                    passphrase[offset++] = SEPARATOR;
                }
                String word = list.get(chosen[i]);
                word.getChars(0, word.length(), passphrase, offset);
                offset += word.length();
            }
            return passphrase;
        } finally {
            Arrays.fill(chosen, 0);
        }
    }

    /** The word list, in its order; read from the class path once, on first use. */
    static List<String> words() {
        return Wordlist.WORDS;
    }

    /** Lazy holder: the list is read when a passphrase is first generated, not at start. */
    private static final class Wordlist {
        static final List<String> WORDS = load();

        private static List<String> load() {
            try (InputStream in = PassphraseGenerator.class.getResourceAsStream(WORDLIST_RESOURCE)) {
                if (in == null) {
                    throw new IllegalStateException("The word list " + WORDLIST_RESOURCE + " is missing");
                }
                BufferedReader reader = new BufferedReader(new InputStreamReader(in, UTF_8));
                List<String> words = new ArrayList<>(WORDLIST_SIZE);
                String line;
                while ((line = reader.readLine()) != null) {
                    words.add(line);
                }
                validate(words);
                return List.copyOf(words);
            } catch (IOException e) {
                throw new UncheckedIOException("The word list cannot be read", e);
            }
        }

        /** A damaged list would silently weaken every passphrase: refuse it instead. */
        private static void validate(List<String> words) {
            if (words.size() != WORDLIST_SIZE || new HashSet<>(words).size() != WORDLIST_SIZE
                    || !words.stream().allMatch(word -> word.matches("[a-z]+(-[a-z]+)?"))) {
                throw new IllegalStateException("The word list " + WORDLIST_RESOURCE + " is damaged");
            }
        }
    }
}
