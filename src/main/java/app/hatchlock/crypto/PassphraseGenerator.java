package app.hatchlock.crypto;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static java.nio.charset.StandardCharsets.UTF_8;

/**
 * Suggests a master passphrase: words picked uniformly at random from the EFF Large Wordlist
 * (7776 words), joined with {@code -}, e.g. {@code cradle-unpaved-sulfur-thimble-reborn-glider}.
 * The list is © Electronic Frontier Foundation, used under CC BY 4.0
 * (https://creativecommons.org/licenses/by/4.0/), as EFF's copyright policy offers its original
 * material (https://www.eff.org/copyright; in 2016 the site named CC BY 3.0 US). Source:
 * https://www.eff.org/files/2016/07/18/eff_large_wordlist.txt. Changes: dice numbers removed;
 * words and order unchanged. See NOTICE.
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

    /** The word list once loaded; null before the first use or after a failure. */
    private static volatile List<String> wordlist;
    /** Why the word list could not be loaded; kept so that every later call fails the same way. */
    private static String failure;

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
            throw new app.hatchlock.message.InvalidInputException(app.hatchlock.message.Code.WORD_COUNT, "The number of words must be " + MIN_WORDS
                    + " to " + MAX_WORDS + ".", java.util.Map.of("min", MIN_WORDS, "max", MAX_WORDS));
        }
    }

    /**
     * A new passphrase of {@code words} words; the caller wipes the returned array.
     *
     * @throws IllegalArgumentException unless {@code MIN_WORDS <= words <= MAX_WORDS}
     * @throws IllegalStateException    if the word list is missing or damaged
     */
    public char[] generate(int words) {
        requireWordCount(words);
        List<String> list = words();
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

    /**
     * The word list, in its order; read from the class path once, on first use (not at start).
     *
     * @throws IllegalStateException if it is missing or damaged, on this and every later call
     */
    static List<String> words() {
        List<String> loaded = wordlist;
        if (loaded != null) {
            return loaded;
        }
        synchronized (PassphraseGenerator.class) {
            if (wordlist == null) {
                if (failure != null) {
                    throw new IllegalStateException(failure);
                }
                try {
                    wordlist = load(WORDLIST_RESOURCE);
                } catch (IllegalStateException e) {
                    failure = e.getMessage();
                    throw e;
                }
            }
            return wordlist;
        }
    }

    /**
     * Reads and checks a word list resource next to this class.
     *
     * @throws IllegalStateException if it is missing, unreadable or damaged
     */
    static List<String> load(String resource) {
        try (InputStream in = PassphraseGenerator.class.getResourceAsStream(resource)) {
            if (in == null) {
                throw new IllegalStateException("The word list " + resource + " is missing.");
            }
            BufferedReader reader = new BufferedReader(new InputStreamReader(in, UTF_8));
            List<String> words = new ArrayList<>(WORDLIST_SIZE);
            String line;
            while ((line = reader.readLine()) != null && words.size() <= WORDLIST_SIZE) {
                words.add(line);
            }
            if (!isValid(words)) {
                throw new IllegalStateException("The word list " + resource + " is damaged.");
            }
            return List.copyOf(words);
        } catch (IOException e) {
            throw new IllegalStateException("The word list " + resource + " cannot be read.", e);
        }
    }

    /**
     * Exactly 7776 words of lower case letters, at most one inner hyphen, sorted and therefore
     * unique (the EFF list is in alphabetical order). A damaged list would silently weaken every
     * passphrase. Plain loops: under the non-collecting Epsilon GC a regular expression per word
     * would leave megabytes behind.
     */
    static boolean isValid(List<String> words) {
        if (words.size() != WORDLIST_SIZE) {
            return false;
        }
        String previous = null;
        for (String word : words) {
            if (!isWord(word) || previous != null && previous.compareTo(word) >= 0) {
                return false;
            }
            previous = word;
        }
        return true;
    }

    private static boolean isWord(String word) {
        int hyphens = 0;
        for (int i = 0; i < word.length(); i++) {
            char c = word.charAt(i);
            if (c == '-') {
                if (i == 0 || i == word.length() - 1 || ++hyphens > 1) {
                    return false;
                }
            } else if (c < 'a' || c > 'z') {
                return false;
            }
        }
        return !word.isEmpty();
    }
}
