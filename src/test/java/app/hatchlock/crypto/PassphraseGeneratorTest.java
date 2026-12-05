package app.hatchlock.crypto;

import org.junit.jupiter.api.Test;

import java.io.InputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

class PassphraseGeneratorTest {

    /**
     * SHA-256 of src/main/resources/app/hatchlock/crypto/eff_large_wordlist.txt: the words
     * of https://www.eff.org/files/2016/07/18/eff_large_wordlist.txt (SHA-256 of the download:
     * addd35536511597a02fa0a9ff1e5284677b8883b83e986e43f15a3db996b903e) without the dice
     * numbers, one per line, LF. Any change of the list must be deliberate.
     */
    private static final String WORDLIST_SHA256 = "6d557f0693958fb5e650b68b5bee585eb82cf4da32965505c789e924743bc522";

    @Test
    void theWordListIsTheEffLargeWordlist() throws Exception {
        byte[] file;
        try (InputStream in = PassphraseGenerator.class.getResourceAsStream(PassphraseGenerator.WORDLIST_RESOURCE)) {
            assertNotNull(in, "on the class path");
            file = in.readAllBytes();
        }
        assertEquals(WORDLIST_SHA256, java.util.HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(file)));
        String text = new String(file, UTF_8);
        assertTrue(text.endsWith("\n") && !text.contains("\r"), "LF line ends");
        List<String> lines = text.lines().toList();
        assertEquals(7776, lines.size());
        assertEquals(7776, new HashSet<>(lines).size(), "all unique");
        assertTrue(lines.stream().allMatch(word -> word.matches("[a-z-]+")), "lower case ASCII letters and hyphens");
        assertEquals("abacus", lines.getFirst());
        assertEquals("zoom", lines.getLast());
        assertEquals(lines, PassphraseGenerator.words(), "loaded as stored, in order");
    }

    @Test
    void wordCountSeparatorAndOnlyWordsFromTheList() {
        PassphraseGenerator generator = new PassphraseGenerator(new SecureRandom());
        Set<String> list = Set.copyOf(PassphraseGenerator.words());
        for (int words = PassphraseGenerator.MIN_WORDS; words <= PassphraseGenerator.MAX_WORDS; words++) {
            char[] passphrase = generator.generate(words);
            String text = new String(passphrase);
            // four words of the list contain a hyphen themselves (drop-down, felt-tip, t-shirt, yo-yo)
            List<String> parts = split(text, list);
            assertEquals(words, parts.size(), text);
            assertTrue(list.containsAll(parts), text);
            assertEquals(words - 1 + parts.stream().mapToInt(String::length).sum(), passphrase.length, "no padding");
        }
    }

    @Test
    void joiningWithHyphensLosesNothing() {
        // Four words contain a hyphen. If the first half of one were a list word too, two
        // different draws could give the same text (e.g. "drop" + "down" and "drop-down") and the
        // entropy would be (slightly) lower than stated. None is, so every text has one reading.
        Set<String> list = Set.copyOf(PassphraseGenerator.words());
        List<String> hyphenated = PassphraseGenerator.words().stream().filter(word -> word.contains("-")).toList();
        assertEquals(List.of("drop-down", "felt-tip", "t-shirt", "yo-yo"), hyphenated);
        for (String word : hyphenated) {
            assertFalse(list.contains(word.substring(0, word.indexOf('-'))), word);
        }
    }

    @Test
    void entropyIsExact() {
        assertEquals(12.925, PassphraseGenerator.BITS_PER_WORD, 0.0005);
        assertEquals(Math.log(7776) / Math.log(2), PassphraseGenerator.BITS_PER_WORD, 1e-12);
        assertEquals(77.549, PassphraseGenerator.entropyBits(PassphraseGenerator.DEFAULT_WORDS), 0.001);
        assertEquals(64.624, PassphraseGenerator.entropyBits(5), 0.001);
        assertEquals(129.248, PassphraseGenerator.entropyBits(10), 0.001);
        assertEquals(6, PassphraseGenerator.DEFAULT_WORDS);
    }

    @Test
    void wordCountOutsideFiveToTenIsRefused() {
        PassphraseGenerator generator = new PassphraseGenerator(new SecureRandom());
        for (int words : new int[]{-1, 0, 4, 11, 100}) {
            assertThrows(IllegalArgumentException.class, () -> generator.generate(words), String.valueOf(words));
        }
    }

    @Test
    void theInjectedRandomPicksTheWords() {
        Deque<Integer> indices = new ArrayDeque<>(List.of(0, 7775, 1, 4242, 7774, 2));
        SecureRandom scripted = new SecureRandom() {
            @Override
            public int nextInt(int bound) {
                assertEquals(7776, bound, "one unbiased draw over the whole list per word");
                return indices.removeFirst();
            }
        };
        List<String> words = PassphraseGenerator.words();
        String expected = String.join("-", words.get(0), words.get(7775), words.get(1), words.get(4242), words.get(7774),
                words.get(2));
        assertEquals(expected, new String(new PassphraseGenerator(scripted).generate(6)));
        assertTrue(expected.startsWith("abacus-zoom-abdomen-"), expected);
    }

    @Test
    void sameSeedSamePassphrase() throws NoSuchAlgorithmException {
        assertEquals(new String(new PassphraseGenerator(seeded(42)).generate(6)),
                new String(new PassphraseGenerator(seeded(42)).generate(6)));
        assertNotEquals(new String(new PassphraseGenerator(seeded(42)).generate(6)),
                new String(new PassphraseGenerator(seeded(43)).generate(6)));
    }

    @Test
    void choicesAreSpreadEvenly() throws NoSuchAlgorithmException {
        // 36 000 words into 36 buckets (the first two dice): a chi-square far above 35 degrees
        // of freedom (p < 1e-6 at about 85) would mean a skewed choice
        PassphraseGenerator generator = new PassphraseGenerator(seeded(7));
        List<String> words = PassphraseGenerator.words();
        java.util.Map<String, Integer> index = new java.util.HashMap<>();
        for (int i = 0; i < words.size(); i++) {
            index.put(words.get(i), i);
        }
        int[] buckets = new int[36];
        int samples = 0;
        Set<String> seen = new HashSet<>();
        for (int round = 0; round < 6000; round++) {
            for (String word : split(new String(generator.generate(6)), index.keySet())) {
                buckets[index.get(word) / 216]++;
                seen.add(word);
                samples++;
            }
        }
        double expected = samples / 36.0;
        double chiSquare = 0;
        for (int count : buckets) {
            chiSquare += (count - expected) * (count - expected) / expected;
        }
        assertTrue(chiSquare < 85, "chi-square " + chiSquare);
        assertTrue(seen.size() > 7500, "nearly every word shows up: " + seen.size());
    }

    @Test
    void aMissingOrDamagedListIsAnIllegalStateNotAnError() {
        IllegalStateException missing = assertThrows(IllegalStateException.class, () -> PassphraseGenerator.load("missing.txt"));
        assertEquals("The word list missing.txt is missing.", missing.getMessage());
        IllegalStateException damaged = assertThrows(IllegalStateException.class,
                () -> PassphraseGenerator.load("short_wordlist.txt"));
        assertEquals("The word list short_wordlist.txt is damaged.", damaged.getMessage());
    }

    @Test
    void theCheckRefusesEveryKindOfDamage() {
        List<String> good = PassphraseGenerator.words();
        assertTrue(PassphraseGenerator.isValid(good));
        assertFalse(PassphraseGenerator.isValid(good.subList(1, good.size())), "a word missing");
        java.util.function.Function<String, List<String>> replacingFirst = word -> {
            List<String> copy = new java.util.ArrayList<>(good);
            copy.set(0, word);
            return copy;
        };
        for (String bad : List.of("", "Abacus", "abacüs", "-abacus", "abacus-", "a-b-c", "aba cus", good.get(1), "zzz")) {
            assertFalse(PassphraseGenerator.isValid(replacingFirst.apply(bad)), bad);
        }
        assertTrue(PassphraseGenerator.isValid(replacingFirst.apply("aaa-bb")), "one inner hyphen, still sorted");
    }

    @Test
    void theDrbgWorksAsSource() {
        char[] passphrase = new PassphraseGenerator(Randomness.drbg()).generate(PassphraseGenerator.DEFAULT_WORDS);
        assertTrue(passphrase.length >= 6 * 3 + 5);
        java.util.Arrays.fill(passphrase, '\0'); // the caller wipes
        assertTrue(new String(passphrase).chars().allMatch(c -> c == 0));
    }

    private static SecureRandom seeded(long seed) throws NoSuchAlgorithmException {
        SecureRandom random = SecureRandom.getInstance("SHA1PRNG");
        random.setSeed(seed); // before the first use: deterministic
        return random;
    }

    /**
     * Splits a passphrase into list words: two parts form one word if the list has them as one.
     * Never wrong, see {@link #joiningWithHyphensLosesNothing()}.
     */
    private static List<String> split(String passphrase, Set<String> list) {
        String[] parts = passphrase.split("-", -1);
        java.util.List<String> words = new java.util.ArrayList<>();
        for (int i = 0; i < parts.length; i++) {
            if (i + 1 < parts.length && list.contains(parts[i] + "-" + parts[i + 1])) {
                words.add(parts[i] + "-" + parts[++i]);
            } else {
                words.add(parts[i]);
            }
        }
        return words;
    }
}
