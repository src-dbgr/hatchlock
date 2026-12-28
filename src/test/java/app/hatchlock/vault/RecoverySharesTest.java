package app.hatchlock.vault;

import org.apache.commons.math3.distribution.ChiSquaredDistribution;
import org.junit.jupiter.api.Test;

import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Random;
import java.util.SplittableRandom;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Properties of the recovery shares (concept recovery-shares 17, "Other tests"); the known answers
 * are in {@link RecoverySharesVectorsTest}.
 */
class RecoverySharesTest {

    private static final SecureRandom RANDOM = new SecureRandom();

    private static RecoveryCode randomCode(Random random) {
        byte[] secret = new byte[32];
        random.nextBytes(secret);
        return RecoveryCode.ofSecret(secret);
    }

    private static List<RecoveryShare> pick(List<RecoveryShare> shares, int... indices) {
        List<RecoveryShare> picked = new ArrayList<>();
        for (int i : indices) {
            picked.add(shares.get(i));
        }
        return picked;
    }

    private static RecoveryShares.Recovery recoverWith(List<RecoveryShare> shares, byte[] secret) throws Exception {
        return RecoveryShares.recover(shares, code -> MessageDigest.isEqual(code.secret(), secret));
    }

    /** All k-subsets of 0 … n−1. */
    private static List<int[]> subsets(int n, int k) {
        List<int[]> out = new ArrayList<>();
        for (int mask = 0; mask < 1 << n; mask++) {
            if (Integer.bitCount(mask) == k) {
                int[] subset = new int[k];
                int at = 0;
                for (int i = 0; i < n; i++) {
                    if ((mask & 1 << i) != 0) {
                        subset[at++] = i;
                    }
                }
                out.add(subset);
            }
        }
        return out;
    }

    @Test
    void everyKSubsetCombinesToTheSecret() throws Exception {
        Random random = new Random(1);
        for (int round = 0; round < 12; round++) {
            int n = 2 + random.nextInt(6);
            int k = 2 + random.nextInt(n - 1);
            try (RecoveryCode code = randomCode(random)) {
                List<RecoveryShare> shares = RecoveryShares.split(code, k, n, RANDOM);
                for (int[] subset : subsets(n, k)) {
                    List<RecoveryShare> chosen = pick(shares, subset);
                    Collections.shuffle(chosen, random);
                    try (RecoveryShares.Recovery recovery = recoverWith(chosen, code.secret())) {
                        assertArrayEquals(code.secret(), recovery.code().secret(), k + " of " + n);
                        assertEquals(1, recovery.trials());
                        assertEquals(0, recovery.setAside().length);
                    }
                }
                for (int[] subset : subsets(n, k - 1)) {
                    RecoverySharesException e = assertThrows(RecoverySharesException.class,
                            () -> RecoveryShares.combine(pick(shares, subset)));
                    assertEquals(RecoverySharesException.Problem.NOT_ENOUGH, e.problem());
                    assertEquals(1, e.needed().getAsInt());
                }
                shares.forEach(RecoveryShare::close);
            }
        }
    }

    /**
     * The counting argument of 4.3: any k − 1 shares and any candidate value V* at x = 0 lie on
     * exactly one polynomial of degree ≤ k − 1, so every V* is equally consistent with the shares.
     */
    @Test
    void kMinusOneSharesFitEveryCandidateValue() {
        Random random = new Random(2);
        for (int round = 0; round < 20; round++) {
            int k = 2 + random.nextInt(6);
            try (RecoveryCode code = randomCode(random)) {
                List<RecoveryShare> shares = RecoveryShares.split(code, k, k + 2, RANDOM);
                byte[] other = new byte[RecoveryShare.VALUE_LENGTH];
                random.nextBytes(other);
                List<RecoveryShare> points = new ArrayList<>(shares.subList(0, k - 1));
                RecoveryShare atZero = new RecoveryShare(0, k, 0, other.clone());
                points.add(atZero);
                // the polynomial through the k − 1 shares and (0, V*) is of degree ≤ k − 1: it passes
                // through the given points and has V* at 0, whatever V* is
                assertArrayEquals(other, RecoveryShares.interpolate(points, 0));
                for (RecoveryShare share : shares.subList(0, k - 1)) {
                    assertArrayEquals(share.y(), RecoveryShares.interpolate(points, share.index()));
                }
                shares.forEach(RecoveryShare::close);
            }
        }
    }

    private static RecoveryShare altered(RecoveryShare share, int at, int delta) {
        byte[] y = share.y().clone();
        y[at] ^= (byte) delta;
        return new RecoveryShare(share.setIdValue(), share.threshold(), share.index(), y);
    }

    @Test
    void anAlteredShareIsDetectedWithKAndNamedWithKPlusOne() throws Exception {
        Random random = new Random(3);
        for (int round = 0; round < 30; round++) {
            int k = 2 + random.nextInt(4);
            try (RecoveryCode code = randomCode(random)) {
                List<RecoveryShare> shares = RecoveryShares.split(code, k, k + 1, RANDOM);
                int victim = random.nextInt(k + 1);
                List<RecoveryShare> entered = new ArrayList<>(shares);
                entered.set(victim, altered(shares.get(victim), random.nextInt(35), 1 + random.nextInt(255)));
                // with exactly k shares (the altered one among them): refused before any slot trial
                List<RecoveryShare> exactly = new ArrayList<>(entered);
                exactly.remove(victim == k ? 0 : k);
                RecoverySharesException e = assertThrows(RecoverySharesException.class, () -> RecoveryShares.combine(exactly));
                assertEquals(RecoverySharesException.Problem.DO_NOT_COMBINE, e.problem());
                assertEquals(0, e.shares().length, "nothing is named with exactly k");
                // with k + 1: recovered, and the altered share is named
                try (RecoveryShares.Recovery recovery = recoverWith(entered, code.secret())) {
                    assertArrayEquals(code.secret(), recovery.code().secret());
                    assertArrayEquals(new int[] {victim + 1}, recovery.setAside());
                }
                shares.forEach(RecoveryShare::close);
            }
        }
    }

    @Test
    void theOutcomeDoesNotDependOnTheOrderExceptForPositions() throws Exception {
        Random random = new Random(4);
        try (RecoveryCode code = randomCode(random)) {
            List<RecoveryShare> shares = RecoveryShares.split(code, 3, 6, RANDOM);
            RecoveryShare bad = altered(shares.get(4), 3, 0x40);
            List<RecoveryShare> entered = new ArrayList<>(shares.subList(0, 4));
            entered.add(bad);
            for (int round = 0; round < 20; round++) {
                Collections.shuffle(entered, random);
                try (RecoveryShares.Recovery recovery = recoverWith(entered, code.secret())) {
                    assertArrayEquals(code.secret(), recovery.code().secret());
                    assertArrayEquals(new int[] {entered.indexOf(bad) + 1}, recovery.setAside());
                }
            }
            shares.forEach(RecoveryShare::close);
        }
    }

    @Test
    void coefficientsAreUsedAsDrawnZeroIncluded() {
        SecureRandom zeros = new SecureRandom() {
            @Override
            public void nextBytes(byte[] bytes) {
                Arrays.fill(bytes, (byte) 0);
            }
        };
        try (RecoveryCode code = randomCode(new Random(5))) {
            List<RecoveryShare> shares = RecoveryShares.split(code, 3, 4, zeros);
            byte[] value = RecoveryShares.value(code.secret());
            for (RecoveryShare share : shares) {
                assertEquals(0, share.setIdValue());
                assertArrayEquals(value, share.y(), "a zero polynomial is not redrawn");
            }
            shares.forEach(RecoveryShare::close);
        }
    }

    @Test
    void theDrawnCoefficientsAreWipedAfterTheSplit() {
        List<byte[]> handedOut = new ArrayList<>();
        SecureRandom recording = new SecureRandom() {
            @Override
            public void nextBytes(byte[] bytes) {
                RANDOM.nextBytes(bytes);
                handedOut.add(bytes);
            }
        };
        try (RecoveryCode code = randomCode(new Random(6))) {
            List<RecoveryShare> shares = RecoveryShares.split(code, 4, 5, recording);
            assertEquals(4, handedOut.size(), "set id, then three coefficients");
            for (byte[] coefficient : handedOut.subList(1, 4)) {
                assertEquals(35, coefficient.length);
                assertArrayEquals(new byte[35], coefficient, "wiped");
            }
            for (RecoveryShare share : shares) {
                share.close();
                assertThrows(IllegalStateException.class, share::y);
            }
        }
    }

    @Test
    void parametersOutsideTwoToSixteenAreRefused() {
        try (RecoveryCode code = randomCode(new Random(7))) {
            for (int[] kn : new int[][] {{1, 3}, {0, 2}, {4, 3}, {2, 17}, {17, 17}}) {
                assertThrows(IllegalArgumentException.class, () -> RecoveryShares.split(code, kn[0], kn[1], RANDOM),
                        kn[0] + " of " + kn[1]);
            }
            RecoveryShares.split(code, 16, 16, RANDOM).forEach(RecoveryShare::close);
            RecoveryShares.split(code, 2, 2, RANDOM).forEach(RecoveryShare::close);
        }
    }

    /** A generated share reads back; its header group is set id, threshold and index. */
    @Test
    void sharesReadBackAndCarryTheirHeader() {
        try (RecoveryCode code = randomCode(new Random(8))) {
            List<RecoveryShare> shares = RecoveryShares.split(code, 10, 16, RANDOM);
            for (RecoveryShare share : shares) {
                String text = new String(share.text());
                assertTrue(text.matches("spms1:([0-9A-HJKMNP-TV-Z]{5}-){12}[0-9A-HJKMNP-TV-Z]{5}"), text);
                assertEquals(share.setId() + "A" + RecoveryCode.ALPHABET.charAt(share.index()), text.substring(6, 11));
                try (RecoveryShare read = RecoveryShare.parse(text.toLowerCase().replace("-", " ").toCharArray())) {
                    assertTrue(read.sameAs(share));
                }
                share.close();
            }
        }
    }

    /**
     * For a fixed secret and k = 2, the bytes of share 1 over 2^20 splits are uniform (chi-squared,
     * 255 degrees of freedom); the same for a second secret. A failure is a bug in the draw.
     */
    @Test
    void shareBytesAreUniformForAFixedSecret() {
        for (byte fill : new byte[] {0x00, (byte) 0xA5}) {
            byte[] secret = new byte[32];
            Arrays.fill(secret, fill);
            long[] counts = new long[256];
            long samples = 0;
            try (RecoveryCode code = RecoveryCode.ofSecret(secret)) {
                for (int i = 0; i < 1 << 20; i++) {
                    List<RecoveryShare> shares = RecoveryShares.split(code, 2, 2, RANDOM);
                    for (byte b : shares.getFirst().y()) {
                        counts[b & 0xFF]++;
                        samples++;
                    }
                    shares.forEach(RecoveryShare::close);
                }
            }
            double expected = samples / 256.0;
            double statistic = 0;
            for (long count : counts) {
                statistic += (count - expected) * (count - expected) / expected;
            }
            double p = 1 - new ChiSquaredDistribution(255).cumulativeProbability(statistic);
            assertTrue(p > 1e-6, "chi-squared " + statistic + ", p = " + p);
        }
    }

    /**
     * Random strings pass the checksum with probability 2^-20 and the header rules besides with
     * 15/32 · 16/32 of that: over 2^23 samples about 8 and about 1.9.
     */
    @Test
    void randomStringsRarelyPassTheReader() {
        SplittableRandom random = new SplittableRandom(9);
        int checksum = 0;
        int accepted = 0;
        int[] values = new int[RecoveryShare.LENGTH];
        for (int i = 0; i < 1 << 23; i++) {
            for (int j = 0; j < values.length; j++) {
                values[j] = random.nextInt(32);
            }
            if (RecoveryShare.checksumMatches(values)) {
                checksum++;
                accepted += RecoveryShare.valid(values) ? 1 : 0;
            }
        }
        assertTrue(checksum <= 30, "checksum passes: " + checksum);
        assertTrue(accepted <= checksum && accepted <= 15, "accepted: " + accepted);
    }

    @Test
    void aTypoIsLocatedInItsGroupMostOfTheTime() {
        Random random = new Random(10);
        int located = 0;
        int rounds = 200;
        try (RecoveryCode code = randomCode(random)) {
            List<RecoveryShare> shares = RecoveryShares.split(code, 3, 5, RANDOM);
            char[] chars = shares.getFirst().characters();
            for (int round = 0; round < rounds; round++) {
                char[] typo = chars.clone();
                int position = random.nextInt(RecoveryShare.LENGTH);
                char replacement;
                do {
                    replacement = RecoveryCode.ALPHABET.charAt(random.nextInt(32));
                } while (replacement == chars[position]);
                typo[position] = replacement;
                InvalidRecoveryShareException e = assertThrows(InvalidRecoveryShareException.class,
                        () -> RecoveryShare.parse(typo));
                assertEquals(InvalidRecoveryShareException.Problem.CHECKSUM, e.problem());
                if (e.group().isPresent()) {
                    assertEquals(position / 5 + 1, e.group().getAsInt(), "a located group is the right one");
                    located++;
                }
            }
            shares.forEach(RecoveryShare::close);
        }
        assertTrue(located > rounds * 9 / 10, "located " + located + " of " + rounds);
    }

    @Test
    void aShareIsNeverReadAsACodeOrTheOtherWayRound() {
        try (RecoveryCode code = randomCode(new Random(11))) {
            List<RecoveryShare> shares = RecoveryShares.split(code, 2, 2, RANDOM);
            char[] share = shares.getFirst().text();
            assertThrows(InvalidRecoveryCodeException.class, () -> RecoveryCode.parse(share));
            assertThrows(InvalidRecoveryShareException.class, () -> RecoveryShare.parse(code.text()));
            assertEquals(RecoveryShares.Form.SHARE, RecoveryShares.formOf(share, List.of()));
            assertEquals(RecoveryShares.Form.CODE, RecoveryShares.formOf(code.text(), List.of()));
            shares.forEach(RecoveryShare::close);
        }
    }

    @Test
    void searchingSixteenSharesOfThresholdEightStaysFast() throws Exception {
        try (RecoveryCode code = randomCode(new Random(12))) {
            List<RecoveryShare> shares = RecoveryShares.split(code, 8, 16, RANDOM);
            List<RecoveryShare> entered = new ArrayList<>(shares);
            entered.set(0, altered(shares.getFirst(), 0, 1)); // defeats the fast path: all 12 870 subsets
            long start = System.nanoTime();
            try (RecoveryShares.Recovery recovery = recoverWith(entered, code.secret())) {
                assertArrayEquals(new int[] {1}, recovery.setAside());
            }
            long millis = (System.nanoTime() - start) / 1_000_000;
            assertTrue(millis < 10_000, "took " + millis + " ms");
            assertFalse(entered.isEmpty());
            shares.forEach(RecoveryShare::close);
        }
    }
}
