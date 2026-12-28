package app.hatchlock.vault;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.OptionalInt;

import static java.nio.charset.StandardCharsets.US_ASCII;

/**
 * k-of-n recovery shares (docs/vault-format-7.md, 4.4.2; concept recovery-shares): the 32-byte
 * recovery secret {@code S} with its 3-byte digest {@code D} is shared by Shamir's scheme over
 * GF(2^8) ({@link Gf256}), byte by byte, the secret at {@code x = 0} and the shares at
 * {@code x = 1 … n}:
 * <pre>
 *   D = first 3 bytes of SHA-256("spms1-digest" || S)
 *   V = S || D                                                       35 bytes
 *   f(x) = V ⊕ c_1·x ⊕ … ⊕ c_{k−1}·x^{k−1}                           c_i: 35 random bytes each
 *   share i = (setId, k, i, f(i))
 * </pre>
 * Any {@code k} shares give {@code V} back; {@code k − 1} are independent of it. {@code D} detects
 * shares that do not fit together, not forged ones: the recovery slot decides which combined
 * secret is right ({@link #recover}).
 * <p>
 * <b>The combined secret stays in this package.</b> Combining returns {@link RecoveryCode}s only
 * through package-private types; nothing public here returns, prints or names a byte of {@code S},
 * {@code D} or {@code V} (a holder who sees a wrong result could compute the right one, Tompa and
 * Woll). Errors name shares by position. {@code S}, {@code V}, the coefficients and every
 * intermediate value are wiped in {@code finally}.
 * <p>
 * <b>Public versus secret.</b> Indices, thresholds and set ids are public, and so are the Lagrange
 * coefficients computed from them; branches and loop bounds depend only on them and on whether a
 * digest passed. Products with a secret operand use {@link Gf256#mul}, which has no table and no
 * branch. The claim is about the field arithmetic: the text encoding (the alphabet's
 * {@code charAt} and {@code indexOf} when a share is written or read) is the same as that of the
 * recovery code and has the same residual.
 */
final class RecoveryShares {

    /** Domain of the digest hash; never changes. */
    static final byte[] DIGEST_LABEL = "spms1-digest".getBytes(US_ASCII);
    static final int DIGEST_LENGTH = 3;
    /** Candidates tried against the slot (Argon2id runs) at most. */
    static final int MAX_CANDIDATES = 3;

    private RecoveryShares() {
    }

    /** The digest {@code D} of a 32-byte secret. */
    static byte[] digest(byte[] secret) {
        try {
            MessageDigest sha = MessageDigest.getInstance("SHA-256");
            sha.update(DIGEST_LABEL);
            byte[] hash = sha.digest(secret);
            try {
                return Arrays.copyOf(hash, DIGEST_LENGTH);
            } finally {
                Arrays.fill(hash, (byte) 0);
            }
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /** {@code V = S || D}; the caller wipes it. */
    static byte[] value(byte[] secret) {
        byte[] value = Arrays.copyOf(secret, RecoveryShare.VALUE_LENGTH);
        byte[] digest = digest(secret);
        System.arraycopy(digest, 0, value, secret.length, DIGEST_LENGTH);
        Arrays.fill(digest, (byte) 0);
        return value;
    }

    private static void requireParameters(int threshold, int count) {
        if (threshold < RecoveryShare.MIN_THRESHOLD || threshold > count || count > RecoveryShare.MAX_SHARES) {
            throw new IllegalArgumentException("Recovery shares need 2 ≤ k ≤ n ≤ 16");
        }
    }

    // ------------------------------------------------------------------ split

    /**
     * Splits the secret of {@code code} into {@code count} shares, any {@code threshold} of which
     * give it back. Draws from {@code random} in this order: the set id (2 bytes, big-endian, top
     * bit cleared), then {@code c_1 … c_{k−1}} (35 bytes each). Every coefficient is used as drawn,
     * zero included. The caller closes the shares.
     */
    static List<RecoveryShare> split(RecoveryCode code, int threshold, int count, SecureRandom random) {
        requireParameters(threshold, count);
        byte[] id = new byte[2];
        random.nextBytes(id);
        int setId = ((id[0] & 0xFF) << 8 | (id[1] & 0xFF)) & 0x7FFF;
        byte[][] coefficients = new byte[threshold - 1][RecoveryShare.VALUE_LENGTH];
        byte[] value = value(code.secret());
        try {
            for (byte[] coefficient : coefficients) {
                random.nextBytes(coefficient);
            }
            return split(value, setId, threshold, count, coefficients);
        } finally {
            Arrays.fill(value, (byte) 0);
            for (byte[] coefficient : coefficients) {
                Arrays.fill(coefficient, (byte) 0);
            }
        }
    }

    /** The shares of {@code V} for given set id and coefficients (for {@link #split} and the vectors). */
    static List<RecoveryShare> split(byte[] value, int setId, int threshold, int count, byte[][] coefficients) {
        requireParameters(threshold, count);
        if (value.length != RecoveryShare.VALUE_LENGTH || coefficients.length != threshold - 1 || setId >>> 15 != 0) {
            throw new IllegalArgumentException("Not a shared value");
        }
        List<RecoveryShare> shares = new ArrayList<>(count);
        boolean done = false;
        try {
            for (int x = 1; x <= count; x++) {
                byte[] y = new byte[RecoveryShare.VALUE_LENGTH];
                for (int b = 0; b < y.length; b++) {
                    int accumulator = 0; // Horner's rule from the highest coefficient
                    for (int i = coefficients.length - 1; i >= 0; i--) {
                        accumulator = Gf256.mul(accumulator, x) ^ (coefficients[i][b] & 0xFF);
                    }
                    y[b] = (byte) (Gf256.mul(accumulator, x) ^ (value[b] & 0xFF));
                }
                shares.add(new RecoveryShare(setId, threshold, x, y));
            }
            done = true;
            return shares;
        } finally {
            if (!done) {
                shares.forEach(RecoveryShare::close); // nothing half-made survives a failure
            }
        }
    }

    // ------------------------------------------------------------------ interpolation

    /** Lagrange coefficients at {@code at} for the indices {@code xs} (public values only). */
    static int[] lagrange(int[] xs, int at) {
        int[] coefficients = new int[xs.length];
        for (int i = 0; i < xs.length; i++) {
            int numerator = 1;
            int denominator = 1;
            for (int j = 0; j < xs.length; j++) {
                if (j != i) {
                    numerator = Gf256.mul(numerator, at ^ xs[j]);
                    denominator = Gf256.mul(denominator, xs[i] ^ xs[j]);
                }
            }
            coefficients[i] = Gf256.mul(numerator, Gf256.inverse(denominator));
        }
        return coefficients;
    }

    /** The value at {@code at} of the polynomial through {@code points}; the caller wipes it. */
    static byte[] interpolate(List<RecoveryShare> points, int at) {
        int[] xs = new int[points.size()];
        for (int i = 0; i < xs.length; i++) {
            xs[i] = points.get(i).index();
        }
        int[] lambda = lagrange(xs, at);
        byte[] out = new byte[RecoveryShare.VALUE_LENGTH];
        for (int i = 0; i < xs.length; i++) {
            byte[] y = points.get(i).y();
            for (int b = 0; b < out.length; b++) {
                out[b] = (byte) (out[b] ^ Gf256.mul(lambda[i], y[b] & 0xFF));
            }
        }
        return out;
    }

    /** Whether a combined {@code V'} carries the digest of its secret part (constant-time compare). */
    static boolean digestMatches(byte[] value) {
        byte[] secret = Arrays.copyOf(value, SlotKeys.RECOVERY_SECRET_LENGTH);
        byte[] carried = Arrays.copyOfRange(value, secret.length, value.length);
        byte[] digest = digest(secret);
        try {
            return MessageDigest.isEqual(digest, carried);
        } finally {
            Arrays.fill(secret, (byte) 0);
            Arrays.fill(carried, (byte) 0);
            Arrays.fill(digest, (byte) 0);
        }
    }

    /** Whether {@code share} lies on the polynomial through {@code points}. */
    private static boolean onPolynomial(List<RecoveryShare> points, RecoveryShare share) {
        byte[] expected = interpolate(points, share.index());
        try {
            return MessageDigest.isEqual(expected, share.y());
        } finally {
            Arrays.fill(expected, (byte) 0);
        }
    }

    // ------------------------------------------------------------------ combine

    /** A combined value that passed its digest, with the entries on its polynomial. */
    static final class Candidate implements AutoCloseable {
        private final RecoveryCode code;
        private final int[] onPolynomial;
        private final int[] setAside;

        Candidate(RecoveryCode code, int[] onPolynomial, int[] setAside) {
            this.code = code;
            this.onPolynomial = onPolynomial;
            this.setAside = setAside;
        }

        /** The combined secret as a code; stays in this package. */
        RecoveryCode code() {
            return code;
        }

        /** Positions (from 1, as entered) of the shares on this candidate's polynomial. */
        int[] onPolynomial() {
            return onPolynomial.clone();
        }

        /** Its support: the number of entered shares on its polynomial. */
        int support() {
            return onPolynomial.length;
        }

        /** Positions of the shares (duplicates not counted) not on its polynomial. */
        int[] setAside() {
            return setAside.clone();
        }

        @Override
        public void close() {
            code.close();
        }
    }

    /** The outcome of steps 1 to 6: at most three candidates in rank order, and notes. */
    static final class Combination implements AutoCloseable {
        private final List<Candidate> candidates;
        private final int[][] duplicates;
        private final int[][] conflicts;

        Combination(List<Candidate> candidates, int[][] duplicates, int[][] conflicts) {
            this.candidates = List.copyOf(candidates);
            this.duplicates = duplicates;
            this.conflicts = conflicts;
        }

        List<Candidate> candidates() {
            return candidates;
        }

        /** Pairs {dropped position, position of the earlier equal share}. */
        int[][] duplicates() {
            return duplicates;
        }

        /** Pairs of positions with the same index and different values. */
        int[][] conflicts() {
            return conflicts;
        }

        @Override
        public void close() {
            candidates.forEach(Candidate::close);
        }
    }

    /** A candidate value while the subsets are searched. */
    private static final class Found {
        final byte[] value;
        boolean[] on;
        int support;

        Found(byte[] value, boolean[] on) {
            this.value = value;
            this.on = on;
            this.support = count(on);
        }
    }

    private static int count(boolean[] flags) {
        int n = 0;
        for (boolean flag : flags) {
            n += flag ? 1 : 0;
        }
        return n;
    }

    /**
     * Steps 1 to 6 of the combine procedure (4.4.2): drops duplicates, checks the set, marks
     * conflicts, checks that there are enough indices, then either the fast path (no conflicts, the
     * first {@code k} pass the digest and every further share lies on their polynomial) or the search
     * of every {@code k}-subset with distinct indices, in lexicographic order of entry positions.
     * Distinct passing values are candidates, ranked by support (the number of entered shares on
     * their polynomial), ties in the order of their first subset; at most three are returned.
     *
     * @param entered the shares as entered (each read by {@link RecoveryShare#parse}); not closed here
     * @throws RecoverySharesException TOO_MANY, OTHER_SET, THRESHOLD_MISMATCH, NOT_ENOUGH, CONFLICT or DO_NOT_COMBINE
     */
    static Combination combine(List<RecoveryShare> entered) {
        if (entered.isEmpty()) {
            throw new IllegalArgumentException("No shares");
        }
        if (entered.size() > RecoveryShare.MAX_SHARES) {
            throw new RecoverySharesException(RecoverySharesException.Problem.TOO_MANY, new int[0], OptionalInt.empty(),
                    new int[0][], "At most " + RecoveryShare.MAX_SHARES + " shares can be combined.");
        }
        // 1. duplicates
        List<RecoveryShare> kept = new ArrayList<>();
        List<Integer> positions = new ArrayList<>();
        List<int[]> duplicates = new ArrayList<>();
        for (int i = 0; i < entered.size(); i++) {
            RecoveryShare share = entered.get(i);
            int earlier = -1;
            for (int j = 0; j < kept.size() && earlier < 0; j++) {
                if (kept.get(j).sameAs(share)) {
                    earlier = positions.get(j);
                }
            }
            if (earlier >= 0) {
                duplicates.add(new int[] {i + 1, earlier});
            } else {
                kept.add(share);
                positions.add(i + 1);
            }
        }
        // 2. one set
        RecoveryShare first = kept.getFirst();
        for (int i = 1; i < kept.size(); i++) {
            RecoveryShare share = kept.get(i);
            if (share.setIdValue() != first.setIdValue()) {
                throw new RecoverySharesException(RecoverySharesException.Problem.OTHER_SET,
                        new int[] {positions.getFirst(), positions.get(i)}, OptionalInt.empty(), new int[0][],
                        "Share " + positions.get(i) + " belongs to another set (" + share.setId() + ", not "
                                + first.setId() + " as share " + positions.getFirst() + ").");
            }
            if (share.threshold() != first.threshold()) {
                throw new RecoverySharesException(RecoverySharesException.Problem.THRESHOLD_MISMATCH,
                        new int[] {positions.getFirst(), positions.get(i)}, OptionalInt.empty(), new int[0][],
                        "Share " + positions.get(i) + " needs " + share.threshold() + " shares, share "
                                + positions.getFirst() + " needs " + first.threshold() + ": they are not of one set.");
            }
        }
        int k = first.threshold();
        // 3. conflicts
        List<int[]> conflicts = new ArrayList<>();
        for (int i = 0; i < kept.size(); i++) {
            for (int j = i + 1; j < kept.size(); j++) {
                if (kept.get(i).index() == kept.get(j).index()) {
                    conflicts.add(new int[] {positions.get(i), positions.get(j)});
                }
            }
        }
        // 4. enough
        int distinct = (int) kept.stream().mapToInt(RecoveryShare::index).distinct().count();
        if (distinct < k) {
            throw new RecoverySharesException(RecoverySharesException.Problem.NOT_ENOUGH, new int[0],
                    OptionalInt.of(k - distinct), new int[0][],
                    (k - distinct) + (k - distinct == 1 ? " more share is" : " more shares are") + " needed.");
        }
        int[][] duplicatesArray = duplicates.toArray(new int[0][]);
        int[][] conflictsArray = conflicts.toArray(new int[0][]);
        // 5. fast path
        if (conflicts.isEmpty()) {
            Candidate only = fastPath(kept, positions, k);
            if (only != null) {
                return new Combination(List.of(only), duplicatesArray, conflictsArray);
            }
        }
        // 6. every k-subset with distinct indices
        List<Found> found = search(kept, k);
        try {
            if (found.isEmpty()) {
                if (!conflicts.isEmpty()) {
                    int[] named = conflicts.stream().flatMapToInt(Arrays::stream).distinct().sorted().toArray();
                    throw new RecoverySharesException(RecoverySharesException.Problem.CONFLICT, named, OptionalInt.empty(),
                            new int[0][], "Two different shares have the same index: one of them is wrong.");
                }
                throw new RecoverySharesException(RecoverySharesException.Problem.DO_NOT_COMBINE, new int[0],
                        OptionalInt.empty(), new int[0][],
                        "These shares do not combine: at least one of them is wrong. With one more share Hatchlock can tell which.");
            }
            List<Found> ranked = new ArrayList<>(found);
            ranked.sort((a, b) -> Integer.compare(b.support, a.support)); // stable: ties keep the subset order
            List<Candidate> candidates = new ArrayList<>();
            for (Found f : ranked.subList(0, Math.min(MAX_CANDIDATES, ranked.size()))) {
                candidates.add(candidate(f.value, f.on, positions));
            }
            return new Combination(candidates, duplicatesArray, conflictsArray);
        } finally {
            for (Found f : found) {
                Arrays.fill(f.value, (byte) 0);
            }
        }
    }

    private static Candidate candidate(byte[] value, boolean[] on, List<Integer> positions) {
        List<Integer> onList = new ArrayList<>();
        List<Integer> off = new ArrayList<>();
        for (int i = 0; i < on.length; i++) {
            (on[i] ? onList : off).add(positions.get(i));
        }
        byte[] secret = Arrays.copyOf(value, SlotKeys.RECOVERY_SECRET_LENGTH);
        try {
            return new Candidate(RecoveryCode.ofSecret(secret), onList.stream().mapToInt(Integer::intValue).toArray(),
                    off.stream().mapToInt(Integer::intValue).toArray());
        } finally {
            Arrays.fill(secret, (byte) 0);
        }
    }

    /** Step 5; {@code null} if it does not pass. */
    private static Candidate fastPath(List<RecoveryShare> kept, List<Integer> positions, int k) {
        List<RecoveryShare> basis = kept.subList(0, k);
        byte[] value = interpolate(basis, 0);
        try {
            if (!digestMatches(value)) {
                return null;
            }
            for (RecoveryShare further : kept.subList(k, kept.size())) {
                if (!onPolynomial(basis, further)) {
                    return null;
                }
            }
            boolean[] on = new boolean[kept.size()];
            Arrays.fill(on, true);
            return candidate(value, on, positions);
        } finally {
            Arrays.fill(value, (byte) 0);
        }
    }

    /** Step 6: the distinct passing values in the order of their first subset. */
    private static List<Found> search(List<RecoveryShare> kept, int k) {
        int m = kept.size();
        List<Found> found = new ArrayList<>();
        int[] subset = new int[k];
        for (int i = 0; i < k; i++) {
            subset[i] = i;
        }
        while (true) {
            if (distinctIndices(kept, subset)) {
                List<RecoveryShare> points = new ArrayList<>(k);
                for (int i : subset) {
                    points.add(kept.get(i));
                }
                byte[] value = interpolate(points, 0);
                if (digestMatches(value)) {
                    boolean[] on = new boolean[m];
                    for (int j = 0; j < m; j++) {
                        on[j] = onPolynomial(points, kept.get(j));
                    }
                    Found same = null;
                    for (Found f : found) {
                        if (MessageDigest.isEqual(f.value, value)) {
                            same = f;
                        }
                    }
                    if (same == null) {
                        found.add(new Found(value, on));
                    } else {
                        Arrays.fill(value, (byte) 0);
                        if (count(on) > same.support) { // one value, two polynomials: the larger support counts
                            same.on = on;
                            same.support = count(on);
                        }
                    }
                } else {
                    Arrays.fill(value, (byte) 0);
                }
            }
            int i = k - 1;
            while (i >= 0 && subset[i] == m - k + i) {
                i--;
            }
            if (i < 0) {
                return found;
            }
            subset[i]++;
            for (int j = i + 1; j < k; j++) {
                subset[j] = subset[j - 1] + 1;
            }
        }
    }

    private static boolean distinctIndices(List<RecoveryShare> kept, int[] subset) {
        for (int i = 0; i < subset.length; i++) {
            for (int j = i + 1; j < subset.length; j++) {
                if (kept.get(subset[i]).index() == kept.get(subset[j]).index()) {
                    return false;
                }
            }
        }
        return true;
    }

    // ------------------------------------------------------------------ recover (step 7)

    /** The recovery slot, as the recover flow tries a secret against it (Argon2id, {@code SK_R}, the tag). */
    @FunctionalInterface
    interface SlotTrial {
        /** Whether {@code code} opens the slot. Must not keep or show the code. */
        boolean opens(RecoveryCode code);
    }

    /** The secret that opened the slot, and what was set aside on the way. */
    static final class Recovery implements AutoCloseable {
        private final RecoveryCode code;
        private final int[] setAside;
        private final int[][] duplicates;
        private final int trials;

        Recovery(RecoveryCode code, int[] setAside, int[][] duplicates, int trials) {
            this.code = code;
            this.setAside = setAside;
            this.duplicates = duplicates;
            this.trials = trials;
        }

        /** The secret that opened the slot; for the recover flow only. */
        RecoveryCode code() {
            return code;
        }

        /** Positions of the shares that do not fit the shares that opened the slot ({@code INCONSISTENT}). */
        int[] setAside() {
            return setAside.clone();
        }

        int[][] duplicates() {
            return duplicates;
        }

        /** How many candidates were tried against the slot (Argon2id runs). */
        int trials() {
            return trials;
        }

        @Override
        public void close() {
            code.close();
        }
    }

    /**
     * The whole combine procedure (4.4.2, steps 1 to 7): {@link #combine}, then the candidates are
     * tried against the slot in rank order, at most three; the first that opens it wins, and only
     * now are shares named: those not on its polynomial are set aside.
     *
     * @throws RecoverySharesException as {@link #combine}, or TWO_SETS if several candidates were
     *                                 tried and none opened the slot (the groups are named)
     * @throws WrongRecoveryCodeException if the only candidate does not open the slot: the shares
     *                                    are of an older code or of another vault; no share is named
     */
    static Recovery recover(List<RecoveryShare> entered, SlotTrial slot) throws WrongRecoveryCodeException {
        try (Combination combination = combine(entered)) {
            int trials = 0;
            for (Candidate candidate : combination.candidates()) {
                trials++;
                if (slot.opens(candidate.code())) {
                    return new Recovery(RecoveryCode.ofSecret(candidate.code().secret()), candidate.setAside(),
                            combination.duplicates(), trials);
                }
            }
            if (combination.candidates().size() > 1) {
                int[][] groups = combination.candidates().stream().map(Candidate::onPolynomial).toArray(int[][]::new);
                throw new RecoverySharesException(RecoverySharesException.Problem.TWO_SETS, new int[0], OptionalInt.empty(),
                        groups, "These shares form several groups that fit together, and none of them opens this vault."
                                + " Remove the shares you do not trust and try again.");
            }
            throw new WrongRecoveryCodeException();
        }
    }

    // ------------------------------------------------------------------ code or share

    /** What a typed text in the recover field is. */
    enum Form {
        CODE,
        SHARE
    }

    /**
     * Tells a recovery code from a share (4.4.2): a prefix decides; without one, text that starts
     * with the header (set id and threshold) of a share already entered is a share; otherwise 55
     * characters are a code, and 65, or any other number above 55, a share, so that its length
     * error speaks of a share.
     *
     * @param headers the {@link RecoveryShare#header()}s of the shares already entered
     * @throws InvalidRecoveryShareException LENGTH, naming both lengths, for anything else
     */
    static Form formOf(char[] typed, Collection<String> headers) {
        if (RecoveryCode.hasPrefix(typed, RecoveryCode.PREFIX)) {
            return Form.CODE;
        }
        if (RecoveryCode.hasPrefix(typed, RecoveryShare.PREFIX)) {
            return Form.SHARE;
        }
        int length = RecoveryShare.countCharacters(typed);
        if (startsWithHeader(typed, headers)) {
            return Form.SHARE; // checked first: a share with 10 characters missing is still a share
        }
        if (length == RecoveryCode.LENGTH) {
            return Form.CODE;
        }
        if (length > RecoveryCode.LENGTH) {
            return Form.SHARE;
        }
        throw new InvalidRecoveryShareException(InvalidRecoveryShareException.Problem.LENGTH, OptionalInt.empty(),
                "A recovery code has " + RecoveryCode.LENGTH + " characters and a recovery share " + RecoveryShare.LENGTH
                        + "; this has " + length + ".",
                Map.of("length", length, "codeLength", RecoveryCode.LENGTH, "shareLength", RecoveryShare.LENGTH));
    }

    private static boolean startsWithHeader(char[] typed, Collection<String> headers) {
        StringBuilder start = new StringBuilder();
        for (char c : typed) {
            if (start.length() == 4) {
                break;
            }
            if (RecoveryCode.isSeparator(c) || c == '-') {
                continue;
            }
            int value = RecoveryCode.valueOf(c);
            if (value < 0) {
                return false;
            }
            start.append(RecoveryCode.ALPHABET.charAt(value));
        }
        return start.length() == 4 && headers.contains(start.toString());
    }
}
