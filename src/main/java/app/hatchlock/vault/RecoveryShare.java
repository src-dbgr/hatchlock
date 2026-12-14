package app.hatchlock.vault;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.Map;
import java.util.OptionalInt;

import static java.nio.charset.StandardCharsets.US_ASCII;

/**
 * One recovery share (docs/vault-format-7.md, 4.4.2; concept recovery-shares 5): a point of the
 * polynomial that shares the recovery secret, written as 65 characters of Crockford base32 in 13
 * groups of 5:
 * <pre>
 *   bits  = setId (15) || k (5) || x (5) || y (280) || check (20)          325 bits, most significant first
 *   check = first 20 bits of SHA-256("spms1-share" || setId (2, big-endian) || k (1) || x (1) || y (35))
 *   text  = "spms1:" || 13 groups of 5 characters joined by "-"
 * </pre>
 * Group 1 is the readable header: three characters of set id, the threshold {@code k} and the
 * index {@code x}. The share is read with the rules of the recovery code ({@link RecoveryCode}):
 * optional prefix in any case, white space and hyphens ignored, either case, {@code O} as 0,
 * {@code I} and {@code L} as 1, and a typo located by group. A share alone reveals nothing about
 * the secret; {@code y} is still held as a secret of its holder and wiped by {@link #close()}.
 */
public final class RecoveryShare implements AutoCloseable {

    /** Prefix of the canonical text; may be omitted when typing. */
    public static final String PREFIX = "spms1:";
    /** Groups, characters per group, characters of a share. */
    public static final int GROUPS = 13;
    public static final int GROUP_LENGTH = 5;
    public static final int LENGTH = GROUPS * GROUP_LENGTH;
    /** Bytes of {@code y}: the 32-byte secret and its 3-byte digest. */
    static final int VALUE_LENGTH = SlotKeys.RECOVERY_SECRET_LENGTH + 3;
    /** Lowest and highest threshold and index. */
    public static final int MIN_THRESHOLD = 2;
    public static final int MAX_SHARES = 16;
    static final int SET_ID_BITS = 15;
    static final int CHECK_BITS = 20;
    private static final int Y_OFFSET = SET_ID_BITS + 5 + 5;
    private static final int CHECK_OFFSET = Y_OFFSET + VALUE_LENGTH * 8;
    /** Domain of the checksum hash; never changes. */
    static final byte[] CHECK_LABEL = "spms1-share".getBytes(US_ASCII);

    private final int setId;
    private final int threshold;
    private final int index;
    private final byte[] y;
    private boolean closed;

    /** Takes ownership of {@code y}. Bounds are the caller's (the reader checks them). */
    RecoveryShare(int setId, int threshold, int index, byte[] y) {
        if (y.length != VALUE_LENGTH || setId < 0 || setId >= 1 << SET_ID_BITS) {
            throw new IllegalArgumentException("Not a recovery share");
        }
        this.setId = setId;
        this.threshold = threshold;
        this.index = index;
        this.y = y;
    }

    /** The 15-bit set id. */
    public int setIdValue() {
        return setId;
    }

    /** The set id as printed: the first three characters of the share. */
    public String setId() {
        char[] chars = new char[3];
        for (int i = 0; i < 3; i++) {
            chars[i] = RecoveryCode.ALPHABET.charAt((setId >>> (10 - 5 * i)) & 31);
        }
        return new String(chars);
    }

    /** The first four characters: set id and threshold; the same on every share of a set. */
    public String header() {
        return setId() + RecoveryCode.ALPHABET.charAt(threshold & 31);
    }

    /** {@code k}: how many shares give the secret. */
    public int threshold() {
        return threshold;
    }

    /** {@code x}: 1 to 16. */
    public int index() {
        return index;
    }

    /** The 35 bytes of {@code y}. Not a copy: do not modify. */
    byte[] y() {
        requireOpen();
        return y;
    }

    /** Whether {@code other} is the same share (all fields; {@code y} compared in constant time). */
    boolean sameAs(RecoveryShare other) {
        return setId == other.setId && threshold == other.threshold && index == other.index
                && MessageDigest.isEqual(y(), other.y());
    }

    /** The 20-bit checksum of the fields of a share. */
    static int check(int setId, int threshold, int index, byte[] y) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update(CHECK_LABEL);
            digest.update(new byte[] {(byte) (setId >>> 8), (byte) setId, (byte) threshold, (byte) index});
            byte[] hash = digest.digest(y);
            try {
                return ((hash[0] & 0xFF) << 12) | ((hash[1] & 0xFF) << 4) | ((hash[2] & 0xFF) >>> 4);
            } finally {
                Arrays.fill(hash, (byte) 0);
            }
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    // ------------------------------------------------------------------ bits

    private static void put(int[] values, int at, int value, int width) {
        for (int b = 0; b < width; b++) {
            int position = at + b;
            values[position / 5] |= ((value >>> (width - 1 - b)) & 1) << (4 - position % 5);
        }
    }

    private static int get(int[] values, int at, int width) {
        int result = 0;
        for (int b = 0; b < width; b++) {
            int position = at + b;
            result = (result << 1) | ((values[position / 5] >>> (4 - position % 5)) & 1);
        }
        return result;
    }

    /** The 65 values (0..31) of a share with these fields, including its checksum. */
    static int[] values(int setId, int threshold, int index, byte[] y, int check) {
        int[] values = new int[LENGTH];
        put(values, 0, setId, SET_ID_BITS);
        put(values, SET_ID_BITS, threshold, 5);
        put(values, SET_ID_BITS + 5, index, 5);
        for (int i = 0; i < y.length; i++) {
            put(values, Y_OFFSET + 8 * i, y[i] & 0xFF, 8);
        }
        put(values, CHECK_OFFSET, check, CHECK_BITS);
        return values;
    }

    private static byte[] yOf(int[] values) {
        byte[] y = new byte[VALUE_LENGTH];
        for (int i = 0; i < y.length; i++) {
            y[i] = (byte) get(values, Y_OFFSET + 8 * i, 8);
        }
        return y;
    }

    /** Whether 65 values carry a matching checksum. */
    static boolean checksumMatches(int[] values) {
        byte[] y = yOf(values);
        try {
            return check(get(values, 0, SET_ID_BITS), get(values, SET_ID_BITS, 5), get(values, SET_ID_BITS + 5, 5), y)
                    == get(values, CHECK_OFFSET, CHECK_BITS);
        } finally {
            Arrays.fill(y, (byte) 0);
        }
    }

    private static boolean thresholdValid(int threshold) {
        return threshold >= MIN_THRESHOLD && threshold <= MAX_SHARES;
    }

    private static boolean indexValid(int index) {
        return index >= 1 && index <= MAX_SHARES;
    }

    /** Whether 65 values pass the checksum and the header rules: what a reader accepts. */
    static boolean valid(int[] values) {
        return thresholdValid(get(values, SET_ID_BITS, 5)) && indexValid(get(values, SET_ID_BITS + 5, 5))
                && checksumMatches(values);
    }

    // ------------------------------------------------------------------ text

    /** The 65 characters, without prefix and separators; the caller wipes them. */
    char[] characters() {
        int[] values = values(setId, threshold, index, y(), check(setId, threshold, index, y()));
        char[] chars = new char[LENGTH];
        for (int i = 0; i < LENGTH; i++) {
            chars[i] = RecoveryCode.ALPHABET.charAt(values[i]);
        }
        Arrays.fill(values, 0);
        return chars;
    }

    /** The canonical text: {@code spms1:XXXXX-XXXXX-…} (6 + 65 + 12 characters); the caller wipes it. */
    public char[] text() {
        char[] chars = characters();
        char[] text = new char[PREFIX.length() + LENGTH + GROUPS - 1];
        PREFIX.getChars(0, PREFIX.length(), text, 0);
        int at = PREFIX.length();
        for (int group = 0; group < GROUPS; group++) {
            if (group > 0) {
                text[at++] = '-';
            }
            System.arraycopy(chars, group * GROUP_LENGTH, text, at, GROUP_LENGTH);
            at += GROUP_LENGTH;
        }
        Arrays.fill(chars, '\0');
        return text;
    }

    // ------------------------------------------------------------------ reading

    /**
     * Reads a typed share (4.4.2): optional prefix {@code spms1:} (any case, with its colon), white
     * space and hyphens ignored, either case, Crockford's aliases; exactly 65 characters; the
     * checksum (a mismatch names the group of the typo if every single substitution that passes the
     * checksum and the header rules lies in one group); then threshold 2 to 16 and index 1 to 16.
     * A recovery code (prefix {@code spmr1:}, or 55 characters) is refused as LENGTH with
     * {@code recoveryCode}. {@code typed} is not modified.
     *
     * @throws InvalidRecoveryShareException if it is not a share
     */
    public static RecoveryShare parse(char[] typed) {
        if (RecoveryCode.hasPrefix(typed, RecoveryCode.PREFIX)) {
            throw new InvalidRecoveryShareException(InvalidRecoveryShareException.Problem.LENGTH, OptionalInt.empty(),
                    "This is a recovery code, not a recovery share.", Map.of("recoveryCode", true));
        }
        char[] stripped = RecoveryCode.withoutPrefix(typed, PREFIX);
        int[] values;
        try {
            values = normalise(stripped);
        } finally {
            Arrays.fill(stripped, '\0');
        }
        try {
            if (values.length != LENGTH) {
                boolean code = values.length == RecoveryCode.LENGTH;
                throw new InvalidRecoveryShareException(InvalidRecoveryShareException.Problem.LENGTH, OptionalInt.empty(),
                        code ? "This looks like a recovery code (" + RecoveryCode.LENGTH + " characters), not a recovery share."
                                : "A recovery share has " + LENGTH + " characters (" + GROUPS + " groups of " + GROUP_LENGTH
                                        + "); this one has " + values.length + ".",
                        Map.of("length", values.length, "recoveryCode", code));
            }
            if (!checksumMatches(values)) {
                OptionalInt group = likelyGroup(values);
                throw new InvalidRecoveryShareException(InvalidRecoveryShareException.Problem.CHECKSUM, group,
                        group.isPresent() ? "This recovery share has a typo. Check group " + group.getAsInt() + "."
                                : "This recovery share has a typo. Check it group by group.", Map.of());
            }
            int threshold = get(values, SET_ID_BITS, 5);
            int index = get(values, SET_ID_BITS + 5, 5);
            if (!thresholdValid(threshold)) {
                throw new InvalidRecoveryShareException(InvalidRecoveryShareException.Problem.THRESHOLD, OptionalInt.of(1),
                        "This share was not written by Hatchlock: its threshold is not 2 to 16.", Map.of());
            }
            if (!indexValid(index)) {
                throw new InvalidRecoveryShareException(InvalidRecoveryShareException.Problem.INDEX, OptionalInt.of(1),
                        "This share was not written by Hatchlock: its index is not 1 to 16.", Map.of());
            }
            return new RecoveryShare(get(values, 0, SET_ID_BITS), threshold, index, yOf(values));
        } finally {
            Arrays.fill(values, 0);
        }
    }

    /**
     * The group (1 to 13) of every single substitution that passes the checksum and the header
     * rules, if they all lie in one group; empty if none or several groups have one.
     */
    static OptionalInt likelyGroup(int[] values) {
        int found = -1;
        int[] candidate = values.clone();
        try {
            for (int position = 0; position < LENGTH; position++) {
                int original = values[position];
                for (int value = 0; value < RecoveryCode.ALPHABET.length(); value++) {
                    if (value == original) {
                        continue;
                    }
                    candidate[position] = value;
                    if (valid(candidate)) {
                        int group = position / GROUP_LENGTH + 1;
                        if (found != -1 && found != group) {
                            return OptionalInt.empty();
                        }
                        found = group;
                    }
                }
                candidate[position] = original;
            }
        } finally {
            Arrays.fill(candidate, 0);
        }
        return found == -1 ? OptionalInt.empty() : OptionalInt.of(found);
    }

    /** Values of the characters, without white space and hyphens; {@code chars} is not modified. */
    private static int[] normalise(char[] chars) {
        int[] values = new int[chars.length];
        int count = 0;
        try {
            for (char c : chars) {
                if (RecoveryCode.isSeparator(c) || c == '-') {
                    continue;
                }
                int value = RecoveryCode.valueOf(c);
                if (value < 0) {
                    int group = count / GROUP_LENGTH + 1;
                    boolean letterU = Character.toUpperCase(c) == 'U';
                    throw new InvalidRecoveryShareException(InvalidRecoveryShareException.Problem.CHARACTER,
                            group <= GROUPS ? OptionalInt.of(group) : OptionalInt.empty(),
                            (letterU ? "U is not used in recovery shares"
                                    : "A recovery share has only the digits 0-9 and the letters A-Z without I, L, O and U")
                                    + (group <= GROUPS ? "; check group " + group + "." : "."),
                            Map.of("letterU", letterU));
                }
                values[count++] = value;
            }
            return Arrays.copyOf(values, count);
        } finally {
            Arrays.fill(values, 0);
        }
    }

    /** The number of characters a reader counts: everything but white space and hyphens. */
    static int countCharacters(char[] chars) {
        int count = 0;
        for (char c : chars) {
            if (!RecoveryCode.isSeparator(c) && c != '-') {
                count++;
            }
        }
        return count;
    }

    private void requireOpen() {
        if (closed) {
            throw new IllegalStateException("The recovery share was wiped");
        }
    }

    /** Wipes {@code y}. */
    @Override
    public void close() {
        Arrays.fill(y, (byte) 0);
        closed = true;
    }
}
