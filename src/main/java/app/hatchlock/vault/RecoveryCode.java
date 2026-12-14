package app.hatchlock.vault;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.OptionalInt;

import static java.nio.charset.StandardCharsets.US_ASCII;

/**
 * The recovery code of a vault (docs/vault-format-7.md, 4.4; concept 3.3): 32 random bytes and a
 * 19-bit checksum, written as 55 characters of Crockford base32 in 11 groups of 5:
 * <pre>
 *   secret = 32 random bytes                                              256 bits
 *   check  = first 19 bits of SHA-256("spmr1" || secret)
 *   code   = Crockford base32(secret || check)                            275 bits = 55 characters, no padding
 *   text   = "spmr1:" || 11 groups of 5 characters joined by "-"          canonical form
 * </pre>
 * The bits are taken most significant first: the first character holds the top 5 bits of the
 * first byte of the secret, the last character the last 5 bits of the check. The alphabet is
 * Crockford's {@value #ALPHABET} (no I, L, O, U).
 * <p>
 * Reading ({@link #parse}) is forgiving where it cannot be wrong: the prefix may be left out
 * (in any case), letters may be lower case, spaces and hyphens are ignored, and Crockford's
 * aliases are accepted ({@code O} for 0, {@code I} and {@code L} for 1). {@code U} is not a
 * character of the code. The checksum is checked before any key derivation, so a typo is reported
 * at once; on a mismatch every single substitution (55 positions × 31 other characters) is tried,
 * and if the candidates that pass all lie in one group, that group is named. Nothing is ever
 * corrected silently: a false candidate passes with a probability of about 1 705 · 2⁻¹⁹.
 * <p>
 * The secret enters Argon2id as its 32 raw bytes ({@link SlotKeys#recovery}). Instances hold
 * the secret until {@link #close()}; text returned as {@code char[]} belongs to the caller,
 * who wipes it.
 */
public final class RecoveryCode implements AutoCloseable {

    /** Prefix of the canonical text; may be omitted when typing. */
    public static final String PREFIX = "spmr1:";
    /** Number of groups, characters per group, and characters of the code. */
    public static final int GROUPS = 11;
    public static final int GROUP_LENGTH = 5;
    public static final int LENGTH = GROUPS * GROUP_LENGTH;
    /** Crockford's base32 alphabet. */
    public static final String ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    /** Bits of the checksum: 55 · 5 − 256. */
    static final int CHECK_BITS = LENGTH * 5 - SlotKeys.RECOVERY_SECRET_LENGTH * 8;
    /** Domain of the checksum hash ("spmr1" without the colon); never changes. */
    static final byte[] CHECK_LABEL = "spmr1".getBytes(US_ASCII);

    private final byte[] secret;
    private boolean closed;

    private RecoveryCode(byte[] secret) {
        if (secret.length != SlotKeys.RECOVERY_SECRET_LENGTH) {
            throw new IllegalArgumentException("A recovery secret has " + SlotKeys.RECOVERY_SECRET_LENGTH + " bytes");
        }
        this.secret = secret;
    }

    /** A new random code. */
    static RecoveryCode generate(SecureRandom random) {
        byte[] secret = new byte[SlotKeys.RECOVERY_SECRET_LENGTH];
        random.nextBytes(secret);
        return new RecoveryCode(secret);
    }

    /** The code of these 32 bytes (copied); for vectors and tests. */
    static RecoveryCode ofSecret(byte[] secret) {
        return new RecoveryCode(secret.clone());
    }

    /** The 32 raw bytes, the input of Argon2id. Not a copy: do not modify. */
    byte[] secret() {
        requireOpen();
        return secret;
    }

    /** The 19-bit checksum of a secret: the first 19 bits of SHA-256("spmr1" || secret). */
    static int check(byte[] secret) {
        byte[] hash = sha256(CHECK_LABEL, secret);
        try {
            return ((hash[0] & 0xFF) << 11) | ((hash[1] & 0xFF) << 3) | ((hash[2] & 0xFF) >>> 5);
        } finally {
            Arrays.fill(hash, (byte) 0);
        }
    }

    /** The 55 values (0..31) of the code of a secret. */
    private static int[] values(byte[] secret) {
        int check = check(secret);
        int[] values = new int[LENGTH];
        for (int bit = 0; bit < LENGTH * 5; bit++) {
            int value = bit < secret.length * 8
                    ? (secret[bit / 8] >>> (7 - bit % 8)) & 1
                    : (check >>> (CHECK_BITS - 1 - (bit - secret.length * 8))) & 1;
            values[bit / 5] |= value << (4 - bit % 5);
        }
        return values;
    }

    /** The secret of 55 values; the caller wipes it. The checksum is compared by the caller. */
    private static byte[] secretOf(int[] values) {
        byte[] secret = new byte[SlotKeys.RECOVERY_SECRET_LENGTH];
        for (int bit = 0; bit < secret.length * 8; bit++) {
            int value = (values[bit / 5] >>> (4 - bit % 5)) & 1;
            secret[bit / 8] |= (byte) (value << (7 - bit % 8));
        }
        return secret;
    }

    /** The checksum carried by 55 values (their last 19 bits). */
    private static int checkOf(int[] values) {
        int check = 0;
        for (int bit = SlotKeys.RECOVERY_SECRET_LENGTH * 8; bit < LENGTH * 5; bit++) {
            check = (check << 1) | ((values[bit / 5] >>> (4 - bit % 5)) & 1);
        }
        return check;
    }

    private static boolean valid(int[] values) {
        byte[] candidate = secretOf(values);
        try {
            return check(candidate) == checkOf(values);
        } finally {
            Arrays.fill(candidate, (byte) 0);
        }
    }

    /** The 55 characters, without prefix and separators; the caller wipes them. */
    char[] characters() {
        requireOpen();
        int[] values = values(secret);
        char[] chars = new char[LENGTH];
        for (int i = 0; i < LENGTH; i++) {
            chars[i] = ALPHABET.charAt(values[i]);
        }
        Arrays.fill(values, 0);
        return chars;
    }

    /** The canonical text: {@code spmr1:XXXXX-XXXXX-…} (6 + 55 + 10 characters); the caller wipes it. */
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

    /**
     * Whether {@code typed} is group {@code number} (1 to 11) of this code: read like a whole code
     * (case, aliases, spaces and hyphens ignored).
     */
    public boolean groupMatches(int number, char[] typed) {
        if (number < 1 || number > GROUPS) {
            throw new IllegalArgumentException("A recovery code has groups 1 to " + GROUPS);
        }
        int[] values;
        try {
            values = normalise(typed);
        } catch (InvalidRecoveryCodeException e) {
            return false;
        }
        char[] chars = characters();
        try {
            int difference = values.length ^ GROUP_LENGTH;
            for (int i = 0; i < GROUP_LENGTH; i++) {
                int value = i < values.length ? values[i] : -1;
                difference |= value ^ ALPHABET.indexOf(chars[(number - 1) * GROUP_LENGTH + i]);
            }
            return difference == 0;
        } finally {
            Arrays.fill(chars, '\0');
            Arrays.fill(values, 0);
        }
    }

    /**
     * Reads a typed code: the prefix {@code spmr1:} is optional (any case), spaces and hyphens are
     * ignored, letters may be lower case, {@code O} counts as 0 and {@code I} and {@code L} as 1.
     * The checksum is checked here, before any key derivation. {@code typed} is not modified.
     *
     * @throws InvalidRecoveryCodeException if it has another length, a character that is not in a
     *                                      recovery code, or a wrong checksum (then, if it can tell,
     *                                      with the group that most likely has the typo)
     */
    public static RecoveryCode parse(char[] typed) {
        char[] stripped = withoutPrefix(typed);
        int[] values;
        try {
            values = normalise(stripped);
        } finally {
            Arrays.fill(stripped, '\0');
        }
        try {
            if (values.length != LENGTH) {
                throw new InvalidRecoveryCodeException(InvalidRecoveryCodeException.Problem.LENGTH, OptionalInt.empty(),
                        "A recovery code has " + LENGTH + " characters (" + GROUPS + " groups of " + GROUP_LENGTH
                                + "); this one has " + values.length + ".", java.util.Map.of("length", values.length));
            }
            if (!valid(values)) {
                OptionalInt group = likelyGroup(values);
                throw new InvalidRecoveryCodeException(InvalidRecoveryCodeException.Problem.CHECKSUM, group,
                        group.isPresent() ? "This recovery code has a typo. Check group " + group.getAsInt() + "."
                                : "This recovery code has a typo. Check it group by group.");
            }
            return new RecoveryCode(secretOf(values));
        } finally {
            Arrays.fill(values, 0);
        }
    }

    /**
     * The group (1 to 11) of every single substitution that makes the checksum pass, if they all
     * lie in one group; empty if none or several groups have one.
     */
    static OptionalInt likelyGroup(int[] values) {
        int found = -1;
        int[] candidate = values.clone();
        try {
            for (int position = 0; position < LENGTH; position++) {
                int original = values[position];
                for (int value = 0; value < ALPHABET.length(); value++) {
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

    /** The characters after an optional prefix "spmr1:" (any case, surrounding white space ignored). */
    private static char[] withoutPrefix(char[] typed) {
        return withoutPrefix(typed, PREFIX);
    }

    /**
     * The characters after an optional {@code prefix} (lower case, with its colon; matched in any case
     * after leading white space); a copy of {@code typed} if it has none. Shared with
     * {@link RecoveryShare}, whose prefix is {@code spms1:}.
     */
    static char[] withoutPrefix(char[] typed, String prefix) {
        int start = prefixStart(typed, prefix);
        return start < 0 ? typed.clone() : Arrays.copyOfRange(typed, start + prefix.length(), typed.length);
    }

    /** Whether {@code typed} starts, after leading white space, with {@code prefix} in any case. */
    static boolean hasPrefix(char[] typed, String prefix) {
        return prefixStart(typed, prefix) >= 0;
    }

    private static int prefixStart(char[] typed, String prefix) {
        int start = 0;
        while (start < typed.length && isSeparator(typed[start])) {
            start++;
        }
        if (typed.length - start < prefix.length()) {
            return -1;
        }
        for (int i = 0; i < prefix.length(); i++) {
            if (Character.toLowerCase(typed[start + i]) != prefix.charAt(i)) {
                return -1;
            }
        }
        return start;
    }

    /** Values of the characters, without spaces and hyphens; {@code chars} is not modified. */
    private static int[] normalise(char[] chars) {
        int[] values = new int[chars.length];
        int count = 0;
        try {
            for (char c : chars) {
                if (isSeparator(c) || c == '-') {
                    continue;
                }
                int value = valueOf(c);
                if (value < 0) {
                    int group = count / GROUP_LENGTH + 1;
                    Arrays.fill(values, 0);
                    throw new InvalidRecoveryCodeException(InvalidRecoveryCodeException.Problem.CHARACTER,
                            group <= GROUPS ? OptionalInt.of(group) : OptionalInt.empty(),
                            (Character.toUpperCase(c) == 'U' ? "U is not used in recovery codes"
                                    : "A recovery code has only the digits 0-9 and the letters A-Z without I, L, O and U")
                                    + (group <= GROUPS ? "; check group " + group + "." : "."),
                            java.util.Map.of("letterU", Character.toUpperCase(c) == 'U'));
                }
                values[count++] = value;
            }
            return Arrays.copyOf(values, count);
        } finally {
            Arrays.fill(values, 0);
        }
    }

    /**
     * White space a typed code may contain anywhere: exactly ASCII space, tab, line feed and carriage
     * return (docs/vault-format-7.md, 4.4.1). Any other space, such as a no-break space, is an invalid
     * character, so that every implementation reads the same codes.
     */
    static boolean isSeparator(char c) {
        return c == ' ' || c == '\t' || c == '\n' || c == '\r';
    }

    /** The value of a typed character (Crockford, with aliases), or -1. */
    static int valueOf(char c) {
        char upper = c >= 'a' && c <= 'z' ? (char) (c - 'a' + 'A') : c;
        return switch (upper) {
            case 'O' -> 0;
            case 'I', 'L' -> 1;
            default -> ALPHABET.indexOf(upper);
        };
    }

    private static byte[] sha256(byte[] label, byte[] data) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update(label);
            return digest.digest(data);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private void requireOpen() {
        if (closed) {
            throw new IllegalStateException("The recovery code was wiped");
        }
    }

    /** Wipes the secret. */
    @Override
    public void close() {
        Arrays.fill(secret, (byte) 0);
        closed = true;
    }
}
