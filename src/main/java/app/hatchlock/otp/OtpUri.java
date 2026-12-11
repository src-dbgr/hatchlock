package app.hatchlock.otp;

import app.hatchlock.crypto.Utf8;
import app.hatchlock.message.Code;
import org.bouncycastle.crypto.ExtendedDigest;
import org.bouncycastle.crypto.digests.SHA1Digest;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.digests.SHA512Digest;

import java.util.Arrays;
import java.util.Map;

import static java.nio.charset.StandardCharsets.US_ASCII;

/**
 * The value of a one-time code field: an {@code otpauth://totp/} URI (Key Uri Format) in the
 * normalised form of docs/vault-format-7.md, 11.1:
 * <pre>
 *   otpauth://totp/ label ?secret= key32 [&amp;issuer= issuer] &amp;algorithm= alg &amp;digits= d &amp;period= p
 * </pre>
 * {@link #normalise} applies the writer rules to what a user typed or pasted (a URI or a bare
 * base32 key); {@link #read} applies the reader rules to a stored value when a code is computed.
 * Both work on the bytes of the value, never on a {@link String} or {@link java.net.URI}, so that
 * the key stays in arrays that are wiped (DESIGN.md 7.2). Label and issuer are not secret; they
 * are checked as text.
 */
public final class OtpUri {

    /** Longest stored value, in bytes (section 10). */
    public static final int MAX_LENGTH = 2048;
    public static final int MIN_PERIOD = 15;
    public static final int MAX_PERIOD = 300;

    private static final byte[] PREFIX = "otpauth://totp/".getBytes(US_ASCII);
    private static final byte[] SCHEME = "otpauth".getBytes(US_ASCII);
    private static final byte[] TOTP = "totp".getBytes(US_ASCII);
    private static final byte[] HOTP = "hotp".getBytes(US_ASCII);
    private static final byte[] SECRET = "secret".getBytes(US_ASCII);
    private static final byte[] ISSUER = "issuer".getBytes(US_ASCII);
    private static final byte[] ALGORITHM = "algorithm".getBytes(US_ASCII);
    private static final byte[] DIGITS = "digits".getBytes(US_ASCII);
    private static final byte[] PERIOD = "period".getBytes(US_ASCII);
    private static final byte[] ENCODER = "encoder".getBytes(US_ASCII);
    private static final byte[] HEX = "0123456789ABCDEF".getBytes(US_ASCII);

    private OtpUri() {
    }

    /** The HMAC hash of a field. */
    public enum Algorithm {
        SHA1, SHA256, SHA512;

        ExtendedDigest newDigest() {
            return switch (this) {
                case SHA1 -> new SHA1Digest();
                case SHA256 -> new SHA256Digest();
                case SHA512 -> new SHA512Digest();
            };
        }
    }

    /** What a code is computed from: the key (owned, wiped by {@link #close()}) and the parameters. */
    public static final class Parameters implements AutoCloseable {
        private final byte[] key;
        private final Algorithm algorithm;
        private final int digits;
        private final int period;

        Parameters(byte[] key, Algorithm algorithm, int digits, int period) {
            this.key = key;
            this.algorithm = algorithm;
            this.digits = digits;
            this.period = period;
        }

        /** Direct access to the key, without a copy. Callers must not keep a reference. */
        public byte[] key() {
            return key;
        }

        public Algorithm algorithm() {
            return algorithm;
        }

        public int digits() {
            return digits;
        }

        public int period() {
            return period;
        }

        @Override
        public void close() {
            Arrays.fill(key, (byte) 0);
        }

        @Override
        public String toString() {
            return "Parameters[" + algorithm + ", " + digits + " digits, " + period + " s]";
        }
    }

    // ------------------------------------------------------------------ reader rules

    /**
     * The reader rules of 11.1, checked only when a code is computed: the value begins with
     * {@code otpauth://totp/} and contains {@code ?}; its query consists of {@code name=value}
     * pairs in which {@code secret} occurs exactly once and {@code issuer}, {@code algorithm},
     * {@code digits}, {@code period} at most once; other parameters are ignored; {@code secret} is
     * a key32 (11.2) and the others have the forms of the grammar (absent ones their defaults).
     * The value is not modified.
     *
     * @throws InvalidOtpException if the value breaks a rule: an error for that field only
     */
    public static Parameters read(byte[] value) {
        if (!startsWith(value, 0, PREFIX)) {
            throw new InvalidOtpException(Code.OTP_NOT_TOTP_URI, "The value is not an otpauth://totp/ URI");
        }
        int query = indexOf(value, PREFIX.length, value.length, (byte) '?');
        if (query < 0) {
            throw new InvalidOtpException(Code.OTP_NO_PARAMETERS, "The URI has no parameters");
        }
        int secretStart = -1;
        int secretEnd = -1;
        Algorithm algorithm = Algorithm.SHA1;
        int digits = 6;
        int period = 30;
        boolean issuer = false;
        boolean hasAlgorithm = false;
        boolean hasDigits = false;
        boolean hasPeriod = false;
        int start = query + 1;
        while (true) {
            int end = indexOf(value, start, value.length, (byte) '&');
            if (end < 0) {
                end = value.length;
            }
            int equals = indexOf(value, start, end, (byte) '=');
            if (equals < 0) {
                throw new InvalidOtpException(Code.OTP_PARAMETER_SYNTAX, "A parameter of the URI is not name=value");
            }
            if (equalsRange(value, start, equals, SECRET)) {
                if (secretStart >= 0) {
                    throw new InvalidOtpException(Code.OTP_PARAMETER_TWICE, "The URI has the parameter secret twice",
                            Map.of("name", "secret"));
                }
                secretStart = equals + 1;
                secretEnd = end;
            } else if (equalsRange(value, start, equals, ISSUER)) {
                issuer = once(issuer, "issuer");
            } else if (equalsRange(value, start, equals, ALGORITHM)) {
                hasAlgorithm = once(hasAlgorithm, "algorithm");
                algorithm = algorithm(value, equals + 1, end, false);
            } else if (equalsRange(value, start, equals, DIGITS)) {
                hasDigits = once(hasDigits, "digits");
                digits = digits(value, equals + 1, end);
            } else if (equalsRange(value, start, equals, PERIOD)) {
                hasPeriod = once(hasPeriod, "period");
                period = period(value, equals + 1, end);
            }
            if (end == value.length) {
                break;
            }
            start = end + 1;
        }
        if (secretStart < 0) {
            throw new InvalidOtpException(Code.OTP_NO_SECRET, "The URI has no secret");
        }
        return new Parameters(Base32Key.decode(value, secretStart, secretEnd - secretStart), algorithm, digits, period);
    }

    private static boolean once(boolean seen, String name) {
        if (seen) {
            throw new InvalidOtpException(Code.OTP_PARAMETER_TWICE, "The URI has the parameter " + name + " twice",
                    Map.of("name", name));
        }
        return true;
    }

    // ------------------------------------------------------------------ writer rules

    /**
     * Normalises what a user typed, pasted or imported (the writer rules of 11.1): an
     * {@code otpauth://totp/} URI, or a bare base32 key, which gets an empty label. Surrounding
     * white space (ASCII) is ignored. The input is not modified.
     *
     * @return the normalised URI, an owned array the caller wipes
     * @throws InvalidOtpException with a message for the user if the input is refused
     */
    public static byte[] normalise(byte[] input) {
        int from = 0;
        int to = input.length;
        while (from < to && asciiSpace(input[from])) {
            from++;
        }
        while (to > from && asciiSpace(input[to - 1])) {
            to--;
        }
        if (from == to) {
            throw new InvalidOtpException(Code.OTP_EMPTY, "The one-time code needs a key or an otpauth:// URI");
        }
        if (indexOf(input, from, to, (byte) ':') < 0) { // a key has no ':', every URI has
            byte[] key = cleanKey(input, from, to);
            try {
                return build(new byte[0], key, null, Algorithm.SHA1, 6, 30);
            } finally {
                Arrays.fill(key, (byte) 0);
            }
        }
        return normaliseUri(input, from, to);
    }

    private static byte[] normaliseUri(byte[] input, int from, int to) {
        if (indexOf(input, from, to, (byte) '#') >= 0) { // a fragment is never cut off and dropped
            throw new InvalidOtpException(Code.OTP_FRAGMENT, "The URI must not contain #");
        }
        int colon = indexOf(input, from, to, (byte) ':');
        if (!equalsIgnoreCase(input, from, colon, SCHEME) || !startsWith(input, colon + 1, "//".getBytes(US_ASCII))) {
            throw new InvalidOtpException(Code.OTP_NOT_TOTP_URI,
                    "Only otpauth://totp/ URIs are supported (not vendor schemes such as steam://)");
        }
        int typeStart = colon + 3;
        int typeEnd = typeStart;
        while (typeEnd < to && input[typeEnd] != '/' && input[typeEnd] != '?') {
            typeEnd++;
        }
        if (equalsIgnoreCase(input, typeStart, typeEnd, HOTP)) {
            throw new InvalidOtpException(Code.OTP_HOTP, "Counter-based codes (otpauth://hotp/) are not supported, only time-based ones"
                    + " (otpauth://totp/)");
        }
        if (!equalsIgnoreCase(input, typeStart, typeEnd, TOTP)) {
            throw new InvalidOtpException(Code.OTP_NOT_TOTP_URI, "Only otpauth://totp/ URIs are supported");
        }
        if (typeEnd == to || input[typeEnd] != '/') {
            throw new InvalidOtpException(Code.OTP_NOT_TOTP_URI, "The URI needs a / after otpauth://totp");
        }
        int labelStart = typeEnd + 1;
        int query = indexOf(input, labelStart, to, (byte) '?');
        int labelEnd = query < 0 ? to : query;
        byte[] label = text(input, labelStart, labelEnd, "label");
        byte[] secret = null;
        byte[] issuer = null;
        Algorithm algorithm = null;
        int digits = 0;
        int period = 0;
        try {
            if (query >= 0) {
                int start = query + 1;
                while (true) {
                    int end = indexOf(input, start, to, (byte) '&');
                    if (end < 0) {
                        end = to;
                    }
                    int equals = indexOf(input, start, end, (byte) '=');
                    if (equals < 0) {
                        throw new InvalidOtpException(Code.OTP_PARAMETER_SYNTAX, "A parameter of the URI is not name=value");
                    }
                    if (equalsRange(input, start, equals, ENCODER)) {
                        throw new InvalidOtpException(Code.OTP_VENDOR, "Vendor-specific codes (the encoder parameter, e.g. Steam) are not"
                                + " supported");
                    } else if (equalsRange(input, start, equals, SECRET)) {
                        if (secret != null) {
                            throw new InvalidOtpException(Code.OTP_PARAMETER_TWICE, "The URI has the parameter secret twice",
                            Map.of("name", "secret"));
                        }
                        secret = percentDecode(input, equals + 1, end, "secret");
                    } else if (equalsRange(input, start, equals, ISSUER)) {
                        if (issuer != null) {
                            throw new InvalidOtpException(Code.OTP_PARAMETER_TWICE, "The URI has the parameter issuer twice",
                                    Map.of("name", "issuer"));
                        }
                        issuer = text(input, equals + 1, end, "issuer");
                    } else if (equalsRange(input, start, equals, ALGORITHM)) {
                        if (algorithm != null) {
                            throw new InvalidOtpException(Code.OTP_PARAMETER_TWICE, "The URI has the parameter algorithm twice",
                                    Map.of("name", "algorithm"));
                        }
                        byte[] decoded = percentDecode(input, equals + 1, end, "algorithm");
                        algorithm = algorithm(decoded, 0, decoded.length, true);
                    } else if (equalsRange(input, start, equals, DIGITS)) {
                        if (digits != 0) {
                            throw new InvalidOtpException(Code.OTP_PARAMETER_TWICE, "The URI has the parameter digits twice",
                                    Map.of("name", "digits"));
                        }
                        byte[] decoded = percentDecode(input, equals + 1, end, "digits");
                        digits = digits(decoded, 0, decoded.length);
                    } else if (equalsRange(input, start, equals, PERIOD)) {
                        if (period != 0) {
                            throw new InvalidOtpException(Code.OTP_PARAMETER_TWICE, "The URI has the parameter period twice",
                                    Map.of("name", "period"));
                        }
                        byte[] decoded = percentDecode(input, equals + 1, end, "period");
                        period = period(decoded, 0, decoded.length);
                    }
                    // every other parameter (image, counter, ...) is dropped and never fetched
                    if (end == to) {
                        break;
                    }
                    start = end + 1;
                }
            }
            if (secret == null) {
                throw new InvalidOtpException(Code.OTP_NO_SECRET, "The URI has no secret");
            }
            byte[] key = cleanKey(secret, 0, secret.length);
            try {
                return build(label, key, issuer, algorithm == null ? Algorithm.SHA1 : algorithm,
                        digits == 0 ? 6 : digits, period == 0 ? 30 : period);
            } finally {
                Arrays.fill(key, (byte) 0);
            }
        } finally {
            if (secret != null) {
                Arrays.fill(secret, (byte) 0);
            }
        }
    }

    /**
     * Step 4: U+0020 and trailing {@code =} removed, {@code a}–{@code z} upper-cased; the result
     * must be a key32 (11.2). Returns the characters in an owned array.
     */
    private static byte[] cleanKey(byte[] text, int from, int to) {
        int end = to;
        while (end > from && (text[end - 1] == '=' || text[end - 1] == ' ')) {
            end--;
        }
        byte[] key = new byte[end - from];
        int n = 0;
        for (int i = from; i < end; i++) {
            byte c = text[i];
            if (c == ' ') {
                continue;
            }
            key[n++] = c >= 'a' && c <= 'z' ? (byte) (c - 'a' + 'A') : c;
        }
        byte[] trimmed = Arrays.copyOf(key, n);
        Arrays.fill(key, (byte) 0);
        try {
            Base32Key.check(trimmed, 0, trimmed.length);
        } catch (InvalidOtpException e) {
            Arrays.fill(trimmed, (byte) 0);
            throw e;
        }
        return trimmed;
    }

    /** The normalised URI; at most {@link #MAX_LENGTH} bytes. */
    private static byte[] build(byte[] label, byte[] key, byte[] issuer, Algorithm algorithm, int digits, int period) {
        byte[] out = new byte[MAX_LENGTH];
        int[] at = {0};
        try {
            append(out, at, PREFIX);
            pct(out, at, label);
            append(out, at, "?secret=".getBytes(US_ASCII));
            append(out, at, key);
            if (issuer != null && issuer.length > 0) {
                append(out, at, "&issuer=".getBytes(US_ASCII));
                pct(out, at, issuer);
            }
            append(out, at, ("&algorithm=" + algorithm.name() + "&digits=" + digits + "&period=" + period)
                    .getBytes(US_ASCII));
            return Arrays.copyOf(out, at[0]);
        } finally {
            Arrays.fill(out, (byte) 0);
        }
    }

    private static void append(byte[] out, int[] at, byte[] bytes) {
        for (byte b : bytes) {
            put(out, at, b);
        }
    }

    private static void put(byte[] out, int[] at, byte b) {
        if (at[0] >= out.length) {
            throw new InvalidOtpException(Code.OTP_TOO_LONG, "The one-time code URI is longer than " + MAX_LENGTH + " bytes",
                    Map.of("max", MAX_LENGTH));
        }
        out[at[0]++] = b;
    }

    /** {@code pct(text)}: every byte but A-Z, a-z, 0-9, "-", ".", "_", "~" as "%" and two upper-case hex digits. */
    private static void pct(byte[] out, int[] at, byte[] text) {
        for (byte b : text) {
            if (b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '-' || b == '.'
                    || b == '_' || b == '~') {
                put(out, at, b);
            } else {
                put(out, at, (byte) '%');
                put(out, at, HEX[(b >> 4) & 0x0f]);
                put(out, at, HEX[b & 0x0f]);
            }
        }
    }

    /**
     * Percent-decoding of 11.1: {@code +} stays {@code +}, a {@code %} not followed by two hex digits
     * refuses the URI. Returns an owned array.
     */
    private static byte[] percentDecode(byte[] input, int from, int to, String what) {
        byte[] out = new byte[to - from];
        int n = 0;
        try {
            for (int i = from; i < to; i++) {
                byte c = input[i];
                if (c == '%') {
                    int high = i + 2 < to ? hex(input[i + 1]) : -1;
                    int low = i + 2 < to ? hex(input[i + 2]) : -1;
                    if (high < 0 || low < 0) {
                        throw new InvalidOtpException(Code.OTP_PERCENT, "The " + what + " of the URI has a % that is not followed by"
                                + " two hex digits", Map.of("part", what));
                    }
                    out[n++] = (byte) (high << 4 | low);
                    i += 2;
                } else {
                    out[n++] = c;
                }
            }
            return Arrays.copyOf(out, n);
        } finally {
            Arrays.fill(out, (byte) 0);
        }
    }

    /** Label or issuer: percent-decoded, valid UTF-8 without control characters (section 1). */
    private static byte[] text(byte[] input, int from, int to, String what) {
        byte[] decoded = percentDecode(input, from, to, what);
        char[] chars;
        try {
            chars = Utf8.decode(decoded);
        } catch (Utf8.InvalidUtf8Exception e) {
            throw new InvalidOtpException(Code.OTP_NOT_UTF8, "The " + what + " of the URI is not valid UTF-8",
                    Map.of("part", what));
        }
        for (char c : chars) {
            if (c <= 0x1f || c >= 0x7f && c <= 0x9f) {
                throw new InvalidOtpException(Code.OTP_CONTROL_CHARACTER, "The " + what
                        + " of the URI contains a control character", Map.of("part", what));
            }
        }
        return decoded;
    }

    private static int hex(byte c) {
        if (c >= '0' && c <= '9') {
            return c - '0';
        }
        if (c >= 'A' && c <= 'F') {
            return c - 'A' + 10;
        }
        if (c >= 'a' && c <= 'f') {
            return c - 'a' + 10;
        }
        return -1;
    }

    /** {@code SHA1}, {@code SHA256} or {@code SHA512}; writers compare without regard to ASCII case. */
    private static Algorithm algorithm(byte[] text, int from, int to, boolean ignoreCase) {
        for (Algorithm algorithm : Algorithm.values()) {
            byte[] name = algorithm.name().getBytes(US_ASCII);
            if (ignoreCase ? equalsIgnoreCase(text, from, to, name) : equalsRange(text, from, to, name)) {
                return algorithm;
            }
        }
        throw new InvalidOtpException(Code.OTP_ALGORITHM, "The algorithm must be SHA1, SHA256 or SHA512");
    }

    private static int digits(byte[] text, int from, int to) {
        if (to - from == 1 && text[from] >= '6' && text[from] <= '8') {
            return text[from] - '0';
        }
        throw new InvalidOtpException(Code.OTP_DIGITS, "The digits must be 6, 7 or 8");
    }

    /** A decimal text without sign or leading zero, 15 to 300. */
    private static int period(byte[] text, int from, int to) {
        String message = "The period must be " + MIN_PERIOD + " to " + MAX_PERIOD + " seconds";
        if (to - from < 1 || to - from > 3 || text[from] == '0') {
            throw new InvalidOtpException(Code.OTP_PERIOD, message, Map.of("min", MIN_PERIOD, "max", MAX_PERIOD));
        }
        int value = 0;
        for (int i = from; i < to; i++) {
            if (text[i] < '0' || text[i] > '9') {
                throw new InvalidOtpException(Code.OTP_PERIOD, message, Map.of("min", MIN_PERIOD, "max", MAX_PERIOD));
            }
            value = value * 10 + text[i] - '0';
        }
        if (value < MIN_PERIOD || value > MAX_PERIOD) {
            throw new InvalidOtpException(Code.OTP_PERIOD, message, Map.of("min", MIN_PERIOD, "max", MAX_PERIOD));
        }
        return value;
    }

    // ------------------------------------------------------------------ bytes

    private static boolean asciiSpace(byte b) {
        return b == ' ' || b >= 0x09 && b <= 0x0d;
    }

    private static int indexOf(byte[] bytes, int from, int to, byte b) {
        for (int i = from; i < to; i++) {
            if (bytes[i] == b) {
                return i;
            }
        }
        return -1;
    }

    private static boolean startsWith(byte[] bytes, int from, byte[] prefix) {
        return bytes.length - from >= prefix.length && Arrays.equals(bytes, from, from + prefix.length, prefix, 0,
                prefix.length);
    }

    private static boolean equalsRange(byte[] bytes, int from, int to, byte[] expected) {
        return Arrays.equals(bytes, from, to, expected, 0, expected.length);
    }

    private static boolean equalsIgnoreCase(byte[] bytes, int from, int to, byte[] expected) {
        if (to - from != expected.length) {
            return false;
        }
        for (int i = 0; i < expected.length; i++) {
            byte c = bytes[from + i];
            byte lower = c >= 'A' && c <= 'Z' ? (byte) (c - 'A' + 'a') : c;
            byte e = expected[i];
            byte expectedLower = e >= 'A' && e <= 'Z' ? (byte) (e - 'A' + 'a') : e;
            if (lower != expectedLower) {
                return false;
            }
        }
        return true;
    }
}
