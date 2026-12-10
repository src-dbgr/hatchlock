package app.hatchlock.otp;

import app.hatchlock.crypto.Hmac;

import java.util.Arrays;

/**
 * Time-based one-time codes (RFC 6238; docs/vault-format-7.md, 11.3), computed over the
 * wipeable {@link Hmac} with SHA-1, SHA-256 or SHA-512:
 * <pre>
 *   T    = floor(s / period)
 *   h    = HMAC-alg(key, T as 8 bytes, big-endian)
 *   o    = h[len - 1] AND 0x0f
 *   bin  = (h[o] AND 0x7f) &lt;&lt; 24 | h[o+1] &lt;&lt; 16 | h[o+2] &lt;&lt; 8 | h[o+3]
 *   code = bin mod 10^digits, with leading zeros
 * </pre>
 */
public final class Totp {

    private static final int[] POWERS = {1, 10, 100, 1_000, 10_000, 100_000, 1_000_000, 10_000_000, 100_000_000};

    private Totp() {
    }

    /**
     * A code and how long it stays valid.
     *
     * @param code      {@code digits} decimal digits
     * @param remaining seconds until the next code, 1 to {@code period}
     * @param period    the period of the field, in seconds
     */
    public record Code(String code, int remaining, int period) {
    }

    /**
     * The code at {@code epochSeconds} for the parameters of a stored value.
     *
     * @param epochSeconds whole seconds since 1970-01-01T00:00:00Z, not negative
     */
    public static Code at(OtpUri.Parameters parameters, long epochSeconds) {
        if (epochSeconds < 0) {
            throw new IllegalArgumentException("The time is before 1970");
        }
        int period = parameters.period();
        int code = code(parameters.key(), parameters.algorithm(), parameters.digits(), epochSeconds / period);
        String text = String.format("%0" + parameters.digits() + "d", code);
        return new Code(text, (int) (period - epochSeconds % period), period);
    }

    /**
     * The code at {@code epochSeconds} as its digits in an owned array, with leading zeros, never a
     * {@link String} (for the browser bridge, which sends it in a wiped frame).
     *
     * @param epochSeconds whole seconds since 1970-01-01T00:00:00Z, not negative
     */
    public static char[] digits(OtpUri.Parameters parameters, long epochSeconds) {
        if (epochSeconds < 0) {
            throw new IllegalArgumentException("The time is before 1970");
        }
        int digits = parameters.digits();
        int code = code(parameters.key(), parameters.algorithm(), digits, epochSeconds / parameters.period());
        char[] out = new char[digits];
        for (int i = digits - 1; i >= 0; i--) {
            out[i] = (char) ('0' + code % 10);
            code /= 10;
        }
        return out;
    }

    /** The code of the counter {@code counter} (RFC 4226, section 5.3, with the HMAC of RFC 6238). */
    public static int code(byte[] key, OtpUri.Algorithm algorithm, int digits, long counter) {
        if (digits < 1 || digits >= POWERS.length) {
            throw new IllegalArgumentException("digits");
        }
        byte[] message = new byte[8];
        for (int i = 7; i >= 0; i--) {
            message[i] = (byte) counter;
            counter >>>= 8;
        }
        try (Hmac hmac = new Hmac(algorithm.newDigest(), key)) {
            byte[] h = new byte[hmac.macLength()];
            try {
                hmac.update(message);
                hmac.doFinal(h);
                int o = h[h.length - 1] & 0x0f;
                int bin = (h[o] & 0x7f) << 24 | (h[o + 1] & 0xff) << 16 | (h[o + 2] & 0xff) << 8 | (h[o + 3] & 0xff);
                return bin % POWERS[digits];
            } finally {
                Arrays.fill(h, (byte) 0);
                Arrays.fill(message, (byte) 0);
            }
        }
    }
}
