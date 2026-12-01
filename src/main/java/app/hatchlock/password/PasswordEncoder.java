package app.hatchlock.password;

import app.hatchlock.crypto.ByteSource;

import java.util.Arrays;

/**
 * Turns a pseudorandom byte stream into a password that is <b>exactly</b>
 * uniformly distributed over all passwords satisfying a {@link PasswordPolicy}.
 * <p>
 * Two rejection steps guarantee this:
 * <ol>
 *   <li><b>Characters:</b> a byte b in [0, 256) is only used if b &lt; 256 - (256 mod n).
 *       That range is a multiple of n, so b mod n is uniform on [0, n). The naive
 *       b mod n would favour the first (256 mod n) characters.</li>
 *   <li><b>Policy:</b> a whole candidate is discarded if a class is missing. Every
 *       candidate is uniform over all n^length strings, so the accepted ones are
 *       uniform over the valid subset. Replacing single characters instead would
 *       introduce a bias.</li>
 * </ol>
 * With the default policy, 2.3 % of the candidates are rejected (mostly for
 * lacking a digit), so on average 1.02 candidates are needed.
 * <p>
 * "Exactly uniform" assumes uniformly random input bytes; the HKDF stream is
 * computationally indistinguishable from that.
 */
public final class PasswordEncoder {

    private PasswordEncoder() {
    }

    /**
     * Rejected candidates are overwritten in place by the next one, so no copy of
     * any candidate remains.
     */
    public static Password encode(ByteSource randomness, PasswordPolicy policy) {
        char[] alphabet = policy.alphabet();
        char[] candidate = new char[policy.length()];
        try {
            do {
                for (int i = 0; i < candidate.length; i++) {
                    candidate[i] = alphabet[uniformIndex(randomness, alphabet.length)];
                }
            } while (!policy.isSatisfiedBy(candidate));
            return new Password(candidate);
        } catch (RuntimeException e) {
            Arrays.fill(candidate, '\0');
            throw e;
        }
    }

    /**
     * @return a uniformly distributed index in [0, n), for 1 &lt;= n &lt;= 256
     */
    static int uniformIndex(ByteSource randomness, int n) {
        if (n < 1 || n > 256) {
            throw new IllegalArgumentException("Alphabet size must be between 1 and 256, was " + n);
        }
        int limit = 256 - (256 % n);
        int value;
        do {
            value = randomness.nextByte();
        } while (value >= limit);
        return value % n;
    }
}
