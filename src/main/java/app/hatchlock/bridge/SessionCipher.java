package app.hatchlock.bridge;

import org.bouncycastle.crypto.InvalidCipherTextException;
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.modes.GCMBlockCipher;
import org.bouncycastle.crypto.modes.GCMModeCipher;
import org.bouncycastle.crypto.modes.gcm.Tables4kGCMMultiplier;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.crypto.params.ParametersWithIV;

import java.util.Arrays;

/**
 * AES-256-GCM under a session's {@code K_enc} (docs/concepts/browser-extension.md 4.3) on Bouncy Castle's engine,
 * never JCE's {@code Cipher}, which copies keys where they cannot be wiped. The nonce of message {@code s} in
 * direction {@code dir} is {@code dir || s} (one byte, then {@code s} as 11 bytes big-endian), so no nonce repeats
 * under one key. The key lives in one {@link KeyParameter}; the cipher is keyed once and re-initialised with a
 * null key for each message, so no further copy of the key schedule is made. {@link #close()} wipes the key
 * through {@link KeyParameter#getKey()} (Bouncy Castle returns its own array), wipes the GHASH key {@code H}
 * (in the cipher and in the multiplier, whose table is derived from it) and keys the engine once more with zeros,
 * which overwrites the AES key schedule (AESEngine clears the old one) and the multiplier's table in place. Bouncy
 * Castle offers no API for {@code H}: it is reached by reflection on its private fields ({@link #wipeHashKey}),
 * and {@code SessionKeysTest} fails if those fields change.
 */
final class SessionCipher implements AutoCloseable {

    /** Extension to app. */
    static final byte TO_APP = 0x01;
    /** App to extension. */
    static final byte TO_EXTENSION = 0x02;
    static final int TAG_BYTES = 16;
    static final int NONCE_BYTES = 12;
    /** The last sequence number of a session (a JavaScript number stays exact far beyond it). */
    static final long MAX_SEQUENCE = (1L << 40) - 1;

    private final Tables4kGCMMultiplier multiplier = new Tables4kGCMMultiplier();
    private final GCMModeCipher gcm = GCMBlockCipher.newInstance(AESEngine.newInstance(), multiplier);
    private final KeyParameter key;
    private final byte[] nonce = new byte[NONCE_BYTES];
    private boolean keyed;
    private boolean closed;

    /** @param key {@code K_enc}, 32 bytes; copied, the caller wipes its array */
    SessionCipher(byte[] key) {
        if (key.length != SessionKeys.KEY_BYTES) {
            throw new IllegalArgumentException("Invalid key");
        }
        this.key = new KeyParameter(key); // a copy
    }

    private void init(boolean encrypt, byte direction, long sequence) {
        if (closed) {
            throw new IllegalStateException("The session has ended");
        }
        nonce(direction, sequence, nonce);
        gcm.init(encrypt, new ParametersWithIV(keyed ? null : key, nonce));
        keyed = true;
    }

    /**
     * Writes the nonce of message {@code sequence} in {@code direction} into {@code out}: the direction byte, then the
     * sequence number as 11 bytes big-endian.
     *
     * @throws IllegalArgumentException if the direction is neither {@link #TO_APP} nor {@link #TO_EXTENSION}, or the
     *                                  sequence number is below 1 or above {@link #MAX_SEQUENCE}
     */
    static void nonce(byte direction, long sequence, byte[] out) {
        if (direction != TO_APP && direction != TO_EXTENSION) {
            throw new IllegalArgumentException("Invalid direction");
        }
        if (sequence < 1 || sequence > MAX_SEQUENCE) {
            throw new IllegalArgumentException("Invalid sequence number");
        }
        out[0] = direction;
        long s = sequence;
        for (int i = NONCE_BYTES - 1; i >= 1; i--) {
            out[i] = (byte) s;
            s >>>= 8;
        }
    }

    /** Encrypts {@code plaintext}; returns ciphertext and tag. The plaintext is not modified. */
    byte[] seal(byte direction, long sequence, byte[] plaintext) {
        init(true, direction, sequence);
        byte[] out = new byte[plaintext.length + TAG_BYTES];
        int written = gcm.processBytes(plaintext, 0, plaintext.length, out, 0);
        try {
            gcm.doFinal(out, written);
        } catch (InvalidCipherTextException e) {
            throw new IllegalStateException(e);
        }
        return out;
    }

    /**
     * Decrypts and authenticates; returns the plaintext in an owned array the caller wipes.
     *
     * @throws InvalidCipherTextException if the message was not sealed under this key, direction and sequence
     */
    byte[] open(byte direction, long sequence, byte[] ciphertext) throws InvalidCipherTextException {
        if (ciphertext.length < TAG_BYTES) {
            throw new InvalidCipherTextException("too short");
        }
        init(false, direction, sequence);
        byte[] out = new byte[ciphertext.length - TAG_BYTES];
        try {
            int written = gcm.processBytes(ciphertext, 0, ciphertext.length, out, 0);
            gcm.doFinal(out, written);
            return out;
        } catch (InvalidCipherTextException | RuntimeException e) {
            Arrays.fill(out, (byte) 0);
            throw e;
        }
    }

    /**
     * Wipes the GHASH key {@code H} of the current key: the cipher's array and the multiplier's copy and table.
     * Each keyed init allocates new arrays for them, which under the Epsilon GC are never freed, so they are
     * zeroed here. Returns whether every one was found (false if Bouncy Castle's private fields changed).
     */
    boolean wipeHashKey() {
        boolean all = true;
        for (Object[] target : new Object[][]{{gcm, "H"}, {multiplier, "H"}, {multiplier, "T"}}) {
            try {
                java.lang.reflect.Field field = target[0].getClass().getDeclaredField((String) target[1]);
                field.setAccessible(true);
                Object value = field.get(target[0]);
                if (value instanceof byte[] bytes) {
                    Arrays.fill(bytes, (byte) 0);
                } else if (value instanceof long[][] table) {
                    for (long[] row : table) {
                        Arrays.fill(row, 0L);
                    }
                } else {
                    all = false;
                }
            } catch (ReflectiveOperationException | RuntimeException e) {
                all = false;
            }
        }
        return all;
    }

    /** The arrays of the GHASH key (tests: wiped after {@link #close()}). */
    byte[][] hashKeysForTest() throws ReflectiveOperationException {
        java.lang.reflect.Field cipherH = gcm.getClass().getDeclaredField("H");
        cipherH.setAccessible(true);
        java.lang.reflect.Field multiplierH = multiplier.getClass().getDeclaredField("H");
        multiplierH.setAccessible(true);
        return new byte[][]{(byte[]) cipherH.get(gcm), (byte[]) multiplierH.get(multiplier)};
    }

    /** The key's own array (tests: wiped after {@link #close()}). */
    byte[] keyForTest() {
        return key.getKey();
    }

    @Override
    public void close() {
        if (closed) {
            return;
        }
        closed = true;
        Arrays.fill(key.getKey(), (byte) 0);
        wipeHashKey();
        // a second key overwrites the AES key schedule (AESEngine clears the old one) and the GHASH tables
        gcm.init(true, new ParametersWithIV(new KeyParameter(new byte[SessionKeys.KEY_BYTES]), new byte[NONCE_BYTES]));
    }
}
