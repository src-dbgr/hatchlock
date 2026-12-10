package app.hatchlock.bridge;

import org.bouncycastle.crypto.InvalidCipherTextException;
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.modes.GCMBlockCipher;
import org.bouncycastle.crypto.modes.GCMModeCipher;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.crypto.params.ParametersWithIV;

import java.util.Arrays;

/**
 * AES-256-GCM under a session's {@code K_enc} (docs/concepts/browser-extension.md 4.3) on Bouncy Castle's engine,
 * never JCE's {@code Cipher}, which copies keys where they cannot be wiped. The nonce of message {@code s} in
 * direction {@code dir} is {@code dir || s} (one byte, then {@code s} as 11 bytes big-endian), so no nonce repeats
 * under one key. The key lives in one {@link KeyParameter}; the cipher is keyed once and re-initialised with a
 * null key for each message, so no further copy of the key schedule is made. {@link #close()} wipes the key
 * through {@link KeyParameter#getKey()} (Bouncy Castle returns its own array) and keys the engine once more with
 * zeros, which overwrites the AES key schedule and the GHASH tables.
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

    private final GCMModeCipher gcm = GCMBlockCipher.newInstance(AESEngine.newInstance());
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
        if (sequence < 1 || sequence > MAX_SEQUENCE) {
            throw new IllegalArgumentException("Invalid sequence number");
        }
        nonce[0] = direction;
        long s = sequence;
        for (int i = NONCE_BYTES - 1; i >= 1; i--) {
            nonce[i] = (byte) s;
            s >>>= 8;
        }
        gcm.init(encrypt, new ParametersWithIV(keyed ? null : key, nonce));
        keyed = true;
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
        // a second key overwrites the AES key schedule (AESEngine clears the old one) and the GHASH tables
        gcm.init(true, new ParametersWithIV(new KeyParameter(new byte[SessionKeys.KEY_BYTES]), new byte[NONCE_BYTES]));
    }
}
