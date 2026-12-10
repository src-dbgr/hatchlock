package app.hatchlock.bridge;

import app.hatchlock.crypto.Hkdf;
import app.hatchlock.crypto.Hmac;
import org.bouncycastle.crypto.digests.SHA256Digest;

import java.io.ByteArrayOutputStream;
import java.util.Arrays;

import static java.nio.charset.StandardCharsets.US_ASCII;

/**
 * The keys of a bridge session (docs/concepts/browser-extension.md 4.2), from the pairing key {@code K_p}, the
 * extension's nonce {@code n_e} and the app's nonce {@code n_a}:
 * <pre>
 *   K_h   = HKDF-SHA-256(IKM = K_p, salt = n_e || n_a, info = "hatchlock/bridge/v1/hello"   || 0x00 || I || 0x00 || O, 32)
 *   K_enc = HKDF-SHA-256(IKM = K_p, salt = n_e || n_a, info = "hatchlock/bridge/v1/session" || 0x00 || I || 0x00 || O, 32)
 *   T     = "hello" || 0x00 || I || 0x00 || O || 0x00 || pairingId || n_e || n_a
 *   mac   = HMAC-SHA-256(K_h, T)
 * </pre>
 * {@code I} (16 hex characters), {@code O} and the pairing id are their ASCII bytes. HKDF and HMAC run on the
 * wipeable {@link Hmac}; every intermediate key (the PRK, {@code K_h}) is wiped. Fixed by known-answer vectors
 * ({@code SessionKeysTest}).
 */
final class SessionKeys {

    static final int NONCE_BYTES = 32;
    static final int KEY_BYTES = 32;
    static final int MAC_BYTES = 32;
    private static final String HELLO_INFO = "hatchlock/bridge/v1/hello";
    private static final String SESSION_INFO = "hatchlock/bridge/v1/session";

    private SessionKeys() {
    }

    /** {@code K_enc} into an owned array the caller wipes; {@code mac} receives the hello MAC. */
    static byte[] derive(byte[] kp, byte[] ne, byte[] na, String instance, String caller, String pairingId,
                         byte[] mac) {
        if (kp.length != PairingStore.KEY_BYTES || ne.length != NONCE_BYTES || na.length != NONCE_BYTES
                || mac.length != MAC_BYTES) {
            throw new IllegalArgumentException("Invalid session input");
        }
        byte[] salt = new byte[NONCE_BYTES * 2];
        System.arraycopy(ne, 0, salt, 0, NONCE_BYTES);
        System.arraycopy(na, 0, salt, NONCE_BYTES, NONCE_BYTES);
        Hkdf hkdf = Hkdf.sha256();
        byte[] prk = hkdf.extract(salt, kp);
        byte[] kh = null;
        try {
            kh = hkdf.expand(prk, info(HELLO_INFO, instance, caller), KEY_BYTES);
            byte[] kenc = hkdf.expand(prk, info(SESSION_INFO, instance, caller), KEY_BYTES);
            try (Hmac hmac = new Hmac(new SHA256Digest(), kh)) {
                hmac.update(transcript(instance, caller, pairingId, ne, na));
                hmac.doFinal(mac);
            }
            return kenc;
        } finally {
            Arrays.fill(prk, (byte) 0);
            if (kh != null) {
                Arrays.fill(kh, (byte) 0);
            }
        }
    }

    static byte[] info(String label, String instance, String caller) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.writeBytes(label.getBytes(US_ASCII));
        out.write(0);
        out.writeBytes(instance.getBytes(US_ASCII));
        out.write(0);
        out.writeBytes(caller.getBytes(US_ASCII));
        return out.toByteArray();
    }

    static byte[] transcript(String instance, String caller, String pairingId, byte[] ne, byte[] na) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.writeBytes("hello".getBytes(US_ASCII));
        out.write(0);
        out.writeBytes(instance.getBytes(US_ASCII));
        out.write(0);
        out.writeBytes(caller.getBytes(US_ASCII));
        out.write(0);
        out.writeBytes(pairingId.getBytes(US_ASCII));
        out.writeBytes(ne);
        out.writeBytes(na);
        return out.toByteArray();
    }
}
