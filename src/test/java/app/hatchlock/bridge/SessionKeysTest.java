package app.hatchlock.bridge;

import org.bouncycastle.crypto.InvalidCipherTextException;
import org.junit.jupiter.api.Test;

import javax.crypto.Cipher;
import java.util.HexFormat;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static org.junit.jupiter.api.Assertions.*;

/**
 * The session keys and the message cipher (docs/concepts/browser-extension.md 4.2, 4.3), fixed by known answers
 * computed independently (Python's {@code hmac} and {@code hashlib}), which the extension's WebCrypto code must
 * reproduce, and the cipher checked against JCE's AES-GCM.
 */
class SessionKeysTest {

    private static final HexFormat HEX = HexFormat.of();
    static final String INSTANCE = "0123456789abcdef";
    static final String CALLER = "chromium:abcdefghijklmnopabcdefghijklmnop";
    static final String PAIRING = "00112233445566778899aabbccddeeff";

    private static byte[] range(int from) {
        byte[] bytes = new byte[32];
        for (int i = 0; i < 32; i++) {
            bytes[i] = (byte) (from + i);
        }
        return bytes;
    }

    @Test
    void knownAnswers() {
        byte[] mac = new byte[32];
        byte[] kenc = SessionKeys.derive(range(0), range(32), range(64), INSTANCE, CALLER, PAIRING, mac);
        assertEquals("f2fbd58be3a1a409b043586b3c055d17ffd7779922dde6d58a15ea39ed670022", HEX.formatHex(kenc));
        assertEquals("ebbbf5524070b9f2510dfbfc58ed21980c709d1cbcb83ce95f055f31ec5b51d4", HEX.formatHex(mac));
        // K_h itself never leaves SessionKeys; the vector for it, for the extension's tests:
        assertArrayEquals(HEX.parseHex("d118b6de74c3b58cbde0d570322af283c0bddf473223df80dc18e18952fb284b"),
                TestExtension.hkdf(range(0), TestExtension.concat(range(32), range(64)),
                        TestExtension.info("hatchlock/bridge/v1/hello", INSTANCE, CALLER)));
    }

    @Test
    void everyInputChangesTheKeys() {
        byte[] mac = new byte[32];
        String base = HEX.formatHex(SessionKeys.derive(range(0), range(32), range(64), INSTANCE, CALLER, PAIRING, mac));
        assertNotEquals(base, HEX.formatHex(SessionKeys.derive(range(0), range(32), range(64), "fedcba9876543210", CALLER,
                PAIRING, mac)), "the instance handle");
        assertNotEquals(base, HEX.formatHex(SessionKeys.derive(range(0), range(32), range(64), INSTANCE,
                "gecko:x@example.org", PAIRING, mac)), "the caller");
        assertNotEquals(base, HEX.formatHex(SessionKeys.derive(range(0), range(33), range(64), INSTANCE, CALLER, PAIRING,
                mac)), "a nonce");
        assertThrows(IllegalArgumentException.class, () -> SessionKeys.derive(new byte[31], range(32), range(64),
                INSTANCE, CALLER, PAIRING, new byte[32]));
    }

    @Test
    void theCipherIsAesGcmWithTheDirectionAndSequenceAsNonce() throws Exception {
        byte[] key = range(7);
        byte[] plaintext = "{\"type\":\"ok\"}".getBytes(US_ASCII);
        try (SessionCipher cipher = new SessionCipher(key)) {
            byte[] sealed = cipher.seal(SessionCipher.TO_EXTENSION, 1, plaintext);
            assertArrayEquals(TestExtension.gcm(Cipher.ENCRYPT_MODE, key, TestExtension.nonce(2, 1), plaintext), sealed);
            byte[] second = cipher.seal(SessionCipher.TO_EXTENSION, 2, plaintext);
            assertArrayEquals(TestExtension.gcm(Cipher.ENCRYPT_MODE, key, TestExtension.nonce(2, 2), plaintext), second);
            byte[] fromExtension = TestExtension.gcm(Cipher.ENCRYPT_MODE, key, TestExtension.nonce(1, 5), plaintext);
            assertArrayEquals(plaintext, cipher.open(SessionCipher.TO_APP, 5, fromExtension));
            assertThrows(InvalidCipherTextException.class, () -> cipher.open(SessionCipher.TO_APP, 6, fromExtension));
            assertThrows(InvalidCipherTextException.class, () -> cipher.open(SessionCipher.TO_EXTENSION, 5, fromExtension));
            assertThrows(IllegalArgumentException.class, () -> cipher.seal(SessionCipher.TO_EXTENSION, 0, plaintext));
            assertThrows(IllegalArgumentException.class, () -> cipher.seal(SessionCipher.TO_EXTENSION,
                    SessionCipher.MAX_SEQUENCE + 1, plaintext));
        }
    }

    @Test
    void closingWipesTheKeyAndTheHashKeyAndEndsTheCipher() throws Exception {
        SessionCipher cipher = new SessionCipher(range(7));
        cipher.seal(SessionCipher.TO_EXTENSION, 1, new byte[3]); // keyed
        byte[] key = cipher.keyForTest();
        byte[][] hashKeys = cipher.hashKeysForTest();
        assertFalse(java.util.Arrays.equals(new byte[16], hashKeys[0]), "H is E_K(0) while in use");
        assertArrayEquals(hashKeys[0], hashKeys[1], "the multiplier holds a copy of H");
        cipher.close();
        assertArrayEquals(new byte[32], key, "K_enc wiped through KeyParameter.getKey()");
        // fails if Bouncy Castle's private fields change: then H would stay in memory unnoticed
        assertArrayEquals(new byte[16], hashKeys[0], "the cipher's H wiped");
        assertArrayEquals(new byte[16], hashKeys[1], "the multiplier's H wiped");
        SessionCipher keyed = new SessionCipher(range(8));
        keyed.seal(SessionCipher.TO_EXTENSION, 1, new byte[3]);
        assertTrue(keyed.wipeHashKey(), "every field of the GHASH key found");
        assertThrows(IllegalStateException.class, () -> cipher.seal(SessionCipher.TO_EXTENSION, 1, new byte[1]));
    }
}
