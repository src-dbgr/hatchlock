package com.sam.key.crypto;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class SecretAndParametersTest {

    @Test
    void composedAndDecomposedUnicodeGiveTheSameSecret() {
        char[] composed = "Pässwort".toCharArray();          // ä = U+00E4
        char[] decomposed = "Pässwort".toCharArray();  // a + U+0308 combining diaeresis
        try (Secret a = Secret.fromPassphrase(composed); Secret b = Secret.fromPassphrase(decomposed)) {
            assertArrayEquals(a.bytes(), b.bytes());
        }
    }

    @Test
    void inputIsWipedAndClosedSecretIsUnusable() {
        char[] input = "secret".toCharArray();
        Secret secret = Secret.fromPassphrase(input);
        assertArrayEquals(new char[6], input);

        byte[] bytes = secret.bytes();
        secret.close();
        assertArrayEquals(new byte[bytes.length], bytes);
        assertThrows(IllegalStateException.class, secret::bytes);
    }

    @Test
    void emptyPassphraseIsRejected() {
        assertThrows(IllegalArgumentException.class, () -> Secret.fromPassphrase(new char[0]));
    }

    @Test
    void kdfParametersEnforceTheRfcFloor() {
        assertDoesNotThrow(() -> new KdfParameters(64 * 1024, 3, 1));
        assertDoesNotThrow(() -> new KdfParameters(1024 * 1024, 1, 4));
        assertThrows(IllegalArgumentException.class, () -> new KdfParameters(64 * 1024 - 1, 3, 4));
        assertThrows(IllegalArgumentException.class, () -> new KdfParameters(64 * 1024, 2, 4));
        assertThrows(IllegalArgumentException.class, () -> new KdfParameters(64 * 1024, 3, 0));
        assertThrows(IllegalArgumentException.class, () -> new KdfParameters(2 * 1024 * 1024 + 1, 1, 4));
        assertThrows(IllegalArgumentException.class, () -> new KdfParameters(64 * 1024, 17, 4));
        assertThrows(IllegalArgumentException.class, () -> new KdfParameters(64 * 1024, 3, 17));
    }

    @Test
    void kdfParametersCapTheTotalWork() {
        // at most four times the default work (1 GiB x 2 passes)
        assertDoesNotThrow(() -> new KdfParameters(2 * 1024 * 1024, 4, 4));
        assertThrows(IllegalArgumentException.class, () -> new KdfParameters(2 * 1024 * 1024, 5, 4));
        assertThrows(IllegalArgumentException.class, () -> new KdfParameters(1024 * 1024, 16, 4));
        assertEquals(1.0, KdfParameters.DEFAULT.costRelativeToDefault());
        assertEquals(4.0, new KdfParameters(2 * 1024 * 1024, 4, 4).costRelativeToDefault());
    }
}
