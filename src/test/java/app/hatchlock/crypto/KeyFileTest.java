package app.hatchlock.crypto;

import org.bouncycastle.crypto.digests.SHA512Digest;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.params.HKDFParameters;
import org.junit.jupiter.api.Test;

import java.security.SecureRandom;
import java.util.Arrays;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static org.junit.jupiter.api.Assertions.*;

class KeyFileTest {

    private static final SecureRandom RANDOM = new SecureRandom();

    @Test
    void roundTripKeepsTheKey() {
        try (KeyFile original = KeyFile.generate(RANDOM)) {
            byte[] text = original.encode();
            String asText = new String(text, US_ASCII);
            assertTrue(asText.startsWith(KeyFile.PREFIX));
            assertEquals(54 + 1, text.length, "54 characters + line break");
            try (KeyFile parsed = KeyFile.parse(text)) {
                assertArrayEquals(original.id(), parsed.id());
            }
        }
    }

    @Test
    void whitespaceAndLineBreaksAreIgnored() {
        try (KeyFile original = KeyFile.generate(RANDOM)) {
            String text = new String(original.encode(), US_ASCII).strip();
            String wrapped = "  " + text.substring(0, 20) + "\r\n" + text.substring(20) + "\n\n";
            try (KeyFile parsed = KeyFile.parse(wrapped.getBytes(US_ASCII))) {
                assertArrayEquals(original.id(), parsed.id());
            }
        }
    }

    @Test
    void typosAreDetected() {
        try (KeyFile original = KeyFile.generate(RANDOM)) {
            String text = new String(original.encode(), US_ASCII).strip();
            for (int i = KeyFile.PREFIX.length(); i < text.length(); i++) {
                char replacement = text.charAt(i) == 'A' ? 'B' : 'A';
                String typo = text.substring(0, i) + replacement + text.substring(i + 1);
                try (KeyFile parsed = KeyFile.parse(typo.getBytes(US_ASCII))) {
                    // only possible in the last character's two unused padding bits
                    assertArrayEquals(original.id(), parsed.id(), "typo accepted at " + i);
                } catch (IllegalArgumentException expected) {
                    // detected
                }
            }
        }
    }

    @Test
    void invalidInputIsRejected() {
        for (String text : new String[]{"", "spmk1:", "spm1:AAAA", "spmk2:" + "A".repeat(48), "spmk1:!!!", "spmk1:" + "A".repeat(40)}) {
            assertThrows(IllegalArgumentException.class, () -> KeyFile.parse(text.getBytes(US_ASCII)), text);
        }
    }

    @Test
    void recordKeyMatchesAnIndependentHkdf() {
        byte[] vaultKeyBytes = new byte[64];
        Arrays.fill(vaultKeyBytes, (byte) 7);
        try (KeyFile keyFile = KeyFile.generate(RANDOM);
             Secret vaultKey = Secret.wrap(vaultKeyBytes.clone());
             Secret recordKey = keyFile.recordKey(vaultKey)) {
            byte[] keyBytes = Arrays.copyOf(java.util.Base64.getUrlDecoder()
                    .decode(new String(keyFile.encode(), US_ASCII).strip().substring(KeyFile.PREFIX.length())), 32);
            HKDFBytesGenerator reference = new HKDFBytesGenerator(new SHA512Digest());
            reference.init(new HKDFParameters(vaultKeyBytes, keyBytes, "seed-perm-pw-mgr/v1/vault/record-key".getBytes(US_ASCII)));
            byte[] expected = new byte[64];
            reference.generateBytes(expected, 0, 64);
            assertArrayEquals(expected, recordKey.bytes());
            assertFalse(Arrays.equals(vaultKeyBytes, recordKey.bytes()));
        }
    }

    @Test
    void unlockKeyMatchesAnIndependentHkdfAndDiffersFromTheLegacyRecordKey() {
        byte[] kekBytes = new byte[64];
        Arrays.fill(kekBytes, (byte) 9);
        try (KeyFile keyFile = KeyFile.generate(RANDOM);
             Secret kek = Secret.wrap(kekBytes.clone());
             Secret unlockKey = keyFile.unlockKey(kek);
             Secret legacy = keyFile.recordKey(kek)) {
            byte[] keyBytes = Arrays.copyOf(java.util.Base64.getUrlDecoder()
                    .decode(new String(keyFile.encode(), US_ASCII).strip().substring(KeyFile.PREFIX.length())), 32);
            HKDFBytesGenerator reference = new HKDFBytesGenerator(new SHA512Digest());
            reference.init(new HKDFParameters(kekBytes, keyBytes,
                    "seed-perm-pw-mgr/v1/vault/kek-with-keyfile".getBytes(US_ASCII)));
            byte[] expected = new byte[64];
            reference.generateBytes(expected, 0, 64);
            assertArrayEquals(expected, unlockKey.bytes());
            assertFalse(Arrays.equals(legacy.bytes(), unlockKey.bytes()));
        }
    }

    @Test
    void differentKeyFilesGiveDifferentRecordKeysAndIds() {
        try (KeyFile a = KeyFile.generate(RANDOM); KeyFile b = KeyFile.generate(RANDOM);
             Secret vaultKey = Secret.wrap(new byte[64]);
             Secret ra = a.recordKey(vaultKey); Secret rb = b.recordKey(vaultKey)) {
            assertFalse(Arrays.equals(ra.bytes(), rb.bytes()));
            assertFalse(Arrays.equals(a.id(), b.id()));
            assertEquals(8, a.id().length);
        }
    }

    @Test
    void closeWipesTheKey() {
        KeyFile keyFile = KeyFile.generate(RANDOM);
        keyFile.close();
        assertThrows(IllegalStateException.class, keyFile::id);
    }
}
