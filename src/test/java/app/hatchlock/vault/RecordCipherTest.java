package app.hatchlock.vault;

import app.hatchlock.crypto.Secret;
import app.hatchlock.vault.RecordCipher.InvalidRecordException;
import org.bouncycastle.crypto.digests.SHA512Digest;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.macs.HMac;
import org.bouncycastle.crypto.params.HKDFParameters;
import org.bouncycastle.crypto.params.KeyParameter;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.ByteArrayOutputStream;
import java.security.SecureRandom;
import java.util.Arrays;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

class RecordCipherTest {

    private final SecureRandom random = new SecureRandom();
    private final byte[] aad = "3f1c2d4e-0000-4000-8000-000000000001".getBytes(US_ASCII);

    private Secret key() {
        byte[] bytes = new byte[64];
        random.nextBytes(bytes);
        return Secret.wrap(bytes);
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 1, 63, 64, 65, 1000, RecordCipher.MAX_PLAINTEXT_LENGTH})
    void roundTrip(int length) throws InvalidRecordException {
        byte[] plaintext = new byte[length];
        random.nextBytes(plaintext);
        try (Secret key = key()) {
            byte[] record = RecordCipher.seal(key, aad, plaintext, random);
            assertEquals(1 + 32 + length + 64, record.length);
            assertArrayEquals(plaintext, RecordCipher.open(key, aad, record));
        }
    }

    @Test
    void everyModifiedByteIsRejected() throws InvalidRecordException {
        byte[] plaintext = "{\"site\":\"example.org\"}".getBytes(UTF_8);
        try (Secret key = key()) {
            byte[] record = RecordCipher.seal(key, aad, plaintext, random);
            for (int i = 0; i < record.length; i++) {
                for (int bit = 0; bit < 8; bit++) {
                    byte[] tampered = record.clone();
                    tampered[i] ^= (byte) (1 << bit);
                    assertThrows(InvalidRecordException.class, () -> RecordCipher.open(key, aad, tampered),
                            "byte " + i + " bit " + bit);
                }
            }
            // truncated and extended records
            for (int length = 0; length < record.length; length++) {
                byte[] truncated = Arrays.copyOf(record, length);
                assertThrows(InvalidRecordException.class, () -> RecordCipher.open(key, aad, truncated));
            }
            byte[] extended = Arrays.copyOf(record, record.length + 1);
            assertThrows(InvalidRecordException.class, () -> RecordCipher.open(key, aad, extended));
            assertArrayEquals(plaintext, RecordCipher.open(key, aad, record));
        }
    }

    @Test
    void recordsCannotBeSwappedBetweenIds() throws InvalidRecordException {
        byte[] otherAad = "3f1c2d4e-0000-4000-8000-000000000002".getBytes(US_ASCII);
        try (Secret key = key()) {
            byte[] first = RecordCipher.seal(key, aad, "first".getBytes(UTF_8), random);
            byte[] second = RecordCipher.seal(key, otherAad, "second".getBytes(UTF_8), random);
            assertThrows(InvalidRecordException.class, () -> RecordCipher.open(key, aad, second));
            assertThrows(InvalidRecordException.class, () -> RecordCipher.open(key, otherAad, first));
            assertThrows(InvalidRecordException.class, () -> RecordCipher.open(key, new byte[0], first));
            assertArrayEquals("first".getBytes(UTF_8), RecordCipher.open(key, aad, first));
        }
    }

    @Test
    void wrongKeyIsRejected() {
        try (Secret key = key(); Secret other = key()) {
            byte[] record = RecordCipher.seal(key, aad, "secret notes".getBytes(UTF_8), random);
            assertThrows(InvalidRecordException.class, () -> RecordCipher.open(other, aad, record));
        }
    }

    @Test
    void everySealUsesAFreshNonce() {
        byte[] plaintext = "same plaintext".getBytes(UTF_8);
        try (Secret key = key()) {
            byte[] first = RecordCipher.seal(key, aad, plaintext, random);
            byte[] second = RecordCipher.seal(key, aad, plaintext, random);
            assertFalse(Arrays.equals(Arrays.copyOfRange(first, 1, 33), Arrays.copyOfRange(second, 1, 33)));
            assertFalse(Arrays.equals(first, second));
        }
    }

    @Test
    void plaintextSizeIsLimited() {
        try (Secret key = key()) {
            byte[] tooLarge = new byte[RecordCipher.MAX_PLAINTEXT_LENGTH + 1];
            assertThrows(IllegalArgumentException.class, () -> RecordCipher.seal(key, aad, tooLarge, random));
            // a forged oversized record is rejected before any MAC computation
            byte[] forged = new byte[1 + 32 + tooLarge.length + 64];
            forged[0] = RecordCipher.VERSION;
            assertThrows(InvalidRecordException.class, () -> RecordCipher.open(key, aad, forged));
        }
    }

    @Test
    void unknownVersionIsRejected() {
        try (Secret key = key()) {
            byte[] record = RecordCipher.seal(key, aad, "x".getBytes(UTF_8), random);
            record[0] = 2;
            assertThrows(InvalidRecordException.class, () -> RecordCipher.open(key, aad, record));
        }
    }

    /** Recomputes the whole construction with BouncyCastle's independent HKDF and HMAC. */
    @Test
    void matchesIndependentBouncyCastleComputation() {
        byte[] vk = new byte[64];
        random.nextBytes(vk);
        byte[] nonce = new byte[32];
        random.nextBytes(nonce);
        byte[] plaintext = new byte[5000]; // 79 keystream blocks
        random.nextBytes(plaintext);

        byte[] record;
        try (Secret key = Secret.wrap(vk.clone())) {
            record = RecordCipher.seal(key, aad, plaintext, nonce);
        }

        byte[] k = bcHkdfExpand(vk, concat("seed-perm-pw-mgr/v1/vault/record\0".getBytes(US_ASCII), nonce), 128);
        byte[] encKey = Arrays.copyOfRange(k, 0, 64);
        byte[] macKey = Arrays.copyOfRange(k, 64, 128);
        byte[] keystream = bcHkdfExpand(encKey, "seed-perm-pw-mgr/v1/vault/keystream".getBytes(US_ASCII), plaintext.length);
        byte[] ciphertext = new byte[plaintext.length];
        for (int i = 0; i < plaintext.length; i++) {
            ciphertext[i] = (byte) (plaintext[i] ^ keystream[i]);
        }
        byte[] header = concat(new byte[] {1, (byte) (aad.length >>> 8), (byte) aad.length}, aad, nonce);
        HMac hmac = new HMac(new SHA512Digest());
        hmac.init(new KeyParameter(macKey));
        hmac.update(header, 0, header.length);
        hmac.update(ciphertext, 0, ciphertext.length);
        byte[] tag = new byte[64];
        hmac.doFinal(tag, 0);

        assertArrayEquals(concat(new byte[] {1}, nonce, ciphertext, tag), record);
    }

    private static byte[] bcHkdfExpand(byte[] prk, byte[] info, int length) {
        HKDFBytesGenerator hkdf = new HKDFBytesGenerator(new SHA512Digest());
        hkdf.init(HKDFParameters.skipExtractParameters(prk, info));
        byte[] out = new byte[length];
        hkdf.generateBytes(out, 0, length);
        return out;
    }

    private static byte[] concat(byte[]... parts) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] part : parts) {
            out.writeBytes(part);
        }
        return out.toByteArray();
    }
}
