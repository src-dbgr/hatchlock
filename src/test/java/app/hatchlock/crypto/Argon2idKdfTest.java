package app.hatchlock.crypto;

import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.HexFormat;

import static org.junit.jupiter.api.Assertions.*;

class Argon2idKdfTest {

    private final Argon2idKdf kdf = new Argon2idKdf();

    /** Verifies the underlying library against RFC 9106, section 5.3. */
    @Test
    void bouncyCastleMatchesRfc9106TestVector() {
        Argon2BytesGenerator generator = new Argon2BytesGenerator();
        generator.init(new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                .withVersion(Argon2Parameters.ARGON2_VERSION_13)
                .withSalt(filled(16, 0x02))
                .withSecret(filled(8, 0x03))
                .withAdditional(filled(12, 0x04))
                .withMemoryAsKB(32)
                .withIterations(3)
                .withParallelism(4)
                .build());
        byte[] tag = new byte[32];
        generator.generateBytes(filled(32, 0x01), tag);

        assertEquals("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659", HexFormat.of().formatHex(tag));
    }

    @Test
    void isDeterministicAndSaltDependent() {
        byte[] salt1 = filled(32, 1);
        byte[] salt2 = filled(32, 2);
        try (Secret master = Secret.fromPassphrase("correct horse battery staple".toCharArray());
             Secret a = kdf.deriveKey(master, salt1, KdfParameters.MINIMUM);
             Secret b = kdf.deriveKey(master, salt1, KdfParameters.MINIMUM);
             Secret c = kdf.deriveKey(master, salt2, KdfParameters.MINIMUM)) {
            assertEquals(KeyDerivationFunction.KEY_LENGTH, a.length());
            assertArrayEquals(a.bytes(), b.bytes());
            assertFalse(Arrays.equals(a.bytes(), c.bytes()));
        }
    }

    @Test
    void costParametersChangeTheKey() {
        byte[] salt = filled(32, 1);
        try (Secret master = Secret.fromPassphrase("correct horse battery staple".toCharArray());
             Secret a = kdf.deriveKey(master, salt, KdfParameters.MINIMUM);
             Secret b = kdf.deriveKey(master, salt, new KdfParameters(64 * 1024, 4, 4))) {
            assertFalse(Arrays.equals(a.bytes(), b.bytes()));
        }
    }

    private static byte[] filled(int length, int value) {
        byte[] bytes = new byte[length];
        Arrays.fill(bytes, (byte) value);
        return bytes;
    }
}
