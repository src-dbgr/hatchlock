package app.hatchlock.crypto;

import org.bouncycastle.crypto.generators.SCrypt;
import org.bouncycastle.util.encoders.Hex;
import org.junit.jupiter.api.Test;

import java.util.Random;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class ScryptTest {

    /** RFC 7914, section 12, third vector: N = 16384, r = 8, p = 1. */
    @Test
    void matchesTheTestVectorOfRfc7914() {
        byte[] expected = Hex.decode("7023bdcb3afd7348461c06cd81fd38ebfda8fbba904f8e3ea9b543f6545da1f2"
                + "d5432955613f0fcf62d49705242a9af9e61e85dc0d651e40dfcf017b45575887");
        assertArrayEquals(expected, Scrypt.derive("pleaseletmein".getBytes(US_ASCII), "SodiumChloride".getBytes(US_ASCII),
                14, 64));
    }

    /** RFC 7914, section 12, fourth vector: N = 2^20, r = 8, p = 1, the work factor of exports (1 GiB, about 1.4 s). */
    @Test
    void matchesTheTestVectorOfRfc7914AtTheExportWorkFactor() {
        byte[] expected = Hex.decode("2101cb9b6a511aaeaddbbe09cf70f881ec568d574a2ffd4dabe5ee9820adaa47"
                + "8e56fd8f4ba5d09ffa1c6d927c40f4c337304049e8a952fbcbf45c6fa77a41a4");
        assertArrayEquals(expected, Scrypt.derive("pleaseletmein".getBytes(US_ASCII), "SodiumChloride".getBytes(US_ASCII),
                20, 64));
    }

    @Test
    void matchesBouncyCastleForOtherInputsWorkFactorsAndLengths() {
        Random random = new Random(7);
        for (int logN = Scrypt.MIN_LOG_N; logN <= 12; logN++) {
            for (int length : new int[]{1, 16, 32, 33, 100}) {
                byte[] passphrase = new byte[random.nextInt(80)];
                byte[] salt = new byte[random.nextInt(60)];
                random.nextBytes(passphrase);
                random.nextBytes(salt);
                assertArrayEquals(SCrypt.generate(passphrase, salt, 1 << logN, 8, 1, length),
                        Scrypt.derive(passphrase, salt, logN, length), "logN " + logN + ", length " + length);
            }
        }
    }

    @Test
    void refusesWorkFactorsOutsideTheSupportedRange() {
        assertThrows(IllegalArgumentException.class, () -> Scrypt.derive(new byte[1], new byte[1], Scrypt.MIN_LOG_N - 1, 32));
        assertThrows(IllegalArgumentException.class, () -> Scrypt.derive(new byte[1], new byte[1], Scrypt.MAX_LOG_N + 1, 32));
        assertThrows(IllegalArgumentException.class, () -> Scrypt.derive(new byte[1], new byte[1], 10, 0));
    }
}
