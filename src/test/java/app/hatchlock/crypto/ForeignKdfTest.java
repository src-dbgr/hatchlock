package app.hatchlock.crypto;

import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;
import org.junit.jupiter.api.Test;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.util.HexFormat;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

/** PBKDF2-HMAC-SHA-256 and plain Argon2id for files of other programs, and their bounds. */
class ForeignKdfTest {

    @Test
    void pbkdf2MatchesRfc7914AndTheJce() throws Exception {
        // RFC 7914, section 11: the first 32 of 64 bytes
        assertEquals("55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc",
                HexFormat.of().formatHex(ForeignKdf.pbkdf2("passwd".getBytes(UTF_8), "salt".getBytes(UTF_8), 1)));
        assertEquals("4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56",
                HexFormat.of().formatHex(ForeignKdf.pbkdf2Sha256("Password".getBytes(UTF_8), "NaCl".getBytes(UTF_8), 80000)));
        String longPassword = "a password longer than one block of SHA-256, which is sixty-four bytes long";
        byte[] jce = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
                .generateSecret(new PBEKeySpec(longPassword.toCharArray(), "s".getBytes(UTF_8), 5000, 256)).getEncoded();
        assertArrayEquals(jce, ForeignKdf.pbkdf2Sha256(longPassword.getBytes(UTF_8), "s".getBytes(UTF_8), 5000));
    }

    @Test
    void argon2idMatchesBouncyCastleWithoutThePool() {
        byte[] salt = "0123456789abcdef".getBytes(UTF_8);
        Argon2BytesGenerator generator = new Argon2BytesGenerator();
        generator.init(new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id).withVersion(Argon2Parameters.ARGON2_VERSION_13)
                .withSalt(salt).withMemoryAsKB(16 * 1024).withIterations(2).withParallelism(2).build());
        byte[] expected = new byte[32];
        generator.generateBytes("pw".getBytes(UTF_8), expected);
        assertArrayEquals(expected, ForeignKdf.argon2id("pw".getBytes(UTF_8), salt, 16, 2, 2));
    }

    @Test
    void parametersOutsideTheBoundsAreRefused() {
        byte[] p = new byte[1];
        assertThrows(IllegalArgumentException.class, () -> ForeignKdf.pbkdf2Sha256(p, p, 4_999));
        assertThrows(IllegalArgumentException.class, () -> ForeignKdf.pbkdf2Sha256(p, p, 2_000_001));
        assertThrows(IllegalArgumentException.class, () -> ForeignKdf.argon2id(p, p, 1025, 3, 4));
        assertThrows(IllegalArgumentException.class, () -> ForeignKdf.argon2id(p, p, 15, 3, 4));
        assertThrows(IllegalArgumentException.class, () -> ForeignKdf.argon2id(p, p, 64, 11, 4));
        assertThrows(IllegalArgumentException.class, () -> ForeignKdf.argon2id(p, p, 64, 1, 4));
        assertThrows(IllegalArgumentException.class, () -> ForeignKdf.argon2id(p, p, 64, 3, 17));
        assertThrows(IllegalArgumentException.class, () -> ForeignKdf.argon2id(p, p, 64, 3, 0));
    }

    /**
     * AES-KDF of KeePass: the key 00..1f under the seed 20..3f, computed outside the JVM with OpenSSL 3 (the last
     * blocks of {@code enc -aes-256-cbc -nopad} over n zero blocks with each half of the key as the IV) and Python's
     * {@code hashlib}. An odd number of rounds, and one past the interval of the cancel check.
     */
    @Test
    void aesKdfMatchesOpenSslForEvenAndOddRounds() {
        java.util.Map<Long, String> vectors = java.util.Map.of(
                1L, "cc90ad15c134f62626e42e128d9ec14cd0f8a74dd38ee7b09847ff1ad4551258",
                100L, "3252d9bbf6a5d5fc3ff2d5ecd5f6694113159c21c3580e7fccf99258cea955e0",
                101L, "6a7b76c5b2cdb0b211b799df1c81e318d3a14b09447cac51eadf9aa3b7d93ab5",
                ForeignKdf.AES_KDF_CANCEL_INTERVAL + 1,
                "b54ec21b8de61ef655b94a45c1169ef71e8869f0411bc9dd71db1c6803c67316");
        byte[] key = range(0x00);
        vectors.forEach((rounds, expected) -> assertEquals(expected,
                HexFormat.of().formatHex(ForeignKdf.aesKdf(key, range(0x20), rounds, () -> false)), rounds + " rounds"));
        assertArrayEquals(range(0x00), key, "the key is not modified");
    }

    private static byte[] range(int from) {
        byte[] out = new byte[32];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) (from + i);
        }
        return out;
    }

    /** The app frees nothing (Epsilon GC), and the rounds are the file's choice: they must cost no memory. */
    @Test
    void aesKdfAllocatesNothingPerRound() {
        var threads = (com.sun.management.ThreadMXBean) java.lang.management.ManagementFactory.getThreadMXBean();
        ForeignKdf.aesKdf(range(0x00), range(0x20), 10, () -> false); // classes loaded
        long start = threads.getCurrentThreadAllocatedBytes();
        ForeignKdf.aesKdf(range(0x00), range(0x20), 10, () -> false);
        long few = threads.getCurrentThreadAllocatedBytes() - start;
        start = threads.getCurrentThreadAllocatedBytes();
        ForeignKdf.aesKdf(range(0x00), range(0x20), 5_000_001, () -> false);
        long many = threads.getCurrentThreadAllocatedBytes() - start;
        assertTrue(many < few + (64 << 10), few + " bytes for 10 rounds, " + many + " bytes for 5 000 001");
    }
}
