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
}
