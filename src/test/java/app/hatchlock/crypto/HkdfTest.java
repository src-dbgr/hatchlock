package app.hatchlock.crypto;

import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.digests.SHA512Digest;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.params.HKDFParameters;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.HexFormat;

import static org.junit.jupiter.api.Assertions.*;

class HkdfTest {

    private static final HexFormat HEX = HexFormat.of();

    // RFC 5869, Appendix A - the RFC only has SHA-256 vectors; the code path is the same for SHA-512
    private final Hkdf sha256 = new Hkdf(SHA256Digest::new);

    @Test
    void rfc5869TestCase1() {
        byte[] ikm = new byte[22];
        Arrays.fill(ikm, (byte) 0x0b);
        byte[] salt = HEX.parseHex("000102030405060708090a0b0c");
        byte[] info = HEX.parseHex("f0f1f2f3f4f5f6f7f8f9");

        byte[] prk = sha256.extract(salt, ikm);
        assertEquals("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5", HEX.formatHex(prk));
        assertEquals("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
                HEX.formatHex(sha256.expand(prk, info, 42)));
    }

    @Test
    void rfc5869TestCase3WithEmptySaltAndInfo() {
        byte[] ikm = new byte[22];
        Arrays.fill(ikm, (byte) 0x0b);

        byte[] prk = sha256.extract(new byte[0], ikm);
        assertEquals("19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04", HEX.formatHex(prk));
        assertEquals("8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8",
                HEX.formatHex(sha256.expand(prk, new byte[0], 42)));
    }

    /** Independent reference: BouncyCastle's HKDF with SHA-512, over the full 255-block range. */
    @Test
    void sha512StreamMatchesBouncyCastle() {
        byte[] prk = new byte[64];
        Arrays.fill(prk, (byte) 7);
        byte[] info = "context".getBytes();
        int length = 255 * 64;

        HKDFBytesGenerator reference = new HKDFBytesGenerator(new SHA512Digest());
        reference.init(HKDFParameters.skipExtractParameters(prk, info));
        byte[] expected = new byte[length];
        reference.generateBytes(expected, 0, length);

        try (Hkdf.ExpandStream stream = Hkdf.sha512().expandStream(prk, info)) {
            for (int i = 0; i < length; i++) {
                assertEquals(expected[i] & 0xFF, stream.nextByte(), "byte " + i);
            }
        }
        assertArrayEquals(Arrays.copyOf(expected, 1000), Hkdf.sha512().expand(prk, info, 1000));
    }

    @Test
    void differentInfoGivesIndependentOutput() {
        byte[] prk = new byte[64];
        assertFalse(Arrays.equals(Hkdf.sha512().expand(prk, new byte[]{1}, 64), Hkdf.sha512().expand(prk, new byte[]{2}, 64)));
    }

    @Test
    void streamIsLimitedTo255Blocks() {
        try (Hkdf.ExpandStream stream = Hkdf.sha512().expandStream(new byte[64], new byte[0])) {
            for (int i = 0; i < 255 * 64; i++) {
                stream.nextByte();
            }
            assertThrows(IllegalStateException.class, stream::nextByte);
        }
        assertThrows(IllegalArgumentException.class, () -> Hkdf.sha512().expand(new byte[64], new byte[0], 255 * 64 + 1));
    }
}
