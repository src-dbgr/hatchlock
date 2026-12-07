package app.hatchlock.otp;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static org.junit.jupiter.api.Assertions.*;

/** RFC 6238, Appendix B, for all three algorithms, through the stored URI form as well. */
class TotpTest {

    private static final String SEED20 = "12345678901234567890";
    private static final String SEED32 = "12345678901234567890123456789012";
    private static final String SEED64 = "1234567890123456789012345678901234567890123456789012345678901234";

    @ParameterizedTest
    @CsvSource({
            "59, SHA1, 94287082", "59, SHA256, 46119246", "59, SHA512, 90693936",
            "1111111109, SHA1, 07081804", "1111111109, SHA256, 68084774", "1111111109, SHA512, 25091201",
            "1111111111, SHA1, 14050471", "1111111111, SHA256, 67062674", "1111111111, SHA512, 99943326",
            "1234567890, SHA1, 89005924", "1234567890, SHA256, 91819424", "1234567890, SHA512, 93441116",
            "2000000000, SHA1, 69279037", "2000000000, SHA256, 90698825", "2000000000, SHA512, 38618901",
            "20000000000, SHA1, 65353130", "20000000000, SHA256, 77737706", "20000000000, SHA512, 47863826"})
    void rfc6238AppendixB(long time, OtpUri.Algorithm algorithm, String expected) {
        String seed = switch (algorithm) {
            case SHA1 -> SEED20;
            case SHA256 -> SEED32;
            case SHA512 -> SEED64;
        };
        assertEquals(Integer.parseInt(expected), Totp.code(seed.getBytes(US_ASCII), algorithm, 8, time / 30));

        // the same through a stored value: base32 key of 32, 52 and 103 characters (the last with 3 trailing bits)
        String uri = "otpauth://totp/?secret=" + Base32KeyTest.encode(seed.getBytes(US_ASCII))
                + "&algorithm=" + algorithm + "&digits=8&period=30";
        try (OtpUri.Parameters parameters = OtpUri.read(uri.getBytes(US_ASCII))) {
            Totp.Code code = Totp.at(parameters, time);
            assertEquals(expected, code.code());
            assertEquals(30 - time % 30, code.remaining());
        }
    }

    @Test
    void leadingZerosRemainingAndShortCodes() {
        String uri = "otpauth://totp/?secret=" + Base32KeyTest.encode(SEED20.getBytes(US_ASCII))
                + "&algorithm=SHA1&digits=6&period=30";
        try (OtpUri.Parameters parameters = OtpUri.read(uri.getBytes(US_ASCII))) {
            assertEquals("081804", Totp.at(parameters, 1111111109).code(), "six digits of 07081804");
            assertEquals(1, Totp.at(parameters, 59).remaining());
            assertEquals(30, Totp.at(parameters, 60).remaining());
            assertThrows(IllegalArgumentException.class, () -> Totp.at(parameters, -1));
        }
        String seven = "otpauth://totp/?secret=" + Base32KeyTest.encode(SEED20.getBytes(US_ASCII)) + "&digits=7&period=60";
        try (OtpUri.Parameters parameters = OtpUri.read(seven.getBytes(US_ASCII))) {
            Totp.Code code = Totp.at(parameters, 59);
            assertEquals(7, code.code().length());
            assertEquals(1, code.remaining());
            assertEquals(60, code.period());
        }
    }

    @Test
    void theKeyOfTheParametersIsWiped() {
        String uri = "otpauth://totp/?secret=" + Base32KeyTest.encode(SEED20.getBytes(US_ASCII));
        OtpUri.Parameters parameters = OtpUri.read(uri.getBytes(US_ASCII));
        byte[] key = parameters.key();
        parameters.close();
        assertArrayEquals(new byte[20], key);
    }
}
