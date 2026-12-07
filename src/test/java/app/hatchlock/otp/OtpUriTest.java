package app.hatchlock.otp;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.List;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

/** The normalised URI of docs/vault-format-7.md, 11.1: writer rules (normalise) and reader rules (read). */
class OtpUriTest {

    private static final String KEY = "JBSWY3DPEHPK3PXP";

    private static String normalise(String input) {
        return new String(OtpUri.normalise(input.getBytes(UTF_8)), UTF_8);
    }

    private static void refused(String input, String messagePart) {
        InvalidOtpException e = assertThrows(InvalidOtpException.class, () -> OtpUri.normalise(input.getBytes(UTF_8)),
                input);
        assertTrue(e.getMessage().contains(messagePart), e.getMessage());
        assertFalse(e.getMessage().contains(KEY), "never the key in a message");
    }

    @Test
    void aBareKeyGetsAnEmptyLabelAndAllDefaults() {
        String expected = "otpauth://totp/?secret=" + KEY + "&algorithm=SHA1&digits=6&period=30";
        assertEquals(expected, normalise(KEY));
        assertEquals(expected, normalise("  jbsw y3dp ehpk 3pxp==\n"), "spaces, trailing =, lower case");
    }

    @Test
    void aFullUriIsWrittenInTheOrderOfTheGrammar() {
        assertEquals("otpauth://totp/ACME%20Co%3Aalice%40example.com?secret=" + KEY
                        + "&issuer=ACME%20Co&algorithm=SHA256&digits=8&period=60",
                normalise("otpauth://totp/ACME%20Co:alice@example.com?period=60&digits=8&issuer=ACME%20Co&secret="
                        + KEY.toLowerCase() + "&algorithm=sha256"));
    }

    @Test
    void schemeAndTypeAreComparedWithoutCaseAndUnknownParametersDropped() {
        assertEquals("otpauth://totp/a?secret=" + KEY + "&algorithm=SHA1&digits=6&period=30",
                normalise("OTPAUTH://TOTP/a?secret=" + KEY + "&image=https%3A%2F%2Fevil.example%2Fx.png&counter=4&x=y"));
    }

    @Test
    void plusStaysPlusAndPercentIsDecodedThenWrittenAgain() {
        assertEquals("otpauth://totp/a%2Bb%20c?secret=" + KEY + "&issuer=x%2By&algorithm=SHA1&digits=6&period=30",
                normalise("otpauth://totp/a+b%20c?secret=" + KEY + "&issuer=x+y"));
        assertEquals("otpauth://totp/%C3%A9?secret=" + KEY + "&algorithm=SHA1&digits=6&period=30",
                normalise("otpauth://totp/é?secret=" + KEY), "raw UTF-8 is percent-encoded");
        assertEquals("otpauth://totp/a?secret=" + KEY + "&algorithm=SHA1&digits=6&period=30",
                normalise("otpauth://totp/a?secret=" + KEY.substring(0, 8) + "%20" + KEY.substring(8) + "&issuer="),
                "%20 in the key is removed; an empty issuer omitted");
    }

    @Test
    void theLabelIsKeptAsOneTextAndMayBeEmpty() {
        assertEquals("otpauth://totp/?secret=" + KEY + "&algorithm=SHA1&digits=6&period=30",
                normalise("otpauth://totp/?secret=" + KEY));
        assertTrue(normalise("otpauth://totp/Issuer:account?secret=" + KEY + "&issuer=Other")
                .startsWith("otpauth://totp/Issuer%3Aaccount?"));
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
            "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP#x | #",
            "otpauth://totp/a#?secret=JBSWY3DPEHPK3PXP | #",
            "otpauth://hotp/a?secret=JBSWY3DPEHPK3PXP&counter=1 | Counter-based",
            "otpauth://other/a?secret=JBSWY3DPEHPK3PXP | otpauth://totp/",
            "steam://JBSWY3DPEHPK3PXP | steam",
            "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&encoder=steam | encoder",
            "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&encoder= | encoder",
            "otpauth://totp?secret=JBSWY3DPEHPK3PXP | /",
            "otpauth://totp/a?issuer=x | no secret",
            "otpauth://totp/a | no secret",
            "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&secret=JBSWY3DPEHPK3PXP | twice",
            "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&issuer=a&issuer=b | twice",
            "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&digits=6&digits=6 | twice",
            "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&period=30&period=30 | twice",
            "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&algorithm=SHA1&algorithm=SHA1 | twice",
            "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&x | name=value",
            "otpauth://totp/a%4?secret=JBSWY3DPEHPK3PXP | %",
            "otpauth://totp/a%zz?secret=JBSWY3DPEHPK3PXP | %",
            "otpauth://totp/a?secret=JBSWY3DPEHPK3PX%P | %",
            "otpauth://totp/a%0A?secret=JBSWY3DPEHPK3PXP | control",
            "otpauth://totp/a%C2%85?secret=JBSWY3DPEHPK3PXP | control",
            "otpauth://totp/a%FF?secret=JBSWY3DPEHPK3PXP | UTF-8",
            "otpauth://totp/a%ED%A0%80?secret=JBSWY3DPEHPK3PXP | UTF-8",
            "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&issuer=%07 | control",
            "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&algorithm=MD5 | algorithm",
            "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&algorithm=SHA-1 | algorithm",
            "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&digits=5 | digits",
            "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&digits=9 | digits",
            "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&digits=06 | digits",
            "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&period=14 | period",
            "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&period=301 | period",
            "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&period=030 | period",
            "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&period=+30 | period",
            "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&period= | period",
            "otpauth://totp/a?secret=JBSWY3DPEHPK3PX | base32",
            "otpauth://totp/a?secret=JBSWY3DPEHPK3PX1 | base32",
            "otpauth://totp/a?secret=JBSWY3DPEHPK3PXPB | bits",
            "JBSWY3DPEHPK3PX | base32",
            "' ' | key"})
    void refusedInput(String input, String messagePart) {
        refused(input, messagePart);
    }

    @Test
    void theBoundsAreAccepted() {
        assertTrue(normalise("otpauth://totp/a?secret=" + KEY + "&digits=7&period=15").endsWith("&digits=7&period=15"));
        assertTrue(normalise("otpauth://totp/a?secret=" + KEY + "&digits=8&period=300").endsWith("&digits=8&period=300"));
        assertTrue(normalise("otpauth://totp/a?secret=" + KEY + "&algorithm=sha512").contains("&algorithm=SHA512&"));
        String longest = "A".repeat(128);
        assertTrue(normalise(longest).contains(longest));
    }

    @Test
    void theWholeUriHasAtMost2048Bytes() {
        String base = "otpauth://totp/?secret=" + KEY + "&algorithm=SHA1&digits=6&period=30";
        String fits = "otpauth://totp/" + "a".repeat(2048 - base.length()) + "?secret=" + KEY;
        assertEquals(2048, OtpUri.normalise(fits.getBytes(US_ASCII)).length);
        refused("otpauth://totp/" + "a".repeat(2049 - base.length()) + "?secret=" + KEY, "2048");
        refused("otpauth://totp/" + "%20".repeat(700) + "?secret=" + KEY, "2048"); // grows when percent-encoded
    }

    @Test
    void normalisingTwiceChangesNothing() {
        String once = normalise("otpauth://totp/A%20b:c?secret=jbsw y3dp ehpk 3pxp&issuer=I+J&digits=7&period=45");
        assertEquals(once, normalise(once));
    }

    /** Edge cases of the query: an empty pair, a % at the very end, the parameter name in upper case. */
    @Test
    void anEmptyPairAPercentAtTheEndAndAnUpperCaseNameAreRefused() {
        refused("otpauth://totp/a?secret=" + KEY + "&&issuer=x", "name=value");
        refused("otpauth://totp/a?secret=" + KEY + "&", "name=value");
        refused("otpauth://totp/a?&secret=" + KEY, "name=value");
        refused("otpauth://totp/a?secret=" + KEY + "&issuer=x%", "% that is not followed by two hex digits");
        refused("otpauth://totp/a?secret=" + KEY + "&issuer=x%4", "% that is not followed by two hex digits");
        refused("otpauth://totp/a%?secret=" + KEY, "label of the URI has a %");
        refused("otpauth://totp/a?secret=" + KEY + "%", "secret of the URI has a %");
        refused("otpauth://totp/a?SECRET=" + KEY, "no secret"); // names are compared exactly; SECRET is another one
        assertEquals("otpauth://totp/a?secret=" + KEY + "&algorithm=SHA1&digits=6&period=30",
                normalise("otpauth://totp/a?SECRET=x&secret=" + KEY), "an unknown parameter beside it is dropped");

        for (String value : List.of("otpauth://totp/a?SECRET=" + KEY, "otpauth://totp/a?secret=" + KEY + "%",
                "otpauth://totp/a?secret=" + KEY + "&", "otpauth://totp/a?secret=" + KEY + "&&")) {
            assertThrows(InvalidOtpException.class, () -> OtpUri.read(value.getBytes(US_ASCII)).close(), value);
        }
        try (OtpUri.Parameters p = OtpUri.read(("otpauth://totp/a%?secret=" + KEY + "&issuer=x%").getBytes(US_ASCII))) {
            assertEquals(10, p.key().length, "the reader does not decode label and issuer: it never shows them");
        }
    }

    // ---- reader rules ----

    @Test
    void theReaderTakesDefaultsAndIgnoresOtherParameters() {
        try (OtpUri.Parameters p = OtpUri.read(("otpauth://totp/x?secret=" + KEY + "&image=y&issuer=%%").getBytes(US_ASCII))) {
            assertEquals(OtpUri.Algorithm.SHA1, p.algorithm());
            assertEquals(6, p.digits());
            assertEquals(30, p.period());
            assertEquals(10, p.key().length);
        }
        try (OtpUri.Parameters p = OtpUri.read(("otpauth://totp/?period=60&digits=8&algorithm=SHA512&secret=" + KEY)
                .getBytes(US_ASCII))) {
            assertEquals(OtpUri.Algorithm.SHA512, p.algorithm());
            assertEquals(8, p.digits());
            assertEquals(60, p.period());
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "otpauth://TOTP/?secret=JBSWY3DPEHPK3PXP",
            "OTPAUTH://totp/?secret=JBSWY3DPEHPK3PXP",
            "otpauth://totp/JBSWY3DPEHPK3PXP",
            "otpauth://totp/?",
            "otpauth://totp/?issuer=x",
            "otpauth://totp/?secret=JBSWY3DPEHPK3PXP&secret=JBSWY3DPEHPK3PXP",
            "otpauth://totp/?secret=JBSWY3DPEHPK3PXP&digits=6&digits=6",
            "otpauth://totp/?secret=JBSWY3DPEHPK3PXP&issuer=a&issuer=a",
            "otpauth://totp/?secret=jbswy3dpehpk3pxp",
            "otpauth://totp/?secret=JBSWY3DPEHPK3PXP=",
            "otpauth://totp/?secret=JBSWY3DPEHPK3PXPB",
            "otpauth://totp/?secret=JBSWY3DPEHPK3PXP&algorithm=sha1",
            "otpauth://totp/?secret=JBSWY3DPEHPK3PXP&digits=9",
            "otpauth://totp/?secret=JBSWY3DPEHPK3PXP&period=0",
            "otpauth://totp/?secret=JBSWY3DPEHPK3PXP&period=400",
            "otpauth://totp/?secret=JBSWY3DPEHPK3PXP&&digits=6",
            "otpauth://totp/?secret=JBSWY3DPEHPK3PXP&flag",
            "otpauth://hotp/?secret=JBSWY3DPEHPK3PXP"})
    void theReaderRefusesValuesThatBreakItsRules(String value) {
        assertThrows(InvalidOtpException.class, () -> OtpUri.read(value.getBytes(US_ASCII)).close(), value);
    }
}
