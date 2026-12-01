package app.hatchlock.web;

import app.hatchlock.crypto.Secret;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

class SecretFrameTest {

    /** Builds a frame: per field 4 bytes big-endian length, then the bytes. */
    static byte[] frame(byte[]... fields) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] field : fields) {
            out.write(field.length >>> 24);
            out.write(field.length >>> 16);
            out.write(field.length >>> 8);
            out.write(field.length);
            out.writeBytes(field);
        }
        return out.toByteArray();
    }

    @Test
    void splitsFieldsIncludingEmptyOnes() {
        byte[] body = frame("{\"site\":\"a\"}".getBytes(UTF_8), new byte[0], "pässword".getBytes(UTF_8));
        try (SecretFrame frame = SecretFrame.parse(body, 3)) {
            assertEquals(3, frame.size());
            assertEquals("{\"site\":\"a\"}", new String(frame.field(0), UTF_8));
            assertTrue(frame.isEmpty(1));
            assertArrayEquals("pässword".toCharArray(), frame.chars(2));
            assertEquals("SecretFrame[fields=3]", frame.toString(), "never prints content");
        }
        assertEquals("pässword", new String(body, body.length - 9, 9, UTF_8), "the caller's body is not modified");
    }

    @Test
    void malformedFramesAreRejected() {
        byte[] valid = frame("a".getBytes(UTF_8), "b".getBytes(UTF_8));
        assertMalformed(new byte[0], 1);
        assertMalformed(new byte[]{0, 0, 0}, 1);                       // truncated length
        assertMalformed(new byte[]{0, 0, 0, 5, 'a', 'b'}, 1);          // length beyond the body
        assertMalformed(new byte[]{(byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, 'a'}, 1); // 4 GiB, unsigned
        assertMalformed(new byte[]{(byte) 0x80, 0, 0, 0, 'a'}, 1);     // would be negative if signed
        assertMalformed(valid, 3);                                      // too few fields
        assertMalformed(valid, 1);                                      // trailing bytes
        byte[] trailing = java.util.Arrays.copyOf(valid, valid.length + 1);
        assertMalformed(trailing, 2);
        assertDoesNotThrow(() -> SecretFrame.parse(valid, 2).close());
    }

    private static void assertMalformed(byte[] body, int fields) {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> SecretFrame.parse(body, fields));
        assertEquals("Malformed request", e.getMessage());
    }

    @Test
    void closeWipesEveryField() {
        SecretFrame frame = SecretFrame.parse(frame("secret".getBytes(UTF_8), "more".getBytes(UTF_8)), 2);
        byte[] first = frame.field(0);
        byte[] second = frame.field(1);
        frame.close();
        assertArrayEquals(new byte[6], first);
        assertArrayEquals(new byte[4], second);
    }

    @Test
    void passphraseFieldsAreRequiredAndNormalised() {
        try (SecretFrame frame = SecretFrame.parse(frame(new byte[0], "äbc".getBytes(UTF_8)), 2)) {
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> frame.passphrase(0, "master passphrase"));
            assertEquals("The master passphrase is required", e.getMessage());
            try (Secret secret = frame.passphrase(1, "master passphrase")) {
                assertArrayEquals("äbc".getBytes(UTF_8), secret.bytes(), "NFC");
            }
            assertEquals("äbc", new String(frame.field(1), UTF_8), "the field itself stays until close");
        }
    }

    @Test
    void utf8IsDecodedStrictly() {
        assertArrayEquals("😀x".toCharArray(), SecretFrame.decodeUtf8("😀x".getBytes(UTF_8)));
        assertArrayEquals(new char[0], SecretFrame.decodeUtf8(new byte[0]));
        for (byte[] invalid : new byte[][]{{(byte) 0xC3}, {(byte) 0xFF}, {(byte) 0xED, (byte) 0xA0, (byte) 0x80}, {'a', (byte) 0x80}}) {
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> SecretFrame.decodeUtf8(invalid));
            assertEquals("The text is not valid UTF-8", e.getMessage());
        }
    }
}
