package app.hatchlock.crypto;

import org.junit.jupiter.api.Test;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

class Utf8Test {

    @Test
    void roundTrip() {
        String text = "pässwörd 😀 漢";
        char[] decoded = Utf8.decode(text.getBytes(UTF_8));
        assertArrayEquals(text.toCharArray(), decoded);
        assertArrayEquals(text.getBytes(UTF_8), Utf8.encode(text.toCharArray()));
    }

    @Test
    void decodesARangeOnly() {
        byte[] bytes = "xxabcxx".getBytes(UTF_8);
        assertArrayEquals("abc".toCharArray(), Utf8.decode(bytes, 2, 3));
    }

    @Test
    void invalidInputNamesTheOffsetButNotTheContent() {
        byte[] bytes = {'s', 'e', 'c', (byte) 0xC3, 'x'};
        Utf8.InvalidUtf8Exception error = assertThrows(Utf8.InvalidUtf8Exception.class, () -> Utf8.decode(bytes));
        assertEquals(3, error.offset());
        assertFalse(error.getMessage().contains("sec"));
        assertThrows(Utf8.InvalidUtf8Exception.class, () -> Utf8.decode(new byte[] {(byte) 0xED, (byte) 0xA0, (byte) 0x80}),
                "an encoded surrogate is not UTF-8");
    }
}
