package app.hatchlock.cli;

import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

class ConsoleTerminalTest {

    private final ByteArrayOutputStream output = new ByteArrayOutputStream();
    private final ConsoleTerminal terminal = new ConsoleTerminal(null, new ByteArrayInputStream(new byte[0]),
            new PrintStream(output, true, UTF_8), output, false);

    @Test
    void aShownPasswordWithReplacedCharactersSaysSo() {
        char[] password = "a?b​c\u0007".toCharArray(); // a literal "?", a zero-width space and BEL
        terminal.secret("Password:", password, false);
        String printed = output.toString(UTF_8);
        assertTrue(printed.contains("Password: a?b?c?"), printed);
        assertTrue(printed.contains("The password contains 2 invisible or control characters, shown as ?. "
                + "Use --copy to get it exactly."), "the literal ? is not counted: " + printed);
        assertArrayEquals("a?b​c\u0007".toCharArray(), password, "the array is not modified");
    }

    @Test
    void oneReplacedCharacterIsSingular() {
        terminal.secret("Password:", "x‮y".toCharArray(), true);
        assertTrue(output.toString(UTF_8).contains("contains 1 invisible or control character, shown as ?."));
    }

    @Test
    void anOrdinaryPasswordGetsNoNote() {
        terminal.secret("Password:", "plain?password".toCharArray(), false);
        assertFalse(output.toString(UTF_8).contains("invisible"));
    }

    @Test
    void replaceInPlaceCountsCodePoints() {
        char[] text = "󠁁a\u0000".toCharArray(); // a tag character (two chars) and NUL
        assertEquals(2, Printable.replaceInPlace(text));
        assertArrayEquals("??a?".toCharArray(), text);
        assertEquals(0, Printable.replaceInPlace("fine".toCharArray()));
    }
}
