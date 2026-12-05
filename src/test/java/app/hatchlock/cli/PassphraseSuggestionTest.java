package app.hatchlock.cli;

import org.junit.jupiter.api.Test;

import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class PassphraseSuggestionTest {

    private static ScriptedTerminal run(String commandLine, int expectedExit) {
        ScriptedTerminal terminal = new ScriptedTerminal();
        assertEquals(expectedExit, PassphraseSuggestion.run(terminal, new SecureRandom(), Arguments.parse(commandLine.split(" "))),
                terminal.errors.toString());
        return terminal;
    }

    @Test
    void printsOneSuggestionWithItsStrengthAndANote() {
        ScriptedTerminal terminal = run("passphrase", VaultCli.OK);
        assertEquals(1, terminal.secrets.size());
        assertTrue(terminal.secrets.getFirst().matches("[a-z]+(-[a-z]+){5,11}"), terminal.secrets.getFirst());
        assertEquals("6 random words from the EFF word list: 77.5 bits (38.8 bits against a quantum computer using Grover search).",
                terminal.output.get(0));
        assertTrue(terminal.output.get(1).startsWith("Write it down and keep it somewhere safe"), terminal.output.get(1));
        assertEquals("It stays in this terminal's scrollback until you clear it or close the window.", terminal.output.get(2));
        assertNotEquals(terminal.secrets.getFirst(), run("passphrase", VaultCli.OK).secrets.getFirst(), "random every time");
    }

    @Test
    void wordsFiveToTen() {
        assertTrue(run("passphrase --words 5", VaultCli.OK).output.getFirst()
                .startsWith("5 random words from the EFF word list: 64.6 bits (32.3 bits"));
        assertTrue(run("passphrase --words 10", VaultCli.OK).output.getFirst()
                .startsWith("10 random words from the EFF word list: 129.2 bits (64.6 bits"));
        for (String words : List.of("4", "11", "six", "-6", "006", "06")) {
            ScriptedTerminal terminal = run("passphrase --words " + words, VaultCli.FAILED);
            assertEquals("The number of words must be 5 to 10.", terminal.errors.getFirst(), words);
            assertTrue(terminal.secrets.isEmpty());
        }
        assertEquals("Usage: hatch passphrase [--words <n>]", run("passphrase extra", VaultCli.FAILED).errors.getFirst());
    }

    @Test
    void theShownPassphraseIsWipedAfterwards() {
        List<char[]> shown = new ArrayList<>();
        ScriptedTerminal terminal = new ScriptedTerminal() {
            @Override
            public void secret(String label, char[] value, boolean masked) {
                assertFalse(masked, "a suggestion is shown in plain text, to be written down");
                assertEquals("Suggested master passphrase:", label);
                assertNotEquals(0, value[0]);
                shown.add(value);
            }
        };
        assertEquals(VaultCli.OK, PassphraseSuggestion.run(terminal, new SecureRandom(), Arguments.parse(new String[]{"passphrase"})));
        assertEquals(1, shown.size());
        for (char c : shown.getFirst()) {
            assertEquals('\0', c);
        }
    }

    @Test
    void theCommandTakesOnlyWords() {
        assertEquals("passphrase", Commands.check(Arguments.parse(new String[]{"passphrase", "--words", "8"})).name());
        String message = assertThrows(IllegalArgumentException.class,
                () -> Commands.check(Arguments.parse(new String[]{"passphrase", "--vault", "work"}))).getMessage();
        assertTrue(message.startsWith("--vault does not apply to hatch passphrase."), message);
        assertTrue(message.contains("hatch passphrase [--words <n>]"), message);
    }
}
