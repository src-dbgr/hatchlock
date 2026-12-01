package app.hatchlock.cli;

import app.hatchlock.FastTestKdf;
import app.hatchlock.PasswordManager;
import app.hatchlock.crypto.KdfParameters;
import app.hatchlock.legacy.LegacyTokenReader;
import app.hatchlock.password.CharacterClass;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.security.SecureRandom;
import java.util.EnumSet;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

class TokenToolTest {

    private static final String MASTER = "a long master passphrase";

    private final PasswordManager manager = new PasswordManager(new FastTestKdf(), new SecureRandom());

    private ScriptedTerminal run(String... input) {
        ScriptedTerminal terminal = new ScriptedTerminal(input);
        new TokenTool(terminal, manager, new LegacyTokenReader(), KdfParameters.MINIMUM).run();
        return terminal;
    }

    @Test
    void generateThenRetrieveYieldsTheSamePassword() {
        ScriptedTerminal generation = run("1", "", "", "", "", MASTER, MASTER);
        assertTrue(generation.errors.isEmpty(), generation.errors.toString());
        assertEquals(1, generation.secrets.size());
        String password = generation.secrets.get(0);
        assertEquals(32, password.length());

        ScriptedTerminal retrieval = run("2", generation.tokenFromOutput(), "", MASTER);
        assertTrue(retrieval.errors.isEmpty(), retrieval.errors.toString());
        assertEquals(password, retrieval.secrets.get(0));
    }

    @Test
    void generatesSeveralPasswordsWithCustomPolicy() {
        ScriptedTerminal terminal = run("1", "40", "ld", "3", "y", MASTER, MASTER);
        assertTrue(terminal.errors.isEmpty(), terminal.errors.toString());
        assertEquals(3, terminal.secrets.size());
        for (String password : terminal.secrets) {
            assertTrue(password.matches("[a-z0-9]{40}"), password);
        }
    }

    @Test
    void weakPolicyShowsAWarning() {
        ScriptedTerminal terminal = run("1", "16", "", "", "", MASTER, MASTER);
        assertTrue(terminal.output.stream().anyMatch(line -> line.startsWith("Below the recommended")));
    }

    @Test
    void mismatchingMasterConfirmationIsRejected() {
        ScriptedTerminal terminal = run("1", "", "", "", "", MASTER, MASTER + "x");
        assertEquals("The passphrases do not match.", terminal.errors.get(0));
        assertTrue(terminal.secrets.isEmpty());
    }

    @Test
    void shortMasterIsRejected() {
        ScriptedTerminal terminal = run("1", "", "", "", "", "short", "short");
        assertTrue(terminal.errors.get(0).contains("at least 12 characters"));
    }

    @Test
    void invalidInputIsReportedNotThrown() {
        assertFalse(run("1", "abc").errors.isEmpty());
        assertFalse(run("1", "7").errors.isEmpty());
        assertFalse(run("1", "", "x").errors.isEmpty());
        assertFalse(run("2", "spm1:garbage").errors.isEmpty());
        assertFalse(run("9").errors.isEmpty());
        assertEquals("Input ended unexpectedly.", run().errors.get(0));
        assertEquals("Input ended unexpectedly.", run("1", "").errors.get(0));
    }

    @Test
    void retrievesLegacyTokens() {
        Object[] known = app.hatchlock.legacy.LegacyTokenReaderTest.knownTokens().findFirst().orElseThrow().get();
        ScriptedTerminal terminal = run("3", (String) known[3], "", (String) known[0], known[1].toString());
        assertTrue(terminal.errors.isEmpty(), terminal.errors.toString());
        assertEquals(known[2], terminal.secrets.get(0));
    }

    @Test
    void legacyPinMustBeANumber() {
        Object[] known = app.hatchlock.legacy.LegacyTokenReaderTest.knownTokens().findFirst().orElseThrow().get();
        ScriptedTerminal terminal = run("3", (String) known[3], "", (String) known[0], "abc");
        assertEquals("The legacy PIN must be a whole number.", terminal.errors.get(0));
    }

    @Test
    void expensiveTokensNeedConfirmation() {
        // 512 MiB x 5 passes = 1.25 times the default work, fits into the test heap (-Xmx1g)
        String expensive = tokenWith(new KdfParameters(512 * 1024, 5, 4));
        ScriptedTerminal declined = run("2", expensive, "");
        assertTrue(declined.secrets.isEmpty());

        ScriptedTerminal accepted = run("2", expensive, "y", "", MASTER);
        assertTrue(accepted.errors.isEmpty(), accepted.errors.toString());
        assertEquals(1, accepted.secrets.size());
    }

    @Test
    void tooLittleHeapIsReportedBeforeDerivation() {
        // the tests run with -Xmx1g, a 2 GiB token cannot be derived
        ScriptedTerminal terminal = run("2", tokenWith(new KdfParameters(2 * 1024 * 1024, 1, 4)));
        assertTrue(terminal.errors.get(0).contains("MiB of Java heap"), terminal.errors.toString());
    }

    private static String tokenWith(KdfParameters kdf) {
        return app.hatchlock.token.TokenCodec.encode(new app.hatchlock.token.Token(
                kdf, new byte[32], new byte[32], app.hatchlock.password.PasswordPolicy.DEFAULT));
    }

    @Test
    void masterLengthCountsCharactersNotUtf16Units() {
        try (var emoji = app.hatchlock.crypto.Secret.fromPassphrase("\uD83D\uDD11".repeat(6).toCharArray())) {
            assertEquals(6, emoji.characterCount(), "6 emoji = 12 UTF-16 units");
        }
        try (var normalized = app.hatchlock.crypto.Secret.fromPassphrase("a\u0308".toCharArray())) {
            assertEquals(1, normalized.characterCount(), "a + combining diaeresis = one character after NFC");
        }
        ScriptedTerminal terminal = run("1", "", "", "", "", "🔑".repeat(6), "🔑".repeat(6));
        assertTrue(terminal.errors.get(0).contains("at least 12 characters"));
    }

    @Test
    void parsesPinWithoutString() {
        assertEquals(12345L, TokenTool.parsePin(" 12345 ".toCharArray()));
        assertEquals(-7L, TokenTool.parsePin("-7".toCharArray()));
        assertThrows(NumberFormatException.class, () -> TokenTool.parsePin("12a".toCharArray()));
    }

    @Test
    void parsesCharacterClassShortcuts() {
        assertEquals(EnumSet.of(CharacterClass.LOWERCASE, CharacterClass.SYMBOLS), TokenTool.parseClasses("sL"));
        assertThrows(IllegalArgumentException.class, () -> TokenTool.parseClasses("lx"));
    }

    @Test
    void consoleTerminalFallsBackToStdinAndWarns() {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        // the same stream for messages and raw password output, as on a real terminal
        ConsoleTerminal terminal = new ConsoleTerminal(null,
                new ByteArrayInputStream("  first line \r\n correct hörse \n".getBytes(UTF_8)),
                new PrintStream(out, true, UTF_8), out, false);

        assertEquals("first line", terminal.readLine("Prompt:"));
        assertArrayEquals(" correct hörse ".toCharArray(), terminal.readSecret("Secret:"),
                "secrets are decoded as UTF-8 and keep surrounding spaces, like Console.readPassword");
        assertThrows(Terminal.EndOfInputException.class, () -> terminal.readLine("More:"));
        terminal.secret("Password:", "pw!".toCharArray(), true);

        String printed = out.toString(UTF_8);
        assertTrue(printed.contains("Password: pw!" + System.lineSeparator()), "label, raw password and line end in order");
        assertTrue(printed.contains("secret input will be visible"));
        assertTrue(printed.contains("cannot mask output"));
        assertFalse(printed.contains("\u001B["), "no colour codes without a console");
    }
}
