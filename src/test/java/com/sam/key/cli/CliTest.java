package com.sam.key.cli;

import com.sam.key.FastTestKdf;
import com.sam.key.PasswordManager;
import com.sam.key.crypto.KdfParameters;
import com.sam.key.legacy.LegacyTokenReader;
import com.sam.key.password.CharacterClass;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.security.SecureRandom;
import java.util.EnumSet;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.*;

class CliTest {

    private static final String MASTER = "a long master passphrase";

    private final PasswordManager manager = new PasswordManager(new FastTestKdf(), new SecureRandom());

    private ScriptedTerminal run(String... input) {
        ScriptedTerminal terminal = new ScriptedTerminal(input);
        new Cli(terminal, manager, new LegacyTokenReader(), KdfParameters.MINIMUM).run();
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
        Object[] known = com.sam.key.legacy.LegacyTokenReaderTest.knownTokens().findFirst().orElseThrow().get();
        ScriptedTerminal terminal = run("3", (String) known[3], "", (String) known[0], known[1].toString());
        assertTrue(terminal.errors.isEmpty(), terminal.errors.toString());
        assertEquals(known[2], terminal.secrets.get(0));
    }

    @Test
    void legacyPinMustBeANumber() {
        Object[] known = com.sam.key.legacy.LegacyTokenReaderTest.knownTokens().findFirst().orElseThrow().get();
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
        return com.sam.key.token.TokenCodec.encode(new com.sam.key.token.Token(
                kdf, new byte[32], new byte[32], com.sam.key.password.PasswordPolicy.DEFAULT));
    }

    @Test
    void masterLengthCountsCharactersNotUtf16Units() {
        assertEquals(6, Cli.countCharacters("🔑".repeat(6).toCharArray()), "6 emoji = 12 UTF-16 units");
        assertEquals(1, Cli.countCharacters("ä".toCharArray()), "a + combining diaeresis = ä");
        ScriptedTerminal terminal = run("1", "", "", "", "", "🔑".repeat(6), "🔑".repeat(6));
        assertTrue(terminal.errors.get(0).contains("at least 12 characters"));
    }

    @Test
    void parsesCharacterClassShortcuts() {
        assertEquals(EnumSet.of(CharacterClass.LOWERCASE, CharacterClass.SYMBOLS), Cli.parseClasses("sL"));
        assertThrows(IllegalArgumentException.class, () -> Cli.parseClasses("lx"));
    }

    @Test
    void consoleTerminalFallsBackToStdinAndWarns() {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ConsoleTerminal terminal = new ConsoleTerminal(null,
                new ByteArrayInputStream("  first line \n correct horse \n".getBytes(UTF_8)), new PrintStream(out, true, UTF_8), false);

        assertEquals("first line", terminal.readLine("Prompt:"));
        assertArrayEquals(" correct horse ".toCharArray(), terminal.readSecret("Secret:"), "secrets keep surrounding spaces, like Console.readPassword");
        assertThrows(Terminal.EndOfInputException.class, () -> terminal.readLine("More:"));
        terminal.secret("Password:", "pw", true);

        String printed = out.toString(UTF_8);
        assertTrue(printed.contains("secret input will be visible"));
        assertTrue(printed.contains("cannot mask output"));
        assertFalse(printed.contains("\u001B["), "no colour codes without a console");
    }
}
