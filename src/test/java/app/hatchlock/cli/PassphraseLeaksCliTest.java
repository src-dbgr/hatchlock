package app.hatchlock.cli;

import app.hatchlock.FastTestKdf;
import app.hatchlock.health.BreachListTest;
import app.hatchlock.vault.SqliteVault;
import app.hatchlock.vault.VaultDirectory;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.TreeMap;

import static org.junit.jupiter.api.Assertions.*;

/**
 * {@code --breached <file>} on the commands that set a master or export passphrase (DESIGN.md 6.2): a passphrase
 * found in the Pwned Passwords file is refused before anything is written; a file that cannot be used is named
 * before any passphrase is asked for.
 */
class PassphraseLeaksCliTest {

    private static final String MASTER = "a long master passphrase";
    private static final String LEAKED = "correct horse battery staple";
    private static final String NEW_MASTER = "the new master passphrase";
    private static final String GROUP = ScriptedTerminal.GROUP;

    @TempDir
    Path dir;

    private final FastTestKdf kdf = new FastTestKdf();
    private Path breaches;

    @BeforeEach
    void file() throws Exception {
        TreeMap<String, Long> known = new TreeMap<>();
        known.put(BreachListTest.sha1(LEAKED), 3_645_804L);
        breaches = BreachListTest.breachFile(Files.createDirectories(dir.resolve("hibp")), 1000, "\n", known);
    }

    private int run(ScriptedTerminal terminal, String commandLine) {
        try (SqliteVault vault = SqliteVault.open(dir.resolve("vault.db"), kdf, new SecureRandom(), true)) {
            return new VaultCli(terminal, vault, new SecureRandom(), new VaultHint(new VaultDirectory(dir), "vault", false))
                    .interactive(true).exportWorkFactor(10).run(Arguments.parse(commandLine.split(" ")));
        }
    }

    private ScriptedTerminal ok(String commandLine, String... input) {
        ScriptedTerminal terminal = new ScriptedTerminal(input);
        assertEquals(VaultCli.OK, run(terminal, commandLine), terminal.errors.toString());
        return terminal;
    }

    private ScriptedTerminal refused(String commandLine, String... input) {
        ScriptedTerminal terminal = new ScriptedTerminal(input);
        assertEquals(VaultCli.FAILED, run(terminal, commandLine), terminal.output.toString());
        String errors = String.join("\n", terminal.errors);
        assertTrue(errors.contains("found 3645804 times in leaked passwords"), errors);
        return terminal;
    }

    @Test
    void initRefusesALeakedMasterAndCreatesNothing() {
        refused("init --breached " + breaches, LEAKED, LEAKED);
        ScriptedTerminal created = ok("init --breached " + breaches, MASTER, MASTER, GROUP, GROUP);
        assertTrue(created.output.contains("Checked against the Pwned Passwords file: not found."), created.output.toString());
        ok("list", MASTER);
    }

    @Test
    void withoutTheOptionNothingIsChecked() {
        ScriptedTerminal created = ok("init", LEAKED, LEAKED, GROUP, GROUP);
        assertFalse(String.join("\n", created.output).contains("Pwned Passwords"), created.output.toString());
    }

    @Test
    void aFileThatCannotBeUsedIsNamedBeforeAnyPassphrase() throws Exception {
        Path notes = Files.writeString(dir.resolve("notes.txt"), "hello\n");
        ScriptedTerminal terminal = new ScriptedTerminal();
        assertEquals(VaultCli.FAILED, run(terminal, "init --breached " + notes));
        assertTrue(String.join("\n", terminal.errors).contains("not a Pwned Passwords file"), terminal.errors.toString());
        assertTrue(terminal.prompts.isEmpty(), terminal.prompts.toString());
    }

    @Test
    void everyCommandNamesAFileThatCannotBeUsedBeforeAnyPrompt() throws Exception {
        ScriptedTerminal init = ok("init", MASTER, MASTER, GROUP, GROUP);
        Path notes = Files.writeString(dir.resolve("notes.txt"), "hello\n");
        for (String command : new String[] {"master", "rekey", "recover", "export " + dir.resolve("out.json.age")}) {
            ScriptedTerminal terminal = new ScriptedTerminal(init.recoveryCode(), MASTER, "y");
            assertEquals(VaultCli.FAILED, run(terminal, command + " --breached " + notes), command);
            assertTrue(String.join("\n", terminal.errors).contains("not a Pwned Passwords file"), command + ": " + terminal.errors);
            assertTrue(terminal.prompts.isEmpty(), command + ": " + terminal.prompts);
        }
        ScriptedTerminal network = new ScriptedTerminal();
        assertEquals(VaultCli.FAILED, run(network, "master --breached //fileserver/share/pwned.txt"));
        assertTrue(String.join("\n", network.errors).contains("Not a path on this computer"), network.errors.toString());
        assertTrue(network.prompts.isEmpty(), network.prompts.toString());
    }

    @Test
    void masterRekeyAndRecoverRefuseALeakedMaster() {
        ScriptedTerminal init = ok("init", MASTER, MASTER, GROUP, GROUP);
        String code = init.recoveryCode();
        refused("master --breached " + breaches, MASTER, LEAKED, LEAKED);
        ok("list", MASTER); // unchanged
        refused("rekey --breached " + breaches, "y", MASTER, LEAKED, LEAKED);
        ok("list", MASTER);
        refused("recover --breached " + breaches, code, LEAKED, LEAKED);
        ok("master --breached " + breaches, MASTER, NEW_MASTER, NEW_MASTER);
        ok("list", NEW_MASTER);
    }

    @Test
    void anEncryptedExportRefusesALeakedPassphrase() {
        ok("init", MASTER, MASTER, GROUP, GROUP);
        Path file = dir.resolve("export.json.age");
        refused("export " + file + " --breached " + breaches, MASTER, LEAKED, LEAKED);
        assertFalse(Files.exists(file));
        ok("export " + file + " --breached " + breaches, MASTER, NEW_MASTER, NEW_MASTER);
        assertTrue(Files.exists(file));
        ScriptedTerminal plain = new ScriptedTerminal(MASTER);
        assertEquals(VaultCli.FAILED, run(plain, "export " + dir.resolve("plain.csv") + " --plain --yes --breached " + breaches));
        assertTrue(String.join("\n", plain.errors).contains("--plain"), plain.errors.toString());
    }
}
