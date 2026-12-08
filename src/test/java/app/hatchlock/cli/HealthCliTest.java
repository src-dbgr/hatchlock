package app.hatchlock.cli;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.Secret;
import app.hatchlock.vault.EntryDraft;
import app.hatchlock.vault.SqliteVault;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/** {@code hatch health}. */
class HealthCliTest {

    private static final String MASTER = "a long master passphrase";

    @TempDir
    Path dir;

    private SqliteVault vault;

    @BeforeEach
    void open() {
        vault = SqliteVault.open(dir.resolve("vault.db"), new FastTestKdf(), new SecureRandom());
        hatch("init", MASTER, MASTER, ScriptedTerminal.GROUP, ScriptedTerminal.GROUP);
        hatch("add alpha.example --user ann", MASTER);
    }

    @AfterEach
    void close() {
        if (vault != null) {
            vault.close();
        }
    }

    private ScriptedTerminal hatch(String commandLine, String... input) {
        ScriptedTerminal terminal = new ScriptedTerminal(input);
        int exit = new VaultCli(terminal, vault, new SecureRandom()).run(Arguments.parse(commandLine.split(" ")));
        assertEquals(VaultCli.OK, exit, terminal.errors.toString());
        return terminal;
    }

    private void stored(String site, String password) throws Exception {
        try (Secret master = Secret.fromPassphrase(MASTER.toCharArray())) {
            vault.unlockVault(master);
        }
        try {
            vault.addStored(new EntryDraft(site, "", "me", ""), password.toCharArray());
        } finally {
            vault.lockVault();
        }
    }

    @Test
    void aGoodVaultHasNothingToReport() {
        assertEquals(List.of("Checked 1 password.", "No weak or reused password found."), hatch("health", MASTER).output);
    }

    @Test
    void weakAndReusedPasswordsAreListed() throws Exception {
        stored("shop.example", "Summer2024!");
        stored("forum.example", "t7#Kq9!zR2@mW4$xLp");
        stored("news.example", "t7#Kq9!zR2@mW4$xLp");
        List<String> output = hatch("health", MASTER).output;
        assertEquals("Checked 4 passwords.", output.getFirst());
        int weak = output.indexOf("Weak (1), estimated strength in bits:");
        assertTrue(weak > 0, output.toString());
        assertTrue(output.get(weak + 1).endsWith("  shop.example (me)"), output.get(weak + 1));
        int reused = output.indexOf("Reused (1 password shared by several entries):");
        assertEquals("  forum.example (me), news.example (me)", output.get(reused + 1));
        assertFalse(String.join("\n", output).contains("t7#Kq9"), "no password in the output");
    }
}
