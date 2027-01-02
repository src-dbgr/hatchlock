package app.hatchlock.cli;

import app.hatchlock.FastTestKdf;
import app.hatchlock.vault.SqliteVault;
import app.hatchlock.vault.VaultDirectory;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;

import static org.junit.jupiter.api.Assertions.*;

/**
 * {@code hatch rekey} and {@code hatch rotation} (concept unlock-and-recovery 8, 9): the question of what leaked, a new
 * master and recovery code, every password the same, the rotation list worked through and the forget step.
 */
class RekeyCliTest {

    private static final String MASTER = "a long master passphrase";
    private static final String NEW_MASTER = "the new master passphrase";
    private static final String GROUP = ScriptedTerminal.GROUP;

    @TempDir
    Path dir;

    private final FastTestKdf kdf = new FastTestKdf();

    private int run(boolean interactive, ScriptedTerminal terminal, String... args) {
        try (SqliteVault vault = SqliteVault.open(dir.resolve("vault.db"), kdf, new SecureRandom(), interactive)) {
            return new VaultCli(terminal, vault, new SecureRandom(), new VaultHint(new VaultDirectory(dir), "vault", false))
                    .interactive(interactive).run(Arguments.parse(args));
        }
    }

    private ScriptedTerminal ok(String commandLine, String... input) {
        ScriptedTerminal terminal = new ScriptedTerminal(input);
        assertEquals(VaultCli.OK, run(true, terminal, commandLine.split(" ")), terminal.errors.toString());
        return terminal;
    }

    private String password(String master, String site) {
        ScriptedTerminal terminal = ok("get " + site + " --show", master);
        return terminal.secrets.getLast();
    }

    @Test
    void rekeyKeepsEveryPasswordAndTheRotationListIsWorkedThrough() throws Exception {
        ok("init", MASTER, MASTER, GROUP, GROUP);
        ok("add github.com --user octo", MASTER);
        ok("add shop.example --user jane", MASTER);
        String github = password(MASTER, "github.com");

        ScriptedTerminal declined = ok("rekey", "n");
        assertTrue(String.join("\n", declined.output).contains("hatch master"), declined.output.toString());

        ScriptedTerminal same = new ScriptedTerminal("y", MASTER, MASTER, MASTER);
        assertEquals(VaultCli.FAILED, run(true, same, "rekey"));
        assertTrue(same.errors.getFirst().contains("new master passphrase"), same.errors.toString());

        ScriptedTerminal rekeyed = ok("rekey", "y", MASTER, NEW_MASTER, NEW_MASTER, GROUP, GROUP, "n");
        String output = String.join("\n", rekeyed.output);
        assertTrue(output.contains("Every password is still the same"), output);
        assertTrue(output.contains("2 entries were readable with the former key"), output);
        assertTrue(output.contains("Make a new backup now"), output);
        assertEquals(github, password(NEW_MASTER, "github.com"));
        assertEquals(VaultCli.FAILED, run(false, new ScriptedTerminal(MASTER), "list"), "the old master opens nothing");

        ScriptedTerminal list = ok("rotation", NEW_MASTER);
        assertTrue(String.join("\n", list.output).contains("2 entries from before the re-key"), list.output.toString());
        ScriptedTerminal early = new ScriptedTerminal(NEW_MASTER);
        assertEquals(VaultCli.FAILED, run(true, early, "rotation", "forget", "--yes"));
        ok("rotate github.com --yes", NEW_MASTER);
        ok("rotation done github", NEW_MASTER);
        ok("rotation done shop", NEW_MASTER);
        assertTrue(String.join("\n", ok("rotation", NEW_MASTER).output).contains("Every entry is checked off"));
        ScriptedTerminal forgot = ok("rotation forget --yes", NEW_MASTER, NEW_MASTER); // unlock, then the re-entry
        assertTrue(String.join("\n", forgot.output).contains("1 previous passwords removed"), forgot.output.toString());
        assertTrue(String.join("\n", ok("rotation", NEW_MASTER).output).contains("has no rotation list"));
    }

    @Test
    void rekeyNeedsATerminal() {
        ok("init", MASTER, MASTER, GROUP, GROUP);
        ScriptedTerminal terminal = new ScriptedTerminal(MASTER);
        assertEquals(VaultCli.FAILED, run(false, terminal, "rekey"));
        assertTrue(terminal.errors.getFirst().contains("needs a"), terminal.errors.toString());
        assertTrue(Files.exists(dir.resolve("vault.db")));
    }

    @Test
    void theKeyFileCanBeRemovedWithARekey() {
        String key = dir.resolve("vault.key").toString();
        ok("keyfile new " + key);
        ok("init --keyfile " + key, MASTER, MASTER, GROUP, GROUP);
        ScriptedTerminal rekeyed = ok("rekey --no-keyfile --keyfile " + key, "y", MASTER, NEW_MASTER, NEW_MASTER, GROUP, GROUP, "n");
        assertTrue(String.join("\n", rekeyed.output).contains("The key file is removed"), rekeyed.output.toString());
        ok("list", NEW_MASTER);
    }
}
