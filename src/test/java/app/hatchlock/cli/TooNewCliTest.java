package app.hatchlock.cli;

import app.hatchlock.FastTestKdf;
import app.hatchlock.vault.NewerFormats;
import app.hatchlock.vault.SqliteVault;
import app.hatchlock.vault.VaultDirectory;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;

import static org.junit.jupiter.api.Assertions.*;

/** hatch on a vault of a newer format: a clear message, its own exit code, no prompt, no change. */
class TooNewCliTest {

    @TempDir
    Path dir;

    private int run(Path file, ScriptedTerminal terminal, String... args) {
        try (SqliteVault vault = SqliteVault.open(file, new FastTestKdf(), new SecureRandom())) {
            VaultHint hint = new VaultHint(new VaultDirectory(dir), "vault", false);
            return new VaultCli(terminal, vault, new SecureRandom(), hint).run(Arguments.parse(args));
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"list", "init", "get github", "add site", "master", "keyfile", "export out.age"})
    void everyCommandStopsBeforeAskingAnything(String command) {
        Path file = NewerFormats.copy(7, dir.resolve("vault.db"));
        String before = NewerFormats.sha256(file);
        ScriptedTerminal terminal = new ScriptedTerminal("a long master passphrase", "a long master passphrase");
        assertEquals(VaultCli.TOO_NEW, run(file, terminal, command.split(" ")));
        assertEquals(1, terminal.errors.size(), terminal.errors.toString());
        assertTrue(terminal.errors.getFirst().contains("newer Hatchlock (vault format 7)"));
        assertTrue(terminal.errors.getFirst().contains("Install the latest Hatchlock"));
        assertTrue(terminal.errors.getFirst().contains("Nothing was changed."));
        assertEquals(before, NewerFormats.sha256(file));
        assertFalse(Files.exists(dir.resolve("out.age")));
    }

    @Test
    void theExitCodeIsDistinct() {
        assertEquals(3, VaultCli.TOO_NEW);
        assertNotEquals(VaultCli.FAILED, VaultCli.TOO_NEW);
        assertNotEquals(VaultCli.USAGE, VaultCli.TOO_NEW);
        assertEquals(4, VaultCli.READ_ONLY);
        assertEquals(5, java.util.Set.of(VaultCli.OK, VaultCli.FAILED, VaultCli.USAGE, VaultCli.TOO_NEW, VaultCli.READ_ONLY).size());
    }

    @Test
    void namesTheBackupsANewerVersionMadeBeforeTheUpdate() throws Exception {
        Path file = NewerFormats.copy(8, dir.resolve("vault.db"));
        Path backup = NewerFormats.copy(7, dir.resolve("backups").resolve("vault-before-format-8-g3-0a1b2c3d.db"));
        ScriptedTerminal terminal = new ScriptedTerminal();
        assertEquals(VaultCli.TOO_NEW, run(file, terminal, "list"));
        String message = terminal.errors.getFirst();
        assertTrue(message.contains("Install the latest Hatchlock"), message);
        assertTrue(message.contains(backup.toString()), message);
        assertTrue(message.contains("hatch vaults restore"), message);
    }
}
