package app.hatchlock.cli;

import app.hatchlock.FastTestKdf;
import app.hatchlock.vault.NewerFormats;
import app.hatchlock.vault.SqliteVault;
import app.hatchlock.vault.VaultDirectory;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;

import static org.junit.jupiter.api.Assertions.*;

/**
 * {@code hatch} and a vault of the older format 5: without a terminal it is read-only (reading
 * commands work, writing commands are refused before anything is asked, with exit code 4); with
 * a terminal the unlock updates it and says where the backup is (concept 8, 15.3).
 */
class ReadOnlyCliTest {

    private static final String MASTER = "a long master passphrase";

    @TempDir
    Path dir;

    private int run(Path file, boolean interactive, ScriptedTerminal terminal, String... args) {
        try (SqliteVault vault = SqliteVault.open(file, new FastTestKdf(), new SecureRandom(), interactive)) {
            VaultHint hint = new VaultHint(new VaultDirectory(dir), "vault", false);
            return new VaultCli(terminal, vault, new SecureRandom(), hint).run(Arguments.parse(args));
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"add site", "rotate github", "rm github", "set-password shop", "import x.example spm1:x",
            "import-csv in.csv", "master", "keyfile on k.key", "keyfile off", "init"})
    void writingCommandsAreRefusedBeforeAnythingIsAsked(String command) throws Exception {
        Path file = dir.resolve("vault.db");
        NewerFormats.format5(file, new FastTestKdf(), MASTER);
        String before = NewerFormats.sha256(file);
        ScriptedTerminal terminal = new ScriptedTerminal(); // any prompt would end the input
        assertEquals(VaultCli.READ_ONLY, run(file, false, terminal, command.split(" ")));
        assertEquals(1, terminal.errors.size(), terminal.errors.toString());
        assertTrue(terminal.errors.getFirst().startsWith("This vault must be updated first; run any hatch command in a"
                + " terminal, or open it in the app."), terminal.errors.getFirst());
        assertEquals(before, NewerFormats.sha256(file));
        assertEquals(5, NewerFormats.format(file));
    }

    @Test
    void readingCommandsWorkAndChangeNothing() throws Exception {
        Path file = dir.resolve("vault.db");
        NewerFormats.format5(file, new FastTestKdf(), MASTER);
        String before = NewerFormats.sha256(file);
        ScriptedTerminal list = new ScriptedTerminal(MASTER);
        assertEquals(VaultCli.OK, run(file, false, list, "list"));
        assertTrue(list.output.stream().anyMatch(line -> line.contains("github.com")), list.output.toString());
        ScriptedTerminal get = new ScriptedTerminal(MASTER);
        assertEquals(VaultCli.OK, run(file, false, get, "get", "shop", "--show"));
        assertTrue(get.secrets.contains("stored password"), get.secrets.toString());
        ScriptedTerminal dryRun = new ScriptedTerminal(MASTER);
        Files.writeString(dir.resolve("in.csv"), "name,url,username,password\nx.example,,me,pw\n");
        assertEquals(VaultCli.OK, run(file, false, dryRun, "import-csv", dir.resolve("in.csv").toString(), "--dry-run"));
        ScriptedTerminal export = new ScriptedTerminal(MASTER, "an export passphrase", "an export passphrase");
        VaultCli cli;
        try (SqliteVault vault = SqliteVault.open(file, new FastTestKdf(), new SecureRandom(), false)) {
            cli = new VaultCli(export, vault, new SecureRandom(), new VaultHint(new VaultDirectory(dir), "vault", false))
                    .exportWorkFactor(10);
            assertEquals(VaultCli.OK, cli.run(Arguments.parse(new String[] {"export", dir.resolve("out.age").toString()})));
        }
        assertTrue(Files.isRegularFile(dir.resolve("out.age")), "the encrypted export works on a read-only vault");
        assertEquals(before, NewerFormats.sha256(file), "byte-identical");
        assertFalse(Files.exists(dir.resolve("backups")));
    }

    @Test
    void anInteractiveUnlockUpdatesAndSaysWhereTheBackupIs() throws Exception {
        Path file = dir.resolve("vault.db");
        NewerFormats.format5(file, new FastTestKdf(), MASTER);
        ScriptedTerminal terminal = new ScriptedTerminal(MASTER);
        assertEquals(VaultCli.OK, run(file, true, terminal, "add", "new.example"));
        assertTrue(terminal.output.stream().anyMatch(line -> line.startsWith("Vault updated to format 6; backup: "
                + dir.toAbsolutePath().normalize().resolve("backups").resolve("vault-before-format-6-g7-"))), terminal.output.toString());
        assertEquals(6, NewerFormats.format(file));
        ScriptedTerminal again = new ScriptedTerminal(MASTER);
        assertEquals(VaultCli.OK, run(file, false, again, "add", "other.example"), "format 6 needs no terminal to write");
        assertTrue(again.output.stream().noneMatch(line -> line.startsWith("Vault updated")), again.output.toString());
    }

    @Test
    void aCopyUnderBackupsIsReadOnlyAlsoInATerminal() throws Exception {
        Path file = dir.resolve("backups").resolve("vault.db");
        NewerFormats.format5(file, new FastTestKdf(), MASTER);
        ScriptedTerminal terminal = new ScriptedTerminal();
        assertEquals(VaultCli.READ_ONLY, run(file, true, terminal, "add", "site"));
        assertTrue(terminal.errors.getFirst().contains("hatch vaults restore"), terminal.errors.getFirst());
    }
}
