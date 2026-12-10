package app.hatchlock.cli;

import app.hatchlock.FastTestKdf;
import app.hatchlock.crypto.Secret;
import app.hatchlock.password.PasswordPolicy;
import app.hatchlock.vault.EntryDraft;
import app.hatchlock.vault.NewerFormats;
import app.hatchlock.vault.SqliteVault;
import app.hatchlock.vault.TestVaults;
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
 * {@code hatch} and a vault that is open read-only, here a copy under {@code backups/} (concept 15.4):
 * reading commands work, writing commands are refused before anything is asked, with exit code 4, in a
 * terminal as without one.
 */
class ReadOnlyCliTest {

    private static final String MASTER = "a long master passphrase";

    @TempDir
    Path dir;

    private int run(Path file, boolean interactive, ScriptedTerminal terminal, String... args) {
        try (SqliteVault vault = SqliteVault.open(file, new FastTestKdf(), new SecureRandom(), interactive)) {
            VaultHint hint = new VaultHint(new VaultDirectory(dir), "vault", false);
            return new VaultCli(terminal, vault, new SecureRandom(), hint).interactive(interactive).run(Arguments.parse(args));
        }
    }

    /** The vault {@code vault} with a generated entry github.com and a stored one shop.example. */
    private Path vault() {
        Path file = dir.resolve("vault.db");
        try (SqliteVault vault = SqliteVault.open(file, new FastTestKdf(), new SecureRandom(), true);
             Secret master = Secret.fromPassphrase(MASTER.toCharArray())) {
            TestVaults.create(vault, master);
            vault.add(new EntryDraft("github.com", "", "octo", ""), PasswordPolicy.DEFAULT);
            vault.addStored(new EntryDraft("shop.example", "", "", ""), "stored password".toCharArray());
        }
        return file;
    }

    /** A backup of {@link #vault()} under backups/: a copy, opened read-only. */
    private Path copy() {
        vault();
        return new VaultDirectory(dir).backup("vault", dir.resolve("backups"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"add site", "rotate github", "rm github", "set-password shop", "import x.example spm1:x",
            "import-csv in.csv", "master", "keyfile on k.key", "keyfile off"})
    void writingCommandsAreRefusedBeforeAnythingIsAsked(String command) throws Exception {
        Path file = copy();
        String before = NewerFormats.sha256(file);
        for (boolean interactive : new boolean[] {false, true}) {
            ScriptedTerminal terminal = new ScriptedTerminal(); // any prompt would end the input
            assertEquals(VaultCli.READ_ONLY, run(file, interactive, terminal, command.split(" ")));
            assertEquals(1, terminal.errors.size(), terminal.errors.toString());
            assertTrue(terminal.errors.getFirst().startsWith("The vault is read-only, nothing was changed."),
                    terminal.errors.getFirst());
            assertTrue(terminal.errors.getFirst().contains("hatch vaults restore"), terminal.errors.getFirst());
        }
        assertEquals(before, NewerFormats.sha256(file));
    }

    @Test
    void readingCommandsWorkAndChangeNothing() throws Exception {
        Path file = copy();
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
    }

    @Test
    void readingCommandsOnAReadOnlyVaultSayWhyBesideTheOutput() throws Exception {
        Path file = copy();
        ScriptedTerminal list = new ScriptedTerminal(MASTER);
        assertEquals(VaultCli.OK, run(file, false, list, "list"));
        assertEquals(1, list.output.stream().filter(line -> line.startsWith("Note: This file is a copy")).count(),
                list.output.toString());
    }

    @Test
    void afterAMasterChangeTheOldCopiesAreListedAndMovedToTheTrashOnRequest() throws Exception {
        Path file = vault();
        Path backup = new VaultDirectory(dir).backup("vault", dir.resolve("backups"));
        String next = "the new master passphrase";
        ScriptedTerminal declined = new ScriptedTerminal(MASTER, next, next, "n");
        assertEquals(VaultCli.OK, run(file, true, declined, "master"));
        assertTrue(declined.output.stream().anyMatch(line -> line.contains(backup.getFileName().toString())), declined.output.toString());
        assertTrue(declined.output.contains("They stay where they are."));
        assertTrue(Files.exists(backup));

        ScriptedTerminal moved = new ScriptedTerminal(next, MASTER, MASTER);
        assertEquals(VaultCli.OK, run(file, true, moved, "master", "--trash-backups"));
        assertFalse(Files.exists(backup));
        try (var trash = Files.list(dir.resolve(".trash"))) {
            assertEquals(1, trash.count(), "the backup");
        }
    }
}
